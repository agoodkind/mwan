package bgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"

	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/clock"
)

// sessionListenPort disables the GoBGP listener because a session initiates
// only outbound connections and the internal speaker owns the BGP listening
// port.
const sessionListenPort = -1

var (
	errSessionServerPanic       = errors.New("bgp session server panic")
	errUnsupportedSessionFamily = errors.New("bgp session family has no GoBGP mapping")
)

type retainTimerFunc func() bool

func (stop retainTimerFunc) Stop() bool { return stop() }

// SessionDependencies overrides clock, timer, and kernel route operations in
// tests.
type SessionDependencies struct {
	Clock       clock.Clock
	AfterFunc   func(time.Duration, func()) func() bool
	RouteWriter RouteWriter
}

// Session prevents route exchange with the internal speaker and other sessions
// by running one external BGP session in a separate embedded GoBGP server.
type Session struct {
	cfg       SessionConfig
	log       *slog.Logger
	fib       *FIB
	peerKey   string
	clock     clock.Clock
	afterFunc func(time.Duration, func()) sweepTimer

	mu          sync.Mutex
	server      *server.BgpServer
	cancelWatch context.CancelFunc
	started     bool
	connected   bool
	fsmState    bgppkt.FSMState
	established bool
	upSince     time.Time
	accepted    map[netip.Prefix]netip.Addr
	unresolved  map[netip.Prefix]netip.Addr
	advertised  map[netip.Prefix]struct{}
	rejected    []Rejection
	// gracefulRestart is true while the established peer advertises the RFC
	// 4724 capability for IPv6 unicast.
	gracefulRestart bool
	// retaining is true from KeepRoutes until the IPv6 End-of-RIB marker or
	// the restart deadline, and retained lists the kernel routes of the
	// previous process that the peer has not sent again. retainGeneration
	// identifies the deadline timer of the current KeepRoutes call.
	retaining        bool
	retained         map[netip.Prefix]struct{}
	retainTimer      sweepTimer
	retainGeneration uint64
	listeners        []func(SessionState)
	pending          []SessionState
	delivering       bool
}

// NewSession validates cfg and constructs a stopped external BGP Session
// during controller startup with production clock and kernel route writers.
//
// It delegates to NewSessionWithDependencies with zero-value overrides and
// returns a wrapped validation error without starting GoBGP if cfg or
// cfg.RouterID is invalid.
//
// Example:
//
//	Input:  validated SessionConfig for eBGP peer 2001:db8::1 on enatt0
//	Output: stopped Session wired to real GoBGP and kernel netlink FIB.
func NewSession(cfg SessionConfig, log *slog.Logger) (*Session, error) {
	return NewSessionWithDependencies(
		cfg,
		log,
		SessionDependencies{Clock: nil, AfterFunc: nil, RouteWriter: nil},
	)
}

// NewSessionWithDependencies validates cfg and constructs a stopped external
// BGP Session with injectable clock, timer, and RouteWriter seams for tests.
//
// Nil fields in deps fall back to clock.Real, [time.AfterFunc], and
// netifRouteWriter. Invalid session configuration or router IDs are logged
// through log and returned wrapped.
//
// Example:
//
//	Input:  SessionConfig with fake clock and mock route writer in tests
//	Output: isolated Session without opening live sockets or kernel FIB.
func NewSessionWithDependencies(
	cfg SessionConfig,
	log *slog.Logger,
	deps SessionDependencies,
) (*Session, error) {
	if log == nil {
		log = slog.Default()
	}

	validated, err := bgpsession.Validated(cfg)
	if err == nil {
		err = bgpsession.ValidateRouterID(cfg.RouterID)
	}

	if err != nil {
		log.Error("bgp session configuration rejected", "session", cfg.Name, "error", err)

		return nil, fmt.Errorf("bgp session %q: %w", cfg.Name, err)
	}

	log = log.With("session", validated.Name)
	fibConfig := FIBConfig{
		Tables:              validated.Tables,
		InternalIface:       validated.Interface,
		Metric:              validated.RouteMetric,
		ResolveNextHop:      true,
		ProviderNextHops:    false,
		ProtectedMainRoutes: nil,
	}

	writer := deps.RouteWriter
	if writer == nil {
		writer = netifRouteWriter{}
	}

	sessionClock := deps.Clock
	if sessionClock == nil {
		sessionClock = clock.Real{}
	}

	afterFunc := func(delay time.Duration, callback func()) sweepTimer {
		return time.AfterFunc(delay, callback)
	}
	if deps.AfterFunc != nil {
		customAfter := deps.AfterFunc
		afterFunc = func(delay time.Duration, callback func()) sweepTimer {
			return retainTimerFunc(customAfter(delay, callback))
		}
	}

	return &Session{
		cfg:              validated,
		log:              log,
		fib:              newFIB(fibConfig, log, writer),
		peerKey:          validated.PeerAddress.String(),
		clock:            sessionClock,
		afterFunc:        afterFunc,
		mu:               sync.Mutex{},
		server:           nil,
		cancelWatch:      nil,
		started:          false,
		connected:        false,
		fsmState:         bgppkt.BGP_FSM_IDLE,
		established:      false,
		upSince:          time.Time{},
		accepted:         make(map[netip.Prefix]netip.Addr),
		unresolved:       make(map[netip.Prefix]netip.Addr),
		advertised:       make(map[netip.Prefix]struct{}),
		rejected:         nil,
		gracefulRestart:  false,
		retaining:        false,
		retained:         make(map[netip.Prefix]struct{}),
		retainTimer:      nil,
		retainGeneration: 0,
		listeners:        nil,
		pending:          nil,
		delivering:       false,
	}, nil
}

// Start launches the embedded GoBGP server for this external BGP session
// and connects to the configured peer unless KeepRoutes armed retention.
//
// After KeepRoutes, Start omits peer registration so Connect can add the
// peer once initial export state is ready. The context bounds Start only;
// the session runs until Stop or StopRetaining is called.
//
// Example:
//
//	Input:  controller starts external IPv6 peering session on enatt0
//	Output: GoBGP speaker started, peer 2001:db8::1 added, watch active.
func (s *Session) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}

	if err := s.startServerLocked(ctx, !s.retaining); err != nil {
		return err
	}

	s.log.InfoContext(
		ctx,
		"bgp session started",
		"local_asn",
		s.cfg.LocalASN,
		"remote_asn",
		s.cfg.RemoteASN,
		"peer",
		s.peerKey,
		"peer_port",
		s.cfg.PeerPort,
		"connected",
		s.connected,
	)

	return nil
}

// Stop shuts down the embedded GoBGP server, ends its BFD loop, and removes
// every kernel route installed by this external BGP session.
//
// Calling Stop on an already stopped session returns nil. If route removal
// fails, Stop still resets in-memory session state and returns a wrapped
// error so a subsequent Start can restart the session cleanly.
//
// Example:
//
//	Input:  WAN provider removed during reload or daemon shutdown
//	Output: GoBGP stopped and kernel routes learned from peer withdrawn.
func (s *Session) Stop(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return nil
	}

	// The server's management loop handles the watch goroutine's
	// deregistration. The management loop exits during the server's Stop.
	s.cancelWatch()
	// BgpServer.Stop logs a StopBgp failure. BgpServer.Stop ends the BFD loop.
	// StopBgp alone does not stop the BFD loop.
	s.server.Stop()
	stateChanged := s.established || len(s.retained) > 0
	s.dropRetainedLocked(ctx)
	withdrawErr := s.fib.WithdrawPeer(ctx, s.peerKey)
	s.resetStoppedLocked()
	if stateChanged {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()
	s.log.InfoContext(ctx, "bgp session stopped")
	if withdrawErr != nil {
		s.log.ErrorContext(ctx, "remove bgp session routes failed", "error", withdrawErr)

		return fmt.Errorf("remove bgp session %q routes: %w", s.cfg.Name, withdrawErr)
	}

	return nil
}

// startServerLocked adds the peer only when connect is true. The GoBGP server
// does not initiate a peer connection until Connect adds the peer.
func (s *Session) startServerLocked(ctx context.Context, connect bool) error {
	logLevel := new(slog.LevelVar)
	logLevel.Set(slog.LevelInfo)
	bgpServer := server.NewBgpServer(server.LoggerOption(s.log, logLevel))
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				recoveredErr := fmt.Errorf("%w: %v", errSessionServerPanic, recovered)
				s.log.ErrorContext(ctx, "bgp session server panic", "error", recoveredErr)
			}
		}()
		bgpServer.Serve()
	}()

	watchContext, cancelWatch := context.WithCancel(context.WithoutCancel(ctx))
	if err := s.configureServer(watchContext, bgpServer, connect); err != nil {
		cancelWatch()
		bgpServer.Stop()

		return err
	}

	s.fib.ArmSweep()
	s.server = bgpServer
	s.cancelWatch = cancelWatch
	s.started = true
	s.connected = connect

	return nil
}

func (s *Session) configureServer(
	ctx context.Context,
	bgpServer *server.BgpServer,
	connect bool,
) error {
	global := &apipb.Global{
		Asn:        s.cfg.LocalASN,
		RouterId:   s.cfg.RouterID.String(),
		ListenPort: sessionListenPort,
	}
	if s.cfg.BFD != nil {
		global.BindToDevice = s.cfg.Interface
	}

	if err := bgpServer.StartBgp(ctx, &apipb.StartBgpRequest{Global: global}); err != nil {
		s.log.ErrorContext(ctx, "start bgp session server failed", "error", err)

		return fmt.Errorf("start bgp session %q: %w", s.cfg.Name, err)
	}

	callbacks := server.WatchEventMessageCallbacks{
		OnPeerUpdate: func(event *apiutil.WatchEventMessage_PeerEvent, timestamp time.Time) {
			s.handlePeerEvent(ctx, event, timestamp)
		},
		OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
			s.handleBestPaths(ctx, paths)
		},
		OnPathEor: func(path *apiutil.Path, _ time.Time) {
			s.handleEndOfRIB(ctx, path)
		},
	}
	options := []server.WatchOption{server.WatchPeer(), server.WatchBestPath(true)}
	if s.cfg.GracefulRestartSeconds > 0 {
		options = append(options, server.WatchEor(false))
	}

	if err := bgpServer.WatchEvent(ctx, callbacks, options...); err != nil {
		s.log.ErrorContext(ctx, "bgp session watch registration failed", "error", err)

		return fmt.Errorf("watch bgp session %q events: %w", s.cfg.Name, err)
	}

	if !connect {
		return nil
	}

	return s.addPeer(ctx, bgpServer)
}

func (s *Session) addPeer(ctx context.Context, bgpServer *server.BgpServer) error {
	peer, err := s.peer()
	if err != nil {
		s.log.ErrorContext(ctx, "build bgp session peer failed", "peer", s.peerKey, "error", err)

		return fmt.Errorf("build bgp session %q peer %s: %w", s.cfg.Name, s.peerKey, err)
	}

	if err := bgpServer.AddPeer(ctx, &apipb.AddPeerRequest{Peer: peer}); err != nil {
		s.log.ErrorContext(ctx, "add bgp session peer failed", "peer", s.peerKey, "error", err)

		return fmt.Errorf("add bgp session %q peer %s: %w", s.cfg.Name, s.peerKey, err)
	}

	return nil
}

func (s *Session) peer() (*apipb.Peer, error) {
	afiSafis := make([]*apipb.AfiSafi, 0, len(s.cfg.Families))
	for _, family := range s.cfg.Families {
		gobgpFamily, err := apiFamily(family)
		if err != nil {
			return nil, err
		}

		afiSafis = append(
			afiSafis,
			&apipb.AfiSafi{
				Config: &apipb.AfiSafiConfig{Family: gobgpFamily, Enabled: true},
			},
		)
	}

	neighbor, local := s.peerKey, s.cfg.LocalAddress
	if s.cfg.BFD != nil {
		// GoBGP looks up the first BFD packet using its source address,
		// including the receiving interface for IPv6 link-local peers.
		neighbor = bfdAddress(s.cfg.PeerAddress, s.cfg.Interface).String()
		local = bfdAddress(local, s.cfg.Interface)
	}

	transport := &apipb.Transport{
		RemotePort:    uint32(s.cfg.PeerPort),
		BindInterface: s.cfg.Interface,
	}
	if local.IsValid() {
		transport.LocalAddress = local.String()
	}

	peer := &apipb.Peer{
		Conf: &apipb.PeerConf{
			NeighborAddress: neighbor,
			PeerAsn:         s.cfg.RemoteASN,
		},
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{
				ConnectRetry:      uint64(s.cfg.ConnectRetrySeconds),
				KeepaliveInterval: uint64(s.cfg.KeepaliveSeconds),
				HoldTime:          uint64(s.cfg.HoldSeconds),
			},
		},
		Transport: transport,
		AfiSafis:  afiSafis,
	}
	if bfd := s.cfg.BFD; bfd != nil {
		port, multihop := s.cfg.BFDTransport()
		const micros = uint32(time.Millisecond / time.Microsecond)
		peer.Bfd = &apipb.BfdPeerConfig{
			Enabled:                  true,
			Port:                     uint32(port),
			Multihop:                 multihop,
			DesiredMinimumTxInterval: bfd.MinTxMillis * micros,
			RequiredMinimumReceive:   bfd.MinRxMillis * micros,
			DetectionMultiplier:      uint32(bfd.Multiplier),
		}
	}

	if s.cfg.MultihopTTL > 0 {
		peer.EbgpMultihop = &apipb.EbgpMultihop{
			Enabled:     true,
			MultihopTtl: uint32(s.cfg.MultihopTTL),
		}
	}

	if s.cfg.GracefulRestartSeconds > 0 {
		// LocalRestarting sets the Restart State bit in the OPEN message. GoBGP
		// then withholds the session paths until the peer End-of-RIB marker
		// arrives. When the session establishes without that marker, GoBGP
		// v4.7.0 starts a DeferralTime timer. At its expiry, softResetOut
		// clears LocalRestarting and sends the session paths to the peer.
		peer.GracefulRestart = &apipb.GracefulRestart{
			Enabled:         true,
			RestartTime:     s.cfg.GracefulRestartSeconds,
			DeferralTime:    s.cfg.GracefulRestartSeconds,
			LocalRestarting: s.retaining,
		}

		for _, afiSafi := range afiSafis {
			afiSafi.MpGracefulRestart = &apipb.MpGracefulRestart{
				Config: &apipb.MpGracefulRestartConfig{Enabled: true},
			}
		}
	}

	return peer, nil
}

func bfdAddress(address netip.Addr, iface string) netip.Addr {
	if address.Is6() && address.IsLinkLocalUnicast() && address.Zone() == "" {
		return address.WithZone(iface)
	}

	return address
}

func apiFamily(family Family) (*apipb.Family, error) {
	switch family {
	case FamilyIPv6Unicast:
		return &apipb.Family{Afi: apipb.Family_AFI_IP6, Safi: apipb.Family_SAFI_UNICAST}, nil
	default:
		slog.Warn(
			"unsupported BGP session family",
			"family",
			family,
			"err",
			errUnsupportedSessionFamily,
		)

		return nil, fmt.Errorf("%w: %d", errUnsupportedSessionFamily, family)
	}
}

// resetStoppedLocked clears the server, peer, and route state after Stop or
// StopRetaining ends the server. It does not change the kernel routes.
func (s *Session) resetStoppedLocked() {
	s.started = false
	s.connected = false
	s.retaining = false
	s.server = nil
	s.cancelWatch = nil
	s.fsmState = bgppkt.BGP_FSM_IDLE
	s.established = false
	s.gracefulRestart = false
	s.upSince = time.Time{}
	clear(s.accepted)
	clear(s.unresolved)
	clear(s.advertised)
	clear(s.retained)
}
