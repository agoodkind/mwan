package ibgp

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

	"goodkind.io/mwan/daemon/internal/bgp"
)

// PeerState represents the BGP session state of a single neighbor.
type PeerState struct {
	Address     string
	AFI         string // "ipv4" or "ipv6"
	State       string // "ESTABLISHED", "ACTIVE", "IDLE", etc.
	Established bool
	UpSince     int64
}

// Status holds aggregate BGP status.
type Status struct {
	Announcing   bool
	AnnouncingV4 bool
	AnnouncingV6 bool
	Peers        []PeerState
}

// bgpServerAPI is the narrow surface of *server.BgpServer that Speaker
// calls into. It exists so tests can swap in a fake and assert the
// GoBGP API requests we build (GR fields on Start, AllowGracefulRestart
// on Stop, MpGracefulRestart on AddPeer). The production constructor
// New wires the real *server.BgpServer; tests use newWithServer.
type bgpServerAPI interface {
	bgpServerPeering
	bgpServerRIB
}

// bgpServerPeering is the session surface: server lifecycle, peer
// configuration, and event watches.
type bgpServerPeering interface {
	Serve()
	StartBgp(ctx context.Context, r *apipb.StartBgpRequest) error
	StopBgp(ctx context.Context, r *apipb.StopBgpRequest) error
	AddPeer(ctx context.Context, r *apipb.AddPeerRequest) error
	AddPeerGroup(ctx context.Context, r *apipb.AddPeerGroupRequest) error
	AddDynamicNeighbor(ctx context.Context, r *apipb.AddDynamicNeighborRequest) error
	WatchEvent(
		ctx context.Context,
		callbacks server.WatchEventMessageCallbacks,
		opts ...server.WatchOption,
	) error
	ListPeer(ctx context.Context, r *apipb.ListPeerRequest, fn func(*apipb.Peer)) error
}

// bgpServerRIB is the table surface: paths announced, withdrawn, and read
// back out of the RIB.
type bgpServerRIB interface {
	AddPath(req apiutil.AddPathRequest) ([]apiutil.AddPathResponse, error)
	DeletePath(req apiutil.DeletePathRequest) error
	ListPath(r apiutil.ListPathRequest, fn func(prefix bgppkt.NLRI, paths []*apiutil.Path)) error
}

// Speaker wraps a GoBGP embedded server for programmatic route control.
type Speaker struct {
	cfg    bgp.Config
	log    *slog.Logger
	server bgpServerAPI
	fib    *bgp.FIB

	// newServer constructs the underlying GoBGP server. Production code
	// leaves this nil so Start defaults to server.NewBgpServer; tests
	// override it to inject a fake bgpServerAPI before Start runs.
	newServer func(log *slog.Logger) bgpServerAPI

	mu                sync.Mutex
	announcing        bool
	announcingV4      bool
	announcingV6      bool
	started           bool
	bgpStarted        bool
	ipv4Determined    bool
	ipv6Determined    bool
	ipv4PeersAdded    bool
	ipv6PeersAdded    bool
	dynPeersAdded     bool
	watchCancel       context.CancelFunc
	sweepArmed        bool
	startupGraceTimer sweepTimer
	afterFunc         func(time.Duration, func()) sweepTimer
}

type sweepTimer = bgp.SweepTimer

const (
	dynamicPeerGroupName        = "dynamic-neighbors"
	staleSweepStartupGraceDelay = 5 * time.Minute
)

var errSpeakerServerPanic = errors.New("bgp server panic")

// New constructs a stopped internal BGP Speaker from cfg and log during
// daemon API initialization.
//
// No sockets are opened and no GoBGP goroutines start until Start runs.
// Callers that install learned routes into kernel tables attach a bgp.FIB via
// SetFIB before calling Start.
//
// Example:
//
//	Input:  ASN 65001, RouterID 10.0.0.1, peer 10.0.0.2 in config.toml
//	Output: stopped Speaker ready for optional bgp.FIB attachment and Start.
func New(cfg bgp.Config, log *slog.Logger) *Speaker {
	return &Speaker{
		cfg:               cfg,
		log:               log,
		server:            nil,
		fib:               nil,
		newServer:         nil,
		mu:                sync.Mutex{},
		announcing:        false,
		announcingV4:      false,
		announcingV6:      false,
		started:           false,
		bgpStarted:        false,
		ipv4Determined:    false,
		ipv6Determined:    false,
		ipv4PeersAdded:    false,
		ipv6PeersAdded:    false,
		dynPeersAdded:     false,
		watchCancel:       nil,
		sweepArmed:        false,
		startupGraceTimer: nil,
		afterFunc:         nil,
	}
}

// SetFIB attaches a kernel route bgp.FIB to Speaker before Start so accepted
// best paths from internal BGP peers are programmed into kernel tables.
//
// Passing nil leaves learned-route installation disabled. SetFIB acquires
// Speaker.mu and performs no kernel I/O.
//
// Example:
//
//	Input:  bgp.FIB targeting kernel tables 100 and 101 attached before Start
//	Output: learned BGP paths install routes into tables 100 and 101.
func (s *Speaker) SetFIB(fib *bgp.FIB) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fib = fib
}

// Start launches the embedded GoBGP server goroutine and optionally begins
// peering during daemon startup.
//
// When cfg.RequireReady is true, Start defers StartBgp and peer creation
// until ReconcileForwarding receives a determined forwarding status. Calling
// Start on an already started speaker returns nil.
//
// Example:
//
//	Input:  daemon startup with ASN 65001 and peer 10.0.0.2 configured
//	Output: GoBGP server listening, peer added, and watch loop running.
func (s *Speaker) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		return nil
	}

	if s.newServer != nil {
		s.server = s.newServer(s.log)
	} else {
		logLevel := new(slog.LevelVar)
		logLevel.Set(slog.LevelInfo)
		s.server = server.NewBgpServer(server.LoggerOption(s.log, logLevel))
	}

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				recoveredErr := fmt.Errorf("%w: %v", errSpeakerServerPanic, recovered)
				s.log.ErrorContext(ctx, "bgp server panic", "error", recoveredErr)
			}
		}()
		s.server.Serve()
	}()

	s.started = true
	if s.cfg.RequireReady {
		s.log.InfoContext(
			ctx,
			"bgp speaker waiting for forwarding readiness before peering",
			"asn",
			s.cfg.ASN,
			"router_id",
			s.cfg.RouterID,
			"port",
			s.cfg.ListenPort,
		)

		return nil
	}

	if err := s.startBGPLocked(ctx); err != nil {
		s.started = false

		return err
	}

	if err := s.addConfiguredPeers(ctx); err != nil {
		return err
	}

	s.ipv4PeersAdded = true
	s.ipv6PeersAdded = true
	s.dynPeersAdded = true

	return nil
}

// SweepStale reconciles retained BGP routes against accepted best paths
// during periodic stale-route reconciliation in internal/api.
//
// It first re-applies current non-stale best paths from the GoBGP global
// table so routes removed during a peer flap recover, then delegates to
// bgp.FIB.SweepStale to prune routes absent from desired state. Returns nil
// when no bgp.FIB is attached.
//
// Example:
//
//	Input:  post-restart convergence timer fires after peer End-of-RIB
//	Output: stale BGP kernel routes removed and current best paths kept.
func (s *Speaker) SweepStale(ctx context.Context) error {
	s.reapplyBestPaths(ctx)
	s.mu.Lock()
	fib := s.fib
	s.mu.Unlock()
	if fib == nil {
		return nil
	}

	if err := fib.SweepStale(ctx); err != nil {
		s.log.WarnContext(ctx, "bgp: sweep stale FIB routes failed", "err", err)

		return fmt.Errorf("sweep stale BGP FIB routes: %w", err)
	}

	return nil
}

// Stop shuts down the embedded GoBGP server and cancels watches and startup
// timers during daemon shutdown.
//
// When GracefulRestart.Enabled is true, Stop passes AllowGracefulRestart to
// GoBGP so peers retain routes across a planned restart. Calling Stop on a
// stopped speaker returns nil.
//
// Example:
//
//	Input:  SIGTERM received by mwan-daemon during service shutdown
//	Output: watch loop stopped and GoBGP server shut down cleanly.
func (s *Speaker) Stop(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.started {
		return nil
	}

	if s.watchCancel != nil {
		s.watchCancel()
		s.watchCancel = nil
	}

	if s.bgpStarted {
		stopReq := &apipb.StopBgpRequest{}
		if s.cfg.GracefulRestart.Enabled {
			stopReq.AllowGracefulRestart = true
		}

		if err := s.server.StopBgp(ctx, stopReq); err != nil {
			s.log.ErrorContext(ctx, "stop bgp failed", "error", err)

			return fmt.Errorf("stop bgp: %w", err)
		}
	}

	if s.startupGraceTimer != nil {
		s.startupGraceTimer.Stop()
		s.startupGraceTimer = nil
	}

	s.started = false
	s.bgpStarted = false
	s.ipv4Determined = false
	s.ipv6Determined = false
	s.ipv4PeersAdded = false
	s.ipv6PeersAdded = false
	s.dynPeersAdded = false
	s.announcing = false
	s.announcingV4 = false
	s.announcingV6 = false
	s.log.Info("bgp speaker stopped")

	return nil
}

// AnnounceDefault originates all configured IPv4 and IPv6 default prefixes
// when manual route announcement or auto-announce runs.
//
// It delegates to SetDefaultAnnouncements(true, true) and returns
// errSpeakerNotStarted if GoBGP has not started yet.
//
// Example:
//
//	Input:  operator runs mwan-cli bgp announce on primary gateway
//	Output: speaker originates both 0.0.0.0/0 and ::/0 to internal peers.
func (s *Speaker) AnnounceDefault() error {
	return s.SetDefaultAnnouncements(true, true)
}

// WithdrawDefault withdraws all configured IPv4 and IPv6 default prefixes
// when an operator calls WithdrawRoutes or forwarding drops.
//
// It delegates to SetDefaultAnnouncements(false, false) and succeeds even if
// GoBGP has not started yet.
//
// Example:
//
//	Input:  operator runs mwan-cli bgp withdraw before maintenance
//	Output: speaker withdraws 0.0.0.0/0 and ::/0 from internal peers.
func (s *Speaker) WithdrawDefault() error {
	return s.SetDefaultAnnouncements(false, false)
}

// SetDefaultAnnouncements updates IPv4 and IPv6 default-route origination
// independently on the embedded GoBGP server.
//
// Withdrawing both families before GoBGP starts clears announcement flags
// and returns nil; requesting origination before GoBGP starts returns
// errSpeakerNotStarted.
//
// Example:
//
//	Input:  IPv4 true and IPv6 false after IPv6 uplink fails
//	Output: 0.0.0.0/0 remains announced while ::/0 is withdrawn.
func (s *Speaker) SetDefaultAnnouncements(ipv4, ipv6 bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.bgpStarted {
		if !ipv4 && !ipv6 {
			s.announcing = false
			s.announcingV4 = false
			s.announcingV6 = false

			return nil
		}

		return errSpeakerNotStarted
	}

	return s.reconcileAnnouncementsLocked(ipv4, ipv6, true, true)
}

// Status reads current announcement flags and per-peer GoBGP session state
// for gRPC GetBGPStatus and GetHealth handlers.
//
// Peer listing respects ctx cancellation and logs any GoBGP ListPeer error
// while returning the peers collected so far. When GoBGP has not started,
// Peers is nil.
//
// Example:
//
//	Input:  GetBGPStatus RPC queries speaker with one established peer
//	Output: Status listing peer 10.0.0.2 state ESTABLISHED and routes.
func (s *Speaker) Status(ctx context.Context) Status {
	s.mu.Lock()
	announcing := s.announcing
	announcingV4 := s.announcingV4
	announcingV6 := s.announcingV6
	started := s.started
	bgpStarted := s.bgpStarted
	s.mu.Unlock()

	status := Status{
		Announcing:   announcing,
		AnnouncingV4: announcingV4,
		AnnouncingV6: announcingV6,
		Peers:        nil,
	}
	if !started || !bgpStarted {
		return status
	}

	peers, _ := s.readPeers(ctx)
	status.Peers = peers

	return status
}

// Peers reads the current GoBGP neighbor list and reports read failures
// separately from a successful read with zero peers.
//
// Operational state providers call Peers on demand to distinguish an empty
// peer table from a stopped speaker or failed ListPeer RPC. When GoBGP has
// not started, Peers returns errSpeakerNotStarted.
//
// Example:
//
//	Input:  RESTCONF operational read queries started speaker with no neighbors
//	Output: empty slice and nil error.
func (s *Speaker) Peers(ctx context.Context) ([]PeerState, error) {
	s.mu.Lock()
	started := s.started
	bgpStarted := s.bgpStarted
	s.mu.Unlock()

	if !started || !bgpStarted {
		return nil, errSpeakerNotStarted
	}

	return s.readPeers(ctx)
}

// IsEstablished reports whether every configured BGP peer is in ESTABLISHED
// state for health checks and auto-announce gating.
//
// Returns false when GoBGP has not started, when no peers exist, or when
// any peer returned by Status is not established.
//
// Example:
//
//	Input:  readiness check with peer 10.0.0.2 in ESTABLISHED state
//	Output: true because at least one configured peer is established.
func (s *Speaker) IsEstablished(ctx context.Context) bool {
	status := s.Status(ctx)
	if len(status.Peers) == 0 {
		return false
	}

	for _, peer := range status.Peers {
		if !peer.Established {
			return false
		}
	}

	return true
}

func (s *Speaker) readPeers(ctx context.Context) ([]PeerState, error) {
	var peers []PeerState
	err := s.server.ListPeer(
		ctx,
		&apipb.ListPeerRequest{},
		func(peer *apipb.Peer) {
			// Established, UpSince and AFI are filled in below only for a peer
			// that reached the established state.
			peerState := PeerState{
				Address:     peerAddress(peer),
				State:       peer.GetState().GetSessionState().String(),
				AFI:         "",
				Established: false,
				UpSince:     0,
			}

			if peer.GetState().GetSessionState() == apipb.PeerState_SESSION_STATE_ESTABLISHED {
				peerState.Established = true
				if peer.GetTimers() != nil && peer.GetTimers().GetState() != nil {
					peerState.UpSince = peer.GetTimers().GetState().GetUptime().GetSeconds()
				}
			}

			for _, af := range peer.GetAfiSafis() {
				if af.GetConfig() != nil && af.GetConfig().GetFamily() != nil {
					if af.GetConfig().GetFamily().GetAfi() == apipb.Family_AFI_IP6 {
						peerState.AFI = "ipv6"
					} else {
						peerState.AFI = "ipv4"
					}
				}
			}

			if peerState.AFI == "" {
				peerState.AFI = "ipv4"
			}

			peers = append(peers, peerState)
		},
	)
	if err != nil {
		s.log.ErrorContext(ctx, "list peers failed", "error", err)

		return peers, fmt.Errorf("list peers: %w", err)
	}

	return peers, nil
}

func (s *Speaker) handlePeerUpdate(
	ctx context.Context,
	event *apiutil.WatchEventMessage_PeerEvent,
) {
	if event.Type != apiutil.PEER_EVENT_STATE {
		return
	}

	peer := event.Peer.State.NeighborAddress.String()
	if event.Peer.State.SessionState == bgppkt.BGP_FSM_ESTABLISHED {
		s.handleEstablishedPeer(ctx, peer)

		return
	}

	s.handlePeerDown(ctx, peer)
}

func (s *Speaker) handleEstablishedPeer(ctx context.Context, peer string) {
	s.log.InfoContext(ctx, "bgp peer established", "peer", peer)
	if s.cfg.RequireReady || !s.IsEstablished(ctx) {
		return
	}

	if err := s.AnnounceDefault(); err != nil {
		s.log.ErrorContext(ctx, "bgp auto-announce failed", "error", err)

		return
	}

	s.log.InfoContext(ctx, "bgp routes announced (all peers established)")
}

func (s *Speaker) handleBestPaths(ctx context.Context, paths []*apiutil.Path) {
	if s.fib == nil {
		return
	}

	for _, path := range paths {
		s.applyBestPath(ctx, path)
	}
}

// applyBestPath converts one accepted best path into a bgp.FIB event and
// applies it. Paths without a peer address are locally originated
// announcements and never touch the kernel.
func (s *Speaker) applyBestPath(ctx context.Context, path *apiutil.Path) {
	if s.fib == nil {
		return
	}

	if path == nil || !learnedRouteFamily(path.Family) || path.Nlri == nil {
		return
	}

	if !path.PeerAddress.IsValid() {
		return
	}

	peer := path.PeerAddress.String()
	prefix, err := netip.ParsePrefix(path.Nlri.String())
	if err != nil {
		s.log.WarnContext(
			ctx,
			"ignore BGP best path with invalid prefix",
			"peer",
			peer,
			"error",
			err,
		)

		return
	}

	if prefix.Bits() == 0 {
		s.log.DebugContext(ctx, "ignore learned default route", "peer", peer, "prefix", prefix)

		return
	}

	event := bgp.PathEvent{
		Peer:      peer,
		Prefix:    prefix,
		NextHop:   netip.Addr{},
		Withdrawn: path.Withdrawal,
	}
	if !path.Withdrawal {
		nextHop, err := bestPathNextHop(path)
		if err != nil {
			s.log.WarnContext(
				ctx,
				"ignore BGP best path with invalid next hop",
				"peer",
				peer,
				"prefix",
				prefix,
				"error",
				err,
			)

			return
		}

		event.NextHop = nextHop
		coversConnected, err := s.fib.CoversConnected(ctx, prefix)
		if err != nil {
			s.log.ErrorContext(
				ctx,
				"reconcile BGP best path failed",
				"peer",
				peer,
				"prefix",
				prefix,
				"error",
				err,
			)

			return
		}

		if coversConnected {
			s.log.DebugContext(
				ctx,
				"ignore learned prefix matching or covering connected network",
				"peer",
				peer,
				"prefix",
				prefix,
			)

			return
		}
	}

	if err := s.fib.Apply(ctx, event); err != nil {
		s.log.ErrorContext(
			ctx,
			"reconcile BGP best path failed",
			"peer",
			peer,
			"prefix",
			prefix,
			"error",
			err,
		)
	}
}

func learnedRouteFamily(family bgppkt.Family) bool {
	return family == bgppkt.RF_IPv4_UC || family == bgppkt.RF_IPv6_UC
}

// reapplyBestPaths re-applies the table's current best paths into the bgp.FIB.
// The watch reports only best-path changes, and a peer flap deletes that
// peer's kernel routes; when the session comes back re-announcing a path
// identical to the one the table retained, no change event fires and the
// deleted routes stay missing until the process restarts. Re-applying from
// the table on each sweep heals that within one sweep interval, and the
// installs are idempotent kernel replaces. Stale paths are skipped so a
// currently-down peer's retained paths do not resurrect routes the
// peer-down handler removed on purpose.
func (s *Speaker) reapplyBestPaths(ctx context.Context) {
	s.mu.Lock()
	started := s.started
	bgpStarted := s.bgpStarted
	srv := s.server
	fib := s.fib
	s.mu.Unlock()
	if !started || !bgpStarted || srv == nil || fib == nil {
		return
	}

	for _, family := range [...]bgppkt.Family{bgppkt.RF_IPv4_UC, bgppkt.RF_IPv6_UC} {
		s.reapplyFamilyBestPaths(ctx, srv, family)
	}
}

func (s *Speaker) reapplyFamilyBestPaths(
	ctx context.Context,
	srv bgpServerRIB,
	family bgppkt.Family,
) {
	request := apiutil.ListPathRequest{
		TableType:      apipb.TableType_TABLE_TYPE_GLOBAL,
		Name:           "",
		Family:         family,
		Prefixes:       nil,
		SortType:       0,
		EnableFiltered: false,
	}
	err := srv.ListPath(
		request,
		func(_ bgppkt.NLRI, paths []*apiutil.Path) {
			for _, path := range paths {
				if path == nil || path.Family != family || !path.Best || path.Stale ||
					path.Withdrawal {
					continue
				}

				s.applyBestPath(ctx, path)
			}
		},
	)
	if err != nil {
		s.log.ErrorContext(ctx, "list BGP best paths failed", "error", err)
	}
}

func bestPathNextHop(path *apiutil.Path) (netip.Addr, error) {
	addr, err := bgp.BestPathNextHop(path)
	if err != nil {
		slog.Warn("bgp: resolve best path next hop failed", "err", err)

		return netip.Addr{}, fmt.Errorf("best path next hop: %w", err)
	}

	return addr, nil
}

func (s *Speaker) handlePeerDown(ctx context.Context, peer string) {
	s.mu.Lock()
	fib := s.fib
	s.mu.Unlock()
	if fib == nil {
		return
	}

	if err := fib.WithdrawPeer(ctx, peer); err != nil {
		s.log.ErrorContext(ctx, "withdraw BGP peer routes failed", "peer", peer, "error", err)
	}
}

func (s *Speaker) addConfiguredPeers(ctx context.Context) error {
	if err := s.addLegacyPeers(ctx); err != nil {
		return err
	}

	return s.addDynamicPeers(ctx)
}

func (s *Speaker) addLegacyPeers(ctx context.Context) error {
	if err := s.addIPv4NeighborsLocked(ctx); err != nil {
		return err
	}

	return s.addIPv6NeighborsLocked(ctx)
}

func (s *Speaker) addPeer(ctx context.Context, addr string, ipv6 bool) error {
	peer := &apipb.Peer{
		Conf: &apipb.PeerConf{
			NeighborAddress: addr,
			PeerAsn:         s.cfg.ASN, // iBGP
		},
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{
				KeepaliveInterval: uint64(s.cfg.KeepaliveSeconds),
				HoldTime:          uint64(s.cfg.HoldSeconds),
			},
		},
		AfiSafis: []*apipb.AfiSafi{},
	}

	if s.cfg.GracefulRestart.Enabled {
		peer.GracefulRestart = &apipb.GracefulRestart{
			Enabled:             true,
			RestartTime:         s.cfg.GracefulRestart.RestartTime,
			NotificationEnabled: s.cfg.GracefulRestart.NotificationEnabled,
		}
	}

	afiSafi := &apipb.AfiSafi{
		Config: &apipb.AfiSafiConfig{
			Family:  &apipb.Family{Safi: apipb.Family_SAFI_UNICAST},
			Enabled: true,
		},
	}
	if ipv6 {
		afiSafi.Config.Family.Afi = apipb.Family_AFI_IP6
	} else {
		afiSafi.Config.Family.Afi = apipb.Family_AFI_IP
	}

	if s.cfg.GracefulRestart.Enabled {
		afiSafi.MpGracefulRestart = &apipb.MpGracefulRestart{
			Config: &apipb.MpGracefulRestartConfig{Enabled: true},
		}
	}

	peer.AfiSafis = append(peer.AfiSafis, afiSafi)

	if err := s.server.AddPeer(ctx, &apipb.AddPeerRequest{Peer: peer}); err != nil {
		s.log.ErrorContext(ctx, "add bgp peer api failed", "peer", addr, "error", err)

		return fmt.Errorf("add peer: %w", err)
	}

	return nil
}

func (s *Speaker) addDynamicPeers(ctx context.Context) error {
	if len(s.cfg.DynamicNeighborPrefixes) == 0 {
		return nil
	}

	peerGroup := &apipb.PeerGroup{
		Conf: &apipb.PeerGroupConf{
			PeerAsn:       s.cfg.ASN,
			PeerGroupName: dynamicPeerGroupName,
		},
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{
				KeepaliveInterval: uint64(s.cfg.KeepaliveSeconds),
				HoldTime:          uint64(s.cfg.HoldSeconds),
			},
		},
		Transport: &apipb.Transport{PassiveMode: true},
		AfiSafis: []*apipb.AfiSafi{
			dynamicPeerGroupAfiSafi(apipb.Family_AFI_IP, s.cfg.GracefulRestart.Enabled),
			dynamicPeerGroupAfiSafi(apipb.Family_AFI_IP6, s.cfg.GracefulRestart.Enabled),
		},
	}
	if s.cfg.GracefulRestart.Enabled {
		peerGroup.GracefulRestart = &apipb.GracefulRestart{
			Enabled:             true,
			RestartTime:         s.cfg.GracefulRestart.RestartTime,
			NotificationEnabled: s.cfg.GracefulRestart.NotificationEnabled,
		}
	}

	if err := s.server.AddPeerGroup(
		ctx,
		&apipb.AddPeerGroupRequest{PeerGroup: peerGroup},
	); err != nil {
		s.log.ErrorContext(
			ctx,
			"add dynamic BGP peer group failed",
			"dynamic_neighbor_prefixes",
			s.cfg.DynamicNeighborPrefixes,
			"error",
			err,
		)

		return fmt.Errorf("add dynamic BGP peer group: %w", err)
	}

	for _, prefix := range s.cfg.DynamicNeighborPrefixes {
		request := &apipb.AddDynamicNeighborRequest{
			DynamicNeighbor: &apipb.DynamicNeighbor{
				Prefix:    prefix.String(),
				PeerGroup: dynamicPeerGroupName,
			},
		}
		if err := s.server.AddDynamicNeighbor(ctx, request); err != nil {
			s.log.ErrorContext(
				ctx,
				"add dynamic BGP neighbor failed",
				"dynamic_neighbor_prefix",
				prefix,
				"error",
				err,
			)

			return fmt.Errorf("add dynamic BGP neighbor %s: %w", prefix, err)
		}
	}

	return nil
}

func dynamicPeerGroupAfiSafi(afi apipb.Family_Afi, gracefulRestartEnabled bool) *apipb.AfiSafi {
	afiSafi := &apipb.AfiSafi{
		Config: &apipb.AfiSafiConfig{
			Family:  &apipb.Family{Afi: afi, Safi: apipb.Family_SAFI_UNICAST},
			Enabled: true,
		},
	}
	if gracefulRestartEnabled {
		afiSafi.MpGracefulRestart = &apipb.MpGracefulRestart{
			Config: &apipb.MpGracefulRestartConfig{Enabled: true},
		}
	}

	return afiSafi
}

func (s *Speaker) armSweepAfterStartupLocked() {
	if s.fib == nil {
		return
	}

	// Dynamic peers have no configured set, so one established peer cannot prove
	// the others are absent. A slow passive peer's retained routes must survive
	// until the full grace expires.
	s.scheduleSweepArm(staleSweepStartupGraceDelay)
}

func (s *Speaker) scheduleSweepArm(delay time.Duration) {
	arm := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.started || s.fib == nil || s.sweepArmed {
			return
		}

		s.fib.ArmSweep()
		s.sweepArmed = true
	}
	if s.afterFunc != nil {
		s.startupGraceTimer = s.afterFunc(delay, arm)

		return
	}

	s.startupGraceTimer = time.AfterFunc(delay, arm)
}

func parsePrefix(s string) (netip.Prefix, error) {
	pfx, err := netip.ParsePrefix(s)
	if err != nil {
		slog.Warn("bgp: parse prefix failed", "err", err, "input", s)

		return netip.Prefix{}, fmt.Errorf("parse prefix %q: %w", s, err)
	}

	return pfx, nil
}

func (s *Speaker) addIPv4Path(prefix string) error {
	pfx, err := parsePrefix(prefix)
	if err != nil {
		return err
	}

	nlri, err := bgppkt.NewIPAddrPrefix(pfx)
	if err != nil {
		s.log.Error("create ipv4 nlri failed", "prefix", prefix, "error", err)

		return fmt.Errorf("new ipaddr prefix: %w", err)
	}

	routerID, err := netip.ParseAddr(s.cfg.RouterID)
	if err != nil {
		s.log.Error("parse bgp router id failed", "router_id", s.cfg.RouterID, "error", err)

		return fmt.Errorf("parse router id: %w", err)
	}

	nextHopAttr, err := bgppkt.NewPathAttributeNextHop(routerID)
	if err != nil {
		s.log.Error("create ipv4 nexthop failed", "router_id", s.cfg.RouterID, "error", err)

		return fmt.Errorf("new nexthop: %w", err)
	}

	origin := bgppkt.NewPathAttributeOrigin(0) // IGP

	path := &apiutil.Path{
		Family: bgppkt.RF_IPv4_UC,
		Nlri:   nlri,
		Attrs:  []bgppkt.PathAttributeInterface{origin, nextHopAttr},
	}

	if _, err := s.server.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{path},
	}); err != nil {
		return fmt.Errorf("add ipv4 path: %w", err)
	}

	return nil
}

func (s *Speaker) deleteIPv4Path(prefix string) error {
	pfx, err := parsePrefix(prefix)
	if err != nil {
		return err
	}

	nlri, err := bgppkt.NewIPAddrPrefix(pfx)
	if err != nil {
		s.log.Error("create ipv4 nlri failed", "prefix", prefix, "error", err)

		return fmt.Errorf("new ipaddr prefix: %w", err)
	}

	path := &apiutil.Path{
		Family:     bgppkt.RF_IPv4_UC,
		Nlri:       nlri,
		Withdrawal: true,
	}

	if err := s.server.DeletePath(apiutil.DeletePathRequest{
		Paths: []*apiutil.Path{path},
	}); err != nil {
		return fmt.Errorf("delete ipv4 path: %w", err)
	}

	return nil
}

func (s *Speaker) addIPv6Path(prefix string) error {
	pfx, err := parsePrefix(prefix)
	if err != nil {
		return err
	}

	nlri, err := bgppkt.NewIPAddrPrefix(pfx)
	if err != nil {
		s.log.Error("create ipv6 nlri failed", "prefix", prefix, "error", err)

		return fmt.Errorf("new ipaddr prefix: %w", err)
	}

	// Use explicit IPv6 next-hop if configured, otherwise fall back to RouterID.
	// RFC 2545 requires an IPv6 next-hop for IPv6 unicast MP_REACH_NLRI.
	// GoBGP will convert an IPv4 RouterID to ::ffff:x.x.x.x which some FRR
	// versions may not install as a usable route.
	nhStr := s.cfg.NextHopV6
	if nhStr == "" {
		nhStr = s.cfg.RouterID
	}

	nextHop, err := netip.ParseAddr(nhStr)
	if err != nil {
		s.log.Error("parse ipv6 nexthop failed", "next_hop", nhStr, "error", err)

		return fmt.Errorf("parse ipv6 next-hop %q: %w", nhStr, err)
	}

	origin := bgppkt.NewPathAttributeOrigin(0) // IGP

	mpReach, err := bgppkt.NewPathAttributeMpReachNLRI(
		bgppkt.RF_IPv6_UC,
		[]bgppkt.PathNLRI{{NLRI: nlri}},
		nextHop,
	)
	if err != nil {
		s.log.Error("create ipv6 mp reach failed", "prefix", prefix, "error", err)

		return fmt.Errorf("new mp reach: %w", err)
	}

	path := &apiutil.Path{
		Family: bgppkt.RF_IPv6_UC,
		Nlri:   nlri,
		Attrs:  []bgppkt.PathAttributeInterface{origin, mpReach},
	}

	if _, err := s.server.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{path},
	}); err != nil {
		return fmt.Errorf("add ipv6 path: %w", err)
	}

	return nil
}

func (s *Speaker) deleteIPv6Path(prefix string) error {
	pfx, err := parsePrefix(prefix)
	if err != nil {
		return err
	}

	nlri, err := bgppkt.NewIPAddrPrefix(pfx)
	if err != nil {
		s.log.Error("create ipv6 nlri failed", "prefix", prefix, "error", err)

		return fmt.Errorf("new ipaddr prefix: %w", err)
	}

	path := &apiutil.Path{
		Family:     bgppkt.RF_IPv6_UC,
		Nlri:       nlri,
		Withdrawal: true,
	}

	if err := s.server.DeletePath(apiutil.DeletePathRequest{
		Paths: []*apiutil.Path{path},
	}); err != nil {
		return fmt.Errorf("delete ipv6 path: %w", err)
	}

	return nil
}

// peerAddress returns the address of the router on the other end of a
// session. GoBGP fills the session state's address for every peer but
// leaves the configured address zero for a dynamic neighbor, which it
// accepted from a prefix rather than an explicit entry; reading the
// configured one reported those sessions as the zero address.
func peerAddress(peer *apipb.Peer) string {
	sessionAddress := peer.GetState().GetNeighborAddress()
	if _, err := netip.ParseAddr(sessionAddress); err == nil {
		return sessionAddress
	}

	return peer.GetConf().GetNeighborAddress()
}
