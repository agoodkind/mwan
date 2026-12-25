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
	"goodkind.io/mwan/daemon/internal/notify"
)

// PeerState represents the BGP session state of a single neighbor.
type PeerState struct {
	Address       string
	AFI           string // "ipv4" or "ipv6"
	State         string // "ESTABLISHED", "ACTIVE", "IDLE", etc.
	Established   bool
	UpSince       int64
	BFDConfigured bool
	BFDState      string // "UP", "DOWN", "INIT", "ADMIN_DOWN", etc.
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
	bgpServerDynamicPeering
	bgpServerRIB
}

// bgpServerPeering is the session surface: server lifecycle, static peer
// configuration, and event watches.
type bgpServerPeering interface {
	Serve()
	StartBgp(ctx context.Context, r *apipb.StartBgpRequest) error
	StopBgp(ctx context.Context, r *apipb.StopBgpRequest) error
	AddPeer(ctx context.Context, r *apipb.AddPeerRequest) error
	DeletePeer(ctx context.Context, r *apipb.DeletePeerRequest) error
	UpdatePeer(
		ctx context.Context,
		r *apipb.UpdatePeerRequest,
	) (*apipb.UpdatePeerResponse, error)
	WatchEvent(
		ctx context.Context,
		callbacks server.WatchEventMessageCallbacks,
		opts ...server.WatchOption,
	) error
	ListPeer(ctx context.Context, r *apipb.ListPeerRequest, fn func(*apipb.Peer)) error
}

// bgpServerDynamicPeering is the peer-group and dynamic-neighbor surface.
type bgpServerDynamicPeering interface {
	AddPeerGroup(ctx context.Context, r *apipb.AddPeerGroupRequest) error
	UpdatePeerGroup(
		ctx context.Context,
		r *apipb.UpdatePeerGroupRequest,
	) (*apipb.UpdatePeerGroupResponse, error)
	DeletePeerGroup(ctx context.Context, r *apipb.DeletePeerGroupRequest) error
	AddDynamicNeighbor(ctx context.Context, r *apipb.AddDynamicNeighborRequest) error
	DeleteDynamicNeighbor(ctx context.Context, r *apipb.DeleteDynamicNeighborRequest) error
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
	cfg       bgp.Config
	log       *slog.Logger
	server    bgpServerAPI
	fib       *bgp.FIB
	routeSink bgp.LearnedRouteSink
	alerts    notify.Notifier

	// newServer constructs the underlying GoBGP server. Production code
	// leaves this nil so Start defaults to server.NewBgpServer; tests
	// override it to inject a fake bgpServerAPI before Start runs.
	newServer func(log *slog.Logger) bgpServerAPI

	mu                  sync.Mutex
	announcing          bool
	announcingV4        bool
	announcingV6        bool
	started             bool
	bgpStarted          bool
	ipv4Determined      bool
	ipv6Determined      bool
	ipv4PeersAdded      bool
	ipv6PeersAdded      bool
	dynPeersAdded       bool
	watchCancel         context.CancelFunc
	sweepArmed          bool
	startupGraceTimer   sweepTimer
	dynamicRestartTimer sweepTimer
	afterFunc           func(time.Duration, func()) sweepTimer
	eorReceived         map[eorKey]struct{}
	learnedRoutes       map[netip.Prefix]bgp.LearnedRoute
	bfdAlertPeers       map[string]struct{}
}

type eorKey struct {
	peer   string
	family bgppkt.Family
}

type sweepTimer = bgp.SweepTimer

const dynamicPeerGroupName = "dynamic-neighbors"

var errSpeakerServerPanic = errors.New("bgp server panic")

// New builds a stopped internal BGP Speaker from
// cfg and log.
//
// Callstack: start > bgp > [speaker] > GoBGP
//
// Called by:
//
//	api.NewBGPSpeaker -> newBGPSpeaker
//	(speaker.go)
//
// Calls:
//   - none (returns Speaker struct)
//
// What it does:
//  1. Stores cfg and log without opening sockets
//     or launching GoBGP goroutines yet.
//
// Example:
//
//	ASN 65001 and peer 10.0.0.2 produce a stopped
//	Speaker ready for SetFIB and Start.
func New(cfg bgp.Config, log *slog.Logger) *Speaker {
	return &Speaker{
		cfg:                 cfg,
		log:                 log,
		server:              nil,
		fib:                 nil,
		routeSink:           nil,
		alerts:              nil,
		newServer:           nil,
		mu:                  sync.Mutex{},
		announcing:          false,
		announcingV4:        false,
		announcingV6:        false,
		started:             false,
		bgpStarted:          false,
		ipv4Determined:      false,
		ipv6Determined:      false,
		ipv4PeersAdded:      false,
		ipv6PeersAdded:      false,
		dynPeersAdded:       false,
		watchCancel:         nil,
		sweepArmed:          false,
		startupGraceTimer:   nil,
		dynamicRestartTimer: nil,
		afterFunc:           nil,
		eorReceived:         make(map[eorKey]struct{}),
		learnedRoutes:       make(map[netip.Prefix]bgp.LearnedRoute),
		bfdAlertPeers:       make(map[string]struct{}),
	}
}

// SetFIB attaches a kernel route FIB so accepted
// BGP best paths program into kernel tables.
//
// Callstack: start > bgp > [fib] > kernel
//
// Called by:
//
//	api.NewBGPSpeaker -> configureBGPFIB
//	(fib_reconciler.go)
//
// Calls:
//   - none (stores FIB pointer)
//
// What it does:
//  1. Stores fib under the speaker mutex without
//     performing kernel I/O; nil keeps FIB off.
//
// Example:
//
//	Attaching a FIB for tables 100 and 101 lets
//	learned paths install into those tables.
func (s *Speaker) SetFIB(fib *bgp.FIB) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fib = fib
}

// Start launches the embedded GoBGP server and
// optionally adds configured peers.
//
// Callstack: start > bgp > [speaker] > GoBGP
//
// Called by:
//
//	api.NewBGPSpeaker (listener.go)
//
// Calls:
//   - server.NewBgpServer, server.Serve (in gobgp)
//   - startBGPLocked (forwarding.go)
//   - addConfiguredPeers (speaker.go)
//
// What it does:
//  1. Returns nil if already started.
//  2. Spawns the GoBGP Serve goroutine.
//  3. If RequireReady is true, waits for
//     ReconcileForwarding; else starts BGP and
//     adds configured peers right away.
//
// Example:
//
//	Startup with ASN 65001 and peer 10.0.0.2
//	starts GoBGP and adds the configured peer.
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

// SweepStale re-applies live best paths and
// prunes stale learned routes from kernel FIBs.
//
// Callstack: bgp > fib > [sweep] > kernel
//
// Called by:
//
//	fibReconciler (fib_reconciler.go)
//
// Calls:
//   - reapplyBestPaths (speaker.go)
//   - fib.SweepStale (in bgp)
//
// What it does:
//  1. Re-applies current non-stale best paths
//     from the GoBGP global table.
//  2. Returns nil if no FIB is attached.
//  3. Prunes kernel routes absent from desired
//     state.
//
// Example:
//
//	After peer End-of-RIB, SweepStale removes
//	stale kernel routes and keeps live paths.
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

// Stop shuts down GoBGP, cancels watches, and
// stops startup grace timers.
//
// Callstack: stop > bgp > [speaker] > GoBGP
//
// Called by:
//
//	BGPService -> newBGPStopFunc (service.go)
//
// Calls:
//   - server.StopBgp (in gobgp)
//
// What it does:
//  1. Returns nil when already stopped.
//  2. Cancels event watches and stops GoBGP with
//     AllowGracefulRestart when configured.
//  3. Stops grace timers and clears local flags.
//
// Example:
//
//	SIGTERM stops the event watch and shuts down
//	the embedded GoBGP speaker cleanly.
func (s *Speaker) Stop(ctx context.Context) error {
	s.mu.Lock()

	if !s.started {
		s.mu.Unlock()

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
			s.mu.Unlock()
			s.log.ErrorContext(ctx, "stop bgp failed", "error", err)

			return fmt.Errorf("stop bgp: %w", err)
		}
	}

	if s.startupGraceTimer != nil {
		s.startupGraceTimer.Stop()
		s.startupGraceTimer = nil
	}

	if s.dynamicRestartTimer != nil {
		s.dynamicRestartTimer.Stop()
		s.dynamicRestartTimer = nil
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
	s.sweepArmed = false
	clear(s.eorReceived)
	clear(s.learnedRoutes)
	clear(s.bfdAlertPeers)
	sink := s.routeSink
	s.mu.Unlock()

	if sink != nil {
		sink.SetLearnedRoutes(nil)
	}

	s.log.Info("bgp speaker stopped")

	return nil
}

// AnnounceDefault originates all configured IPv4
// and IPv6 default prefixes via GoBGP.
//
// Callstack: api / bgp > [announce] > GoBGP
//
// Called by:
//
//	api.Server.AnnounceRoutes (daemon_rpc.go)
//	handleEstablishedPeer (speaker.go)
//
// Calls:
//   - SetDefaultAnnouncements (speaker.go)
//
// What it does:
//  1. Requests origination of both IPv4 and IPv6
//     default routes.
//
// Example:
//
//	mwan-cli bgp announce originates 0.0.0.0/0
//	and ::/0 to internal BGP peers.
func (s *Speaker) AnnounceDefault() error {
	return s.SetDefaultAnnouncements(true, true)
}

// WithdrawDefault withdraws all configured IPv4
// and IPv6 default prefixes from GoBGP.
//
// Callstack: stop / api > [withdraw] > GoBGP
//
// Called by:
//
//	BGPService -> newBGPStopFunc (service.go)
//	api.Server.WithdrawRoutes (daemon_rpc.go)
//
// Calls:
//   - SetDefaultAnnouncements (speaker.go)
//
// What it does:
//  1. Withdraws both IPv4 and IPv6 defaults;
//     succeeds even before GoBGP starts.
//
// Example:
//
//	mwan-cli bgp withdraw removes 0.0.0.0/0 and
//	::/0 from internal peers before maintenance.
func (s *Speaker) WithdrawDefault() error {
	return s.SetDefaultAnnouncements(false, false)
}

// SetDefaultAnnouncements updates IPv4 and IPv6
// default-route origination independently.
//
// Callstack: api / bgp > [defaults] > GoBGP
//
// Called by:
//
//	AnnounceDefault, WithdrawDefault (speaker.go)
//
// Calls:
//   - reconcileAnnouncementsLocked
//     (forwarding.go)
//
// What it does:
//  1. If GoBGP is not started, clears flags when
//     withdrawing both or returns an error.
//  2. Reconciles IPv4 and IPv6 default paths on
//     the GoBGP RIB.
//
// Example:
//
//	IPv4 true and IPv6 false keeps 0.0.0.0/0
//	announced while withdrawing ::/0.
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

// Status reads announcement flags and per-peer
// BGP session state from GoBGP.
//
// Callstack: api > gRPC > [BGP status] > GoBGP
//
// Called by:
//
//	api.Server.buildHealthResponse (daemon_rpc.go)
//	api.Server.buildBGPStatus (daemon_rpc.go)
//	IsEstablished (speaker.go)
//
// Calls:
//   - readPeers (speaker.go)
//
// What it does:
//  1. Snapshots announcement flags under mutex.
//  2. Reads live peers from GoBGP when started;
//     leaves Peers nil before startup.
//
// Example:
//
//	GetBGPStatus reads Status and reports peer
//	10.0.0.2 in ESTABLISHED state.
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

// Peers reads the live GoBGP neighbor list and
// returns read errors explicitly.
//
// Callstack: restconf > [BGP peers] > GoBGP
//
// Called by:
//
//	atomicBGPPeerReader (service.go)
//
// Calls:
//   - readPeers (speaker.go)
//
// What it does:
//  1. Returns errSpeakerNotStarted before GoBGP
//     starts.
//  2. Queries GoBGP ListPeer and returns peer
//     states plus any read error.
//
// Example:
//
//	RESTCONF reads a started speaker with zero
//	neighbors and receives an empty slice.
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

// IsEstablished reports whether every configured
// BGP peer is in ESTABLISHED state.
//
// Callstack: api / bgp > [established] > GoBGP
//
// Called by:
//
//	api.Server.buildHealthResponse (daemon_rpc.go)
//	api.Server.buildBGPStatus (daemon_rpc.go)
//	handleEstablishedPeer (speaker.go)
//
// Calls:
//   - Status (speaker.go)
//
// What it does:
//  1. Reads current peer states via Status.
//  2. Returns false when no peers exist or any
//     peer is not established.
//
// Example:
//
//	When peer 10.0.0.2 is ESTABLISHED, returns
//	true for health and auto-announce checks.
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
			bfdConfigured := peer.GetBfd().GetEnabled()
			bfdState := ""
			if bfdConfigured {
				bfdState = formatBFDState(peer.GetState().GetBfdState().GetSessionState())
			}

			// Established, UpSince and AFI are filled in below only for a peer
			// that reached the established state.
			peerState := PeerState{
				Address:       peerAddress(peer),
				State:         peer.GetState().GetSessionState().String(),
				AFI:           "",
				Established:   false,
				UpSince:       0,
				BFDConfigured: bfdConfigured,
				BFDState:      bfdState,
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

	s.evaluateBFDAlerts(ctx, peers)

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
		s.CheckBFDAlerts(ctx)

		return
	}

	s.handlePeerDown(ctx, peer)
	s.CheckBFDAlerts(ctx)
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
	s.recordLearnedBestPaths(ctx, paths)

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
	s.withdrawLearnedPeerRoutes(peer)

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

func (s *Speaker) addPeer(ctx context.Context, neighbor bgp.NeighborConfig, ipv6 bool) error {
	localRestarting := s.cfg.PreservedForwarding.IPv4
	if ipv6 {
		localRestarting = s.cfg.PreservedForwarding.IPv6
	}

	return s.addPeerWithRestart(ctx, neighbor, ipv6, localRestarting)
}

func (s *Speaker) addPeerWithRestart(
	ctx context.Context,
	neighbor bgp.NeighborConfig,
	ipv6 bool,
	localRestarting bool,
) error {
	peer := s.buildPeer(neighbor, ipv6, localRestarting)

	if err := s.server.AddPeer(ctx, &apipb.AddPeerRequest{Peer: peer}); err != nil {
		s.log.ErrorContext(ctx, "add bgp peer api failed", "peer", neighbor.Address, "error", err)

		return fmt.Errorf("add peer: %w", err)
	}

	return nil
}

func (s *Speaker) buildPeer(
	neighbor bgp.NeighborConfig,
	ipv6 bool,
	localRestarting bool,
) *apipb.Peer {
	addr := peerAddressForConfig(neighbor)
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

	if neighbor.Interface != "" {
		peer.Transport = &apipb.Transport{
			BindInterface: neighbor.Interface,
		}
	}

	if neighbor.BFD != nil {
		peer.Bfd = bfdPeerConfig(neighbor.BFD)
	}

	if s.cfg.GracefulRestart.Enabled {
		peer.GracefulRestart = &apipb.GracefulRestart{
			Enabled:             true,
			RestartTime:         s.cfg.GracefulRestart.RestartTime,
			DeferralTime:        s.cfg.GracefulRestart.RestartTime,
			NotificationEnabled: s.cfg.GracefulRestart.NotificationEnabled,
			LocalRestarting:     localRestarting,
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

	return peer
}

func (s *Speaker) addDynamicPeers(ctx context.Context) error {
	if len(s.cfg.DynamicNeighborPrefixes) == 0 {
		return nil
	}

	// GoBGP v4.12.0 parses LocalRestarting on PeerGroup, but
	// newDynamicPeer calls OverwriteNeighborConfigWithPeerGroup,
	// which copies GracefulRestart.Config and omits
	// GracefulRestart.State.LocalRestarting. Setting
	// LocalRestarting on the peer group here takes effect once
	// upstream GoBGP copies that field to dynamic neighbors.
	localRestarting := s.dynamicLocalRestarting()
	peerGroup := s.dynamicPeerGroup(localRestarting)
	if s.cfg.GracefulRestart.Enabled {
		s.log.WarnContext(
			ctx,
			"dynamic BGP neighbors drop routes on restart until GoBGP copies LocalRestarting from peer groups",
			"dynamic_neighbor_prefixes",
			s.cfg.DynamicNeighborPrefixes,
		)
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

	if localRestarting && s.cfg.GracefulRestart.RestartTime > 0 {
		s.scheduleDynamicRestartClearLocked(
			context.WithoutCancel(ctx),
			time.Duration(s.cfg.GracefulRestart.RestartTime)*time.Second,
		)
	}

	return nil
}

func (s *Speaker) dynamicLocalRestarting() bool {
	if !s.cfg.GracefulRestart.Enabled {
		return false
	}

	if !s.cfg.PreservedForwarding.IPv4 && !s.cfg.PreservedForwarding.IPv6 {
		return false
	}

	if len(s.cfg.Announce.IPv4) > 0 && !s.cfg.PreservedForwarding.IPv4 {
		return false
	}

	if len(s.cfg.Announce.IPv6) > 0 && !s.cfg.PreservedForwarding.IPv6 {
		return false
	}

	return true
}

func (s *Speaker) dynamicPeerGroup(localRestarting bool) *apipb.PeerGroup {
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
	if s.cfg.DynamicBFD != nil {
		peerGroup.Bfd = bfdPeerConfig(s.cfg.DynamicBFD)
	}

	if s.cfg.GracefulRestart.Enabled {
		peerGroup.GracefulRestart = &apipb.GracefulRestart{
			Enabled:             true,
			RestartTime:         s.cfg.GracefulRestart.RestartTime,
			DeferralTime:        s.cfg.GracefulRestart.RestartTime,
			NotificationEnabled: s.cfg.GracefulRestart.NotificationEnabled,
			LocalRestarting:     localRestarting,
		}
	}

	return peerGroup
}

func (s *Speaker) scheduleDynamicRestartClearLocked(ctx context.Context, delay time.Duration) {
	clearRestart := func() {
		s.mu.Lock()
		if !s.started || !s.bgpStarted || !s.dynPeersAdded || s.server == nil {
			s.mu.Unlock()

			return
		}

		srv := s.server
		peerGroup := s.dynamicPeerGroup(false)
		s.dynamicRestartTimer = nil
		s.mu.Unlock()

		if _, err := srv.UpdatePeerGroup(
			ctx,
			&apipb.UpdatePeerGroupRequest{PeerGroup: peerGroup},
		); err != nil {
			s.log.WarnContext(
				ctx,
				"clear LocalRestarting on dynamic BGP peer group failed",
				"peer_group",
				dynamicPeerGroupName,
				"error",
				err,
			)
		}
	}
	if s.afterFunc != nil {
		s.dynamicRestartTimer = s.afterFunc(delay, clearRestart)

		return
	}

	s.dynamicRestartTimer = time.AfterFunc(delay, clearRestart)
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

func (s *Speaker) armSweepAfterStartupLocked(ctx context.Context) {
	if s.fib == nil {
		return
	}

	var delay time.Duration
	if s.cfg.GracefulRestart.Enabled && s.cfg.GracefulRestart.RestartTime > 0 {
		delay = time.Duration(s.cfg.GracefulRestart.RestartTime) * time.Second
	}

	s.scheduleSweepArm(ctx, delay)
}

func (s *Speaker) scheduleSweepArm(ctx context.Context, delay time.Duration) {
	arm := func() {
		s.finishStartupSweep(ctx)
	}
	if s.afterFunc != nil {
		s.startupGraceTimer = s.afterFunc(delay, arm)

		return
	}

	s.startupGraceTimer = time.AfterFunc(delay, arm)
}

func (s *Speaker) finishStartupSweep(ctx context.Context) {
	s.mu.Lock()
	if !s.started || s.fib == nil || s.sweepArmed {
		s.mu.Unlock()

		return
	}

	if s.startupGraceTimer != nil {
		s.startupGraceTimer.Stop()
		s.startupGraceTimer = nil
	}

	s.fib.ArmSweep()
	s.sweepArmed = true
	s.mu.Unlock()

	if err := s.SweepStale(ctx); err != nil {
		s.log.WarnContext(ctx, "bgp: startup stale FIB sweep failed", "err", err)
	}
}

func (s *Speaker) handleEndOfRIB(ctx context.Context, path *apiutil.Path) {
	if path == nil || !learnedRouteFamily(path.Family) || !path.PeerAddress.IsValid() {
		return
	}

	s.mu.Lock()
	if !s.started || s.fib == nil {
		s.mu.Unlock()

		return
	}

	if s.sweepArmed {
		s.mu.Unlock()
		s.reapplyBestPaths(ctx)

		return
	}

	if s.eorReceived == nil {
		s.eorReceived = make(map[eorKey]struct{})
	}

	s.eorReceived[eorKey{peer: path.PeerAddress.String(), family: path.Family}] = struct{}{}
	ready := s.allStaticPeersSentEoRLocked()
	s.mu.Unlock()

	if ready {
		s.finishStartupSweep(ctx)
	}
}

func (s *Speaker) allStaticPeersSentEoRLocked() bool {
	if len(s.cfg.DynamicNeighborPrefixes) > 0 {
		return false
	}

	if len(s.cfg.Neighbors) == 0 && len(s.cfg.NeighborsV6) == 0 {
		return false
	}

	for _, neighbor := range s.cfg.Neighbors {
		key := eorKey{peer: peerAddressForConfig(neighbor), family: bgppkt.RF_IPv4_UC}
		if _, ok := s.eorReceived[key]; !ok {
			return false
		}
	}

	for _, neighbor := range s.cfg.NeighborsV6 {
		key := eorKey{peer: peerAddressForConfig(neighbor), family: bgppkt.RF_IPv6_UC}
		if _, ok := s.eorReceived[key]; !ok {
			return false
		}
	}

	return true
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
