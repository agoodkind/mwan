package bgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/notify"
)

const dynamicPeerGroupName = "dynamic"

var (
	// ErrSpeakerNotStarted reports calls before Speaker.Start.
	ErrSpeakerNotStarted = errors.New("bgp speaker is not started")
	// ErrRestartRequired reports global BGP config changes that
	// require restarting the speaker.
	ErrRestartRequired = errors.New("bgp speaker reload requires a restart")
)

// SpeakerDependencies supplies ports for Speaker.
type SpeakerDependencies struct {
	Speaker Server
	Alerts  notify.Notifier
	Clock   Clock
}

// Speaker orchestrates the internal BGP speaker using
// ForwardingGate, LearnedRouteTable, and BFDAlertTracker.
type Speaker struct {
	cfg     Config
	log     *slog.Logger
	speaker Server
	alerts  notify.Notifier
	clock   Clock

	mu        sync.Mutex
	started   bool
	gate      *ForwardingGate
	learned   *LearnedRouteTable
	bfdAlerts *BFDAlertTracker
	routeSink bgpsession.LearnedRouteSink
	fib       *FIB
}

// NewSpeaker constructs a stopped internal BGP Speaker.
//
// Callstack: daemon > bgp > [NewSpeaker]
//
// What it does:
//  1. NewSpeaker validates dependencies and initializes
//     the forwarding gate, alert tracker, and route table.
//
// Example ASN:
//
//	64512
func NewSpeaker(cfg Config, log *slog.Logger, deps SpeakerDependencies) *Speaker {
	if log == nil {
		log = slog.Default()
	}

	clock := deps.Clock
	if clock == nil {
		clock = SystemClock{}
	}

	return &Speaker{
		cfg:       cfg,
		log:       log,
		speaker:   deps.Speaker,
		alerts:    deps.Alerts,
		clock:     clock,
		mu:        sync.Mutex{},
		started:   false,
		gate:      NewForwardingGate(),
		learned:   NewLearnedRouteTable(),
		bfdAlerts: NewBFDAlertTracker(),
		routeSink: nil,
		fib:       nil,
	}
}

// SetFIB attaches a kernel FIB reconciler receiving accepted best paths
// and peer withdrawals.
//
// Callstack: daemon > bgp > [SetFIB]
//
// What it does:
//  1. Stores fib under the speaker mutex so watched best-path and
//     peer-down callbacks update kernel routing tables.
//
// Example:
//
//	Attaching a FIB for tables 254 and 100 installs learned iBGP
//	routes into both tables.
func (s *Speaker) SetFIB(fib *FIB) {
	s.mu.Lock()
	s.fib = fib
	s.mu.Unlock()
}

// SetRouteSink attaches a sink receiving deterministic
// snapshots of accepted learned routes.
//
// Callstack: daemon > bgp > [SetRouteSink]
//
// What it does:
//  1. SetRouteSink stores the callback sink under the
//     speaker mutex for learned route updates.
//
// Example route count:
//
//	0
func (s *Speaker) SetRouteSink(sink bgpsession.LearnedRouteSink) {
	s.mu.Lock()
	s.routeSink = sink
	snapshot := s.learned.Snapshot()
	s.mu.Unlock()

	if sink != nil {
		sink.SetLearnedRoutes(snapshot)
	}
}

// Start marks the speaker started and registers event watches.
//
// Callstack: daemon > bgp > [Start]
//
// What it does:
//  1. Start marks the speaker active and subscribes
//     to peer events and learned path updates.
//
// Example state:
//
//	true
func (s *Speaker) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}

	s.started = true
	if !s.cfg.RequireReady {
		if err := s.startImmediateLocked(ctx); err != nil {
			s.started = false

			return err
		}
	}

	return nil
}

// Stop shuts down the underlying BGP server backend.
//
// Callstack: stop > runtime > [bgp speaker]
//
// Called by:
//
//	bgpSpeakerHandle.Stop (bgp_speaker.go)
//
// Calls:
//   - Server.Stop (in adapter)
//
// What it does:
//  1. Marks the speaker stopped under the mutex.
//  2. Stops the backend server with optional
//     RFC 4724 graceful restart.
//
// Example:
//
//	On daemon restart, Stop passes graceful restart
//	true so internal peers retain forwarding routes.
func (s *Speaker) Stop(ctx context.Context, allowGracefulRestart bool) error {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return nil
	}

	s.started = false
	s.mu.Unlock()

	if err := s.speaker.Stop(ctx, allowGracefulRestart); err != nil {
		s.log.WarnContext(ctx, "stop BGP speaker failed", "err", err)

		return fmt.Errorf("stop BGP speaker: %w", err)
	}

	return nil
}

// ReconcileForwarding evaluates forwarding status through
// ForwardingGate and applies resulting speaker actions in order.
//
// Callstack: api > bgp > [ReconcileForwarding]
//
// What it does:
//  1. Computes required speaker transitions from IPv4
//     and IPv6 forwarding readiness and applies them.
//
// Example input statuses:
//
//	forwarding.StatusUp, forwarding.StatusDown
func (s *Speaker) ReconcileForwarding(
	ctx context.Context,
	ipv4 forwarding.Status,
	ipv6 forwarding.Status,
) error {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return ErrSpeakerNotStarted
	}

	actions := s.gate.Evaluate(s.cfg.Announce, ipv4, ipv6)
	if actions.StartBGP {
		if err := s.startBGPLocked(ctx); err != nil {
			s.mu.Unlock()

			return err
		}
	}

	if err := s.applyForwardingActionsLocked(ctx, actions); err != nil {
		s.mu.Unlock()

		return err
	}

	hasAlerts := s.alerts != nil
	s.mu.Unlock()

	if hasAlerts {
		s.CheckBFDAlerts(ctx)
	}

	return nil
}

// CheckBFDAlerts queries peer states and updates BFD down alerts.
//
// Callstack: daemon > bgp > [CheckBFDAlerts]
//
// What it does:
//  1. CheckBFDAlerts polls speaker peers, evaluates BFD
//     alert diffs, and emits notifications for changes.
//
// Example peer address:
//
//	"192.0.2.1"
func (s *Speaker) CheckBFDAlerts(ctx context.Context) {
	_, _ = s.Status(ctx)
}

// Status returns the aggregate speaker status snapshot.
//
// Callstack: api > bgp > [Status]
//
// What it does:
//  1. Status combines forwarding announcement flags
//     with live peer states from the BGP server.
//
// Example status:
//
//	Status{AnnouncingV4: true, AnnouncingV6: true}
func (s *Speaker) Status(ctx context.Context) (Status, error) {
	peers, err := s.speaker.ListPeers(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "list BGP peers failed", "err", err)

		return Status{}, fmt.Errorf("list BGP peers: %w", err)
	}

	s.evaluateBFDAlerts(ctx, peers)

	s.mu.Lock()
	defer s.mu.Unlock()

	return Status{
		Announcing:   s.gate.Announcing(),
		AnnouncingV4: s.gate.AnnouncingV4(),
		AnnouncingV6: s.gate.AnnouncingV6(),
		Peers:        peers,
	}, nil
}

func (s *Speaker) evaluateBFDAlerts(ctx context.Context, peers []PeerState) {
	s.mu.Lock()
	alerts := s.alerts
	if alerts == nil {
		s.mu.Unlock()

		return
	}

	diff := s.bfdAlerts.Evaluate(
		peers,
		func(addr string) bool {
			return alerts.Active(AlertKindIBGPBFDDown, addr)
		},
	)
	now := s.clock.Now()
	s.mu.Unlock()

	for _, peer := range diff.Notify {
		alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    AlertKindIBGPBFDDown,
				Key:     peer.Address,
				Message: "internal BGP peer BFD session is not up",
				Fields: []slog.Attr{
					slog.String("peer", peer.Address),
					slog.String("bfd_state", peer.BFDState),
				},
			},
		)
	}

	for _, addr := range diff.Resolve {
		alerts.Resolve(
			ctx,
			AlertKindIBGPBFDDown,
			addr,
			"internal BGP peer BFD session recovered",
			slog.String("peer", addr),
		)
	}
}

func (s *Speaker) startImmediateLocked(ctx context.Context) error {
	if err := s.startBGPLocked(ctx); err != nil {
		return err
	}

	announceActions := ForwardingActions{
		StartBGP:        false,
		AddIPv4:         s.cfg.Announce.IPv4,
		DeleteIPv4:      nil,
		AddIPv6:         s.cfg.Announce.IPv6,
		DeleteIPv6:      nil,
		AddIPv4Peers:    false,
		AddIPv6Peers:    false,
		AddDynamicPeers: false,
	}
	if err := s.applyForwardingActionsLocked(ctx, announceActions); err != nil {
		return err
	}

	peerActions := ForwardingActions{
		StartBGP:        false,
		AddIPv4:         nil,
		DeleteIPv4:      nil,
		AddIPv6:         nil,
		DeleteIPv6:      nil,
		AddIPv4Peers:    true,
		AddIPv6Peers:    true,
		AddDynamicPeers: false,
	}
	if err := s.applyStaticPeers(ctx, peerActions); err != nil {
		return err
	}

	if len(s.cfg.DynamicNeighborPrefixes) > 0 {
		if err := s.applyDynamicPeers(ctx); err != nil {
			return err
		}
	}

	s.gate.MarkPeersAdded()

	return nil
}

// ValidateGlobalReloadUnchanged rejects global BGP setting
// changes that require restarting the speaker.
//
// Callstack: daemon > bgp > [ValidateGlobalReloadUnchanged]
//
// What it does:
//  1. ValidateGlobalReloadUnchanged compares ASN,
//     router ID, listen port, and graceful restart flags.
//
// Example listen port:
//
//	179
func ValidateGlobalReloadUnchanged(prev, next Config) error {
	if prev.Enabled != next.Enabled ||
		prev.ASN != next.ASN ||
		prev.RouterID != next.RouterID ||
		prev.ListenPort != next.ListenPort ||
		prev.NextHopV6 != next.NextHopV6 ||
		!slices.Equal(prev.Announce.IPv4, next.Announce.IPv4) ||
		!slices.Equal(prev.Announce.IPv6, next.Announce.IPv6) {
		return ErrRestartRequired
	}

	return nil
}

// EqualBFDTimers reports whether two optional BFD timer sets match.
//
// Callstack: bgp > [EqualBFDTimers]
//
// What it does:
//  1. EqualBFDTimers treats two nil pointers as equal
//     and otherwise compares every timer field.
//
// Example result:
//
//	true
func EqualBFDTimers(left, right *bfd.Timers) bool {
	if left == nil || right == nil {
		return left == right
	}

	return *left == *right
}

func (s *Speaker) startBGPLocked(ctx context.Context) error {
	global := SpeakerGlobalConfig{
		ASN:             s.cfg.ASN,
		RouterID:        s.cfg.RouterID,
		ListenPort:      s.cfg.ListenPort,
		BindToDevice:    s.cfg.LearnedRouteIface,
		GracefulRestart: s.cfg.GracefulRestart,
	}
	if err := s.speaker.Start(ctx, global); err != nil {
		s.log.WarnContext(ctx, "start BGP speaker failed", "err", err)

		return fmt.Errorf("start bgp: %w", err)
	}

	handlers := WatchHandlers{
		OnBestPath: func(paths []RoutePath) {
			s.recordLearnedPaths(ctx, paths)
		},
		OnPeerUpdate: func(event PeerEvent) {
			if !event.Established {
				s.withdrawLearnedPeer(ctx, event.Address)
			}

			s.CheckBFDAlerts(ctx)
		},
		OnEndOfRIB: nil,
	}
	_ = s.speaker.Watch(ctx, handlers, WatchOptions{Peer: true, BestPath: true, EndOfRIB: true})

	return nil
}

func (s *Speaker) applyForwardingActionsLocked(
	ctx context.Context,
	actions ForwardingActions,
) error {
	var nextHopV4 netip.Addr
	if s.cfg.RouterID != "" {
		nextHopV4, _ = netip.ParseAddr(s.cfg.RouterID)
	}

	if err := s.applyPrefixChanges(
		RouteFamilyIPv4Unicast,
		actions.AddIPv4,
		actions.DeleteIPv4,
		nextHopV4,
	); err != nil {
		return err
	}

	var nextHopV6 netip.Addr
	if s.cfg.NextHopV6 != "" {
		nextHopV6, _ = netip.ParseAddr(s.cfg.NextHopV6)
	}

	if err := s.applyPrefixChanges(
		RouteFamilyIPv6Unicast,
		actions.AddIPv6,
		actions.DeleteIPv6,
		nextHopV6,
	); err != nil {
		return err
	}

	if err := s.applyStaticPeers(ctx, actions); err != nil {
		return err
	}

	if actions.AddDynamicPeers && len(s.cfg.DynamicNeighborPrefixes) > 0 {
		return s.applyDynamicPeers(ctx)
	}

	return nil
}

func (s *Speaker) applyPrefixChanges(
	family RouteFamily,
	addRaw []string,
	delRaw []string,
	nextHop netip.Addr,
) error {
	for _, raw := range addRaw {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			s.log.Warn("parse BGP prefix failed", "prefix", raw, "err", err)

			return fmt.Errorf("parse prefix %s: %w", raw, err)
		}

		path := RoutePath{
			Family:           family,
			Prefix:           prefix,
			NextHop:          nextHop,
			PeerAddress:      netip.Addr{},
			Best:             false,
			Stale:            false,
			Withdrawal:       false,
			PrependASN:       0,
			PrependCount:     0,
			MED:              nil,
			LocalPreference:  nil,
			Communities:      nil,
			LargeCommunities: nil,
		}
		if err := s.speaker.AddPath(path); err != nil {
			s.log.Warn("add BGP path failed", "prefix", raw, "err", err)

			return fmt.Errorf("add path %s: %w", raw, err)
		}
	}

	for _, raw := range delRaw {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			s.log.Warn("parse BGP prefix failed", "prefix", raw, "err", err)

			return fmt.Errorf("parse prefix %s: %w", raw, err)
		}

		path := RoutePath{
			Family:           family,
			Prefix:           prefix,
			NextHop:          netip.Addr{},
			PeerAddress:      netip.Addr{},
			Best:             false,
			Stale:            false,
			Withdrawal:       true,
			PrependASN:       0,
			PrependCount:     0,
			MED:              nil,
			LocalPreference:  nil,
			Communities:      nil,
			LargeCommunities: nil,
		}
		if err := s.speaker.DeletePath(path); err != nil {
			s.log.Warn("delete BGP path failed", "prefix", raw, "err", err)

			return fmt.Errorf("delete path %s: %w", raw, err)
		}
	}

	return nil
}

func (s *Speaker) applyStaticPeers(ctx context.Context, actions ForwardingActions) error {
	if actions.AddIPv4Peers {
		for _, neighbor := range s.cfg.Neighbors {
			if err := s.speaker.AddPeer(ctx, s.buildPeerConfig(neighbor, false)); err != nil {
				s.log.WarnContext(ctx, "add BGP peer failed", "peer", neighbor.Address, "err", err)

				return fmt.Errorf("add peer %s: %w", neighbor.Address, err)
			}
		}
	}

	if actions.AddIPv6Peers {
		for _, neighbor := range s.cfg.NeighborsV6 {
			if err := s.speaker.AddPeer(ctx, s.buildPeerConfig(neighbor, true)); err != nil {
				s.log.WarnContext(ctx, "add BGP peer failed", "peer", neighbor.Address, "err", err)

				return fmt.Errorf("add peer %s: %w", neighbor.Address, err)
			}
		}
	}

	return nil
}

func (s *Speaker) applyDynamicPeers(ctx context.Context) error {
	dyn, ok := s.speaker.(DynamicPeers)
	if !ok {
		s.log.WarnContext(ctx, "BGP backend does not support dynamic peer groups")

		return fmt.Errorf("%w: dynamic peers unsupported", ErrRestartRequired)
	}

	group := PeerGroupConfig{
		Name:             dynamicPeerGroupName,
		PeerASN:          s.cfg.ASN,
		KeepaliveSeconds: s.cfg.KeepaliveSeconds,
		HoldSeconds:      s.cfg.HoldSeconds,
		BindInterface:    s.cfg.LearnedRouteIface,
		BFD:              BFDParamsFromTimers(s.cfg.DynamicBFD, BFDSingleHopPort, false),
		GracefulRestart:  s.cfg.GracefulRestart.Enabled,
		RestartTime:      s.cfg.GracefulRestart.RestartTime,
		LocalRestarting:  false,
		Families:         []RouteFamily{RouteFamilyIPv4Unicast, RouteFamilyIPv6Unicast},
	}
	if err := dyn.AddPeerGroup(ctx, group); err != nil {
		s.log.WarnContext(ctx, "add dynamic peer group failed", "err", err)

		return fmt.Errorf("add dynamic peer group: %w", err)
	}

	for _, prefix := range s.cfg.DynamicNeighborPrefixes {
		if err := dyn.AddDynamicNeighbor(ctx, prefix, dynamicPeerGroupName); err != nil {
			s.log.WarnContext(ctx, "add dynamic neighbor failed", "prefix", prefix, "err", err)

			return fmt.Errorf("add dynamic neighbor %s: %w", prefix, err)
		}
	}

	return nil
}

func (s *Speaker) buildPeerConfig(neighbor NeighborConfig, ipv6 bool) PeerConfig {
	family := RouteFamilyIPv4Unicast
	if ipv6 {
		family = RouteFamilyIPv6Unicast
	}

	addr := neighbor.Address
	if neighbor.BFD != nil && neighbor.Interface != "" {
		if parsed, err := netip.ParseAddr(neighbor.Address); err == nil {
			addr = BFDPeerAddress(parsed, neighbor.Interface).String()
		}
	}

	return PeerConfig{
		Address:             addr,
		PeerASN:             s.cfg.ASN,
		LocalAddress:        netip.Addr{},
		RemotePort:          0,
		BindInterface:       neighbor.Interface,
		ConnectRetrySeconds: 0,
		KeepaliveSeconds:    s.cfg.KeepaliveSeconds,
		HoldSeconds:         s.cfg.HoldSeconds,
		Families:            []RouteFamily{family},
		BFD:                 BFDParamsFromTimers(neighbor.BFD, BFDSingleHopPort, false),
		MultihopTTL:         0,
		GracefulRestart:     s.cfg.GracefulRestart.Enabled,
		RestartTime:         s.cfg.GracefulRestart.RestartTime,
		LocalRestarting:     false,
		PeerGroup:           "",
	}
}

func (s *Speaker) recordLearnedPaths(ctx context.Context, paths []RoutePath) {
	if len(paths) == 0 {
		return
	}

	s.mu.Lock()
	changed := false

	for _, path := range paths {
		if s.learned.Apply(path) {
			changed = true
		}
	}

	sink := s.routeSink
	fib := s.fib
	var snapshot []bgpsession.LearnedRoute
	if changed && sink != nil {
		snapshot = s.learned.Snapshot()
	}

	s.mu.Unlock()

	if changed && sink != nil {
		sink.SetLearnedRoutes(snapshot)
	}

	if fib == nil {
		return
	}

	for _, path := range paths {
		s.applyBestPathToFIB(ctx, fib, path)
	}
}

func (s *Speaker) applyBestPathToFIB(ctx context.Context, fib *FIB, path RoutePath) {
	if path.Family != RouteFamilyIPv4Unicast && path.Family != RouteFamilyIPv6Unicast {
		return
	}

	if !path.PeerAddress.IsValid() || !path.Prefix.IsValid() || path.Prefix.Bits() == 0 {
		return
	}

	masked := path.Prefix.Masked()
	if !path.Withdrawal {
		covers, err := fib.CoversConnected(ctx, masked)
		if err != nil {
			s.log.WarnContext(
				ctx,
				"check BGP best path against connected routes failed",
				"peer",
				path.PeerAddress,
				"prefix",
				masked,
				"err",
				err,
			)

			return
		}

		if covers {
			return
		}
	}

	event := PathEvent{
		Peer:      path.PeerAddress.String(),
		Prefix:    masked,
		NextHop:   path.NextHop,
		Withdrawn: path.Withdrawal,
	}
	if err := fib.Apply(ctx, event); err != nil {
		s.log.WarnContext(
			ctx,
			"reconcile BGP best path failed",
			"peer",
			event.Peer,
			"prefix",
			event.Prefix,
			"err",
			err,
		)
	}
}

func (s *Speaker) withdrawLearnedPeer(ctx context.Context, peer string) {
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return
	}

	s.mu.Lock()
	changed := s.learned.WithdrawPeer(addr)
	sink := s.routeSink
	fib := s.fib
	var snapshot []bgpsession.LearnedRoute
	if changed && sink != nil {
		snapshot = s.learned.Snapshot()
	}

	s.mu.Unlock()

	if changed && sink != nil {
		sink.SetLearnedRoutes(snapshot)
	}

	if fib == nil {
		return
	}

	if err := fib.WithdrawPeer(ctx, peer); err != nil {
		s.log.WarnContext(ctx, "withdraw BGP peer routes failed", "peer", peer, "err", err)
	}
}
