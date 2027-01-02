package bgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/netstate"
)

const (
	sessionListenPort = -1
	retentionEndOfRIB = "end-of-rib"
	retentionDeadline = "restart time ended"
)

var (
	// ErrSessionNotStarted reports an operation on a stopped session.
	ErrSessionNotStarted = errors.New("bgp session is not started")
	// ErrSessionNoGracefulRestart reports GR operations when GR is off.
	ErrSessionNoGracefulRestart = errors.New("bgp session has no graceful restart time")
	// ErrSessionAlreadyActive reports KeepRoutes on an active session.
	ErrSessionAlreadyActive = errors.New("bgp session already started or already retains routes")
)

// SessionDependencies supplies the ports required by Session.
type SessionDependencies struct {
	Speaker     Server
	FIBWriter   FIBWriter
	RouteLookup RouteLookup
	Clock       Clock
}

// Session orchestrates one external BGP session against
// Server, FIBWriter, RouteLookup, and Clock ports.
type Session struct {
	cfg     bgpsession.Config
	log     *slog.Logger
	speaker Server
	fib     *FIB
	clock   Clock
	peerKey string

	mu              sync.Mutex
	cancelWatch     context.CancelFunc
	started         bool
	connected       bool
	fsmState        string
	established     bool
	upSince         time.Time
	accepted        map[netip.Prefix]netip.Addr
	unresolved      map[netip.Prefix]netip.Addr
	advertised      map[netip.Prefix]struct{}
	rejected        []bgpsession.Rejection
	gracefulRestart bool
	retained        *RetainedTracker
	listeners       []func(bgpsession.SessionState)
	pending         []bgpsession.SessionState
	delivering      bool
}

// NewSession validates cfg and constructs a stopped Session.
//
// Callstack: bgp > ebgp > [NewSession]
//
// What it does:
//  1. NewSession checks required ports and initializes
//     the FIB, retained tracker, and route maps.
//
// Example session name:
//
//	"isp-a"
func NewSession(
	cfg bgpsession.Config,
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
		log.Warn("invalid BGP session config", "session", cfg.Name, "err", err)

		return nil, fmt.Errorf("bgp session %q: %w", cfg.Name, err)
	}

	clock := deps.Clock
	if clock == nil {
		clock = SystemClock{}
	}

	fibCfg := FIBConfig{
		Tables:           validated.Tables,
		InternalIface:    validated.Interface,
		Metric:           validated.RouteMetric,
		Protocol:         netstate.EBGPRouteProtocol,
		ResolveNextHop:   true,
		ProviderNextHops: false,
	}

	return &Session{
		cfg:     validated,
		log:     log.With("session", validated.Name),
		speaker: deps.Speaker,
		fib: NewFIB(
			fibCfg,
			log.With("session", validated.Name),
			deps.FIBWriter,
			deps.RouteLookup,
		),
		clock:           clock,
		peerKey:         validated.PeerAddress.String(),
		mu:              sync.Mutex{},
		cancelWatch:     nil,
		started:         false,
		connected:       false,
		fsmState:        "IDLE",
		established:     false,
		upSince:         time.Time{},
		accepted:        make(map[netip.Prefix]netip.Addr),
		unresolved:      make(map[netip.Prefix]netip.Addr),
		advertised:      make(map[netip.Prefix]struct{}),
		rejected:        nil,
		gracefulRestart: false,
		retained:        NewRetainedTracker(),
		listeners:       nil,
		pending:         nil,
		delivering:      false,
	}, nil
}

// OnChange registers a state-change listener.
//
// Callstack: init > ebgp > [session]
//
// Called by:
//
//	Module.newManagedSession (ebgp/module.go)
//
// What it does:
//  1. Appends listener to the session callback list
//     under the session mutex.
//
// Example:
//
//	ebgp registers one listener per session to
//	publish state updates to LiveState.
func (s *Session) OnChange(listener func(bgpsession.SessionState)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, listener)
}

// State returns a sorted snapshot of the session state.
//
// Callstack: bgp > [State]
//
// What it does:
//  1. Acquires the session mutex and returns a copy
//     of current accepted, unresolved, and rejected
//     route state.
//
// Example state:
//
//	bgpsession.SessionState{Name: "isp-a", Established: true}
func (s *Session) State() bgpsession.SessionState {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.snapshotLocked()
}

// GracefulRestartNegotiated reports whether planned shutdown
// should preserve kernel routes using RFC 4724 graceful restart.
//
// Callstack: bgp > ebgp > [GracefulRestartNegotiated]
//
// What it does:
//  1. GracefulRestartNegotiated checks configured GR
//     time, established state, and peer GR capability.
//
// Example result:
//
//	true
func (s *Session) GracefulRestartNegotiated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return ShouldStopRetaining(s.cfg.GracefulRestartSeconds, s.established, s.gracefulRestart)
}

// KeepRoutes snapshots installed kernel routes and arms the
// retention deadline timer before Start runs.
//
// Callstack: bgp > ebgp > [KeepRoutes]
//
// What it does:
//  1. KeepRoutes reads installed IPv6 prefixes from
//     the FIB and starts the retention deadline timer.
//
// Example retention window:
//
//	120s
func (s *Session) KeepRoutes(ctx context.Context, deadline time.Time) error {
	if s.cfg.GracefulRestartSeconds == 0 {
		s.log.WarnContext(ctx, "graceful restart disabled for KeepRoutes")

		return fmt.Errorf("%w: %q", ErrSessionNoGracefulRestart, s.cfg.Name)
	}

	installed, err := s.fib.Installed(ctx)
	if err != nil {
		s.log.WarnContext(ctx, "read retained BGP routes failed", "err", err)

		return fmt.Errorf("read bgp session %q retained routes: %w", s.cfg.Name, err)
	}

	timerCtx := context.WithoutCancel(ctx)
	s.mu.Lock()
	if s.started || s.retained.Active() {
		s.mu.Unlock()
		s.log.WarnContext(ctx, "session already active for KeepRoutes")

		return fmt.Errorf("%w: %q", ErrSessionAlreadyActive, s.cfg.Name)
	}

	s.retained.Start(
		installed,
		deadline,
		s.clock,
		func(generation uint64) {
			s.endRetention(timerCtx, generation)
		},
	)
	s.enqueueChangeLocked()
	s.mu.Unlock()

	s.deliverChanges()

	return nil
}

// CancelRetention stops the retention timer on an unstarted session.
//
// Callstack: bgp > ebgp > [CancelRetention]
//
// What it does:
//  1. CancelRetention cancels retained tracking and
//     emits an updated session snapshot when needed.
//
// Example session name:
//
//	"isp-a"
func (s *Session) CancelRetention() {
	s.mu.Lock()
	if s.started || !s.retained.Active() {
		s.mu.Unlock()

		return
	}

	s.retained.Cancel()
	s.enqueueChangeLocked()
	s.mu.Unlock()

	s.deliverChanges()
}

// Start launches the speaker and connects unless KeepRoutes
// armed route retention.
//
// Callstack: bgp > ebgp > [Start]
//
// What it does:
//  1. Start launches the underlying BGP server,
//     registers peer watches, and connects when ready.
//
// Example session name:
//
//	"isp-a"
func (s *Session) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}

	connect := !s.retained.Active()
	global := SpeakerGlobalConfig{
		ASN:          s.cfg.LocalASN,
		RouterID:     s.cfg.RouterID.String(),
		ListenPort:   sessionListenPort,
		BindToDevice: "",
		GracefulRestart: GracefulRestartConfig{
			Enabled:             false,
			RestartTime:         0,
			NotificationEnabled: false,
		},
	}
	if s.cfg.BFD != nil {
		global.BindToDevice = s.cfg.Interface
	}

	if err := s.speaker.Start(ctx, global); err != nil {
		s.log.WarnContext(ctx, "start BGP session failed", "err", err)

		return fmt.Errorf("start bgp session %q: %w", s.cfg.Name, err)
	}

	watchCtx, cancelWatch := context.WithCancel(context.WithoutCancel(ctx))
	opts := WatchOptions{
		Peer:     true,
		BestPath: true,
		EndOfRIB: s.cfg.GracefulRestartSeconds > 0,
	}
	handlers := WatchHandlers{
		OnPeerUpdate: func(event PeerEvent) {
			s.handlePeerEvent(watchCtx, event)
		},
		OnBestPath: func(paths []RoutePath) {
			s.handleBestPaths(watchCtx, paths)
		},
		OnEndOfRIB: func(family RouteFamily) {
			s.handleEndOfRIB(watchCtx, family)
		},
	}
	if err := s.speaker.Watch(watchCtx, handlers, opts); err != nil {
		cancelWatch()
		_ = s.speaker.Stop(ctx, false)
		s.log.WarnContext(ctx, "watch BGP session events failed", "err", err)

		return fmt.Errorf("watch bgp session %q events: %w", s.cfg.Name, err)
	}

	if connect {
		if err := s.speaker.AddPeer(watchCtx, s.peerConfig()); err != nil {
			cancelWatch()
			_ = s.speaker.Stop(ctx, false)
			s.log.WarnContext(ctx, "add BGP session peer failed", "peer", s.peerKey, "err", err)

			return fmt.Errorf("add bgp session %q peer %s: %w", s.cfg.Name, s.peerKey, err)
		}
	}

	s.fib.ArmSweep()
	s.cancelWatch = cancelWatch
	s.started = true
	s.connected = connect

	return nil
}

// Connect adds the peer to a session started in retention mode.
//
// Callstack: bgp > ebgp > [Connect]
//
// What it does:
//  1. Connect adds the configured BGP neighbor once
//     the local transport address becomes available.
//
// Example peer address:
//
//	"2001:db8::1"
func (s *Session) Connect(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		s.log.WarnContext(ctx, "connect called on stopped BGP session")

		return fmt.Errorf("%w: %q", ErrSessionNotStarted, s.cfg.Name)
	}

	if s.connected {
		return nil
	}

	if err := s.speaker.AddPeer(ctx, s.peerConfig()); err != nil {
		s.log.WarnContext(ctx, "add BGP session peer failed", "peer", s.peerKey, "err", err)

		return fmt.Errorf("add bgp session %q peer %s: %w", s.cfg.Name, s.peerKey, err)
	}

	s.connected = true

	return nil
}

// Stop stops the speaker and removes routes installed by this session.
//
// Callstack: bgp > ebgp > [Stop]
//
// What it does:
//  1. Stop cancels retention, shuts down the BGP
//     server, and withdraws owned kernel routes.
//
// Example session name:
//
//	"isp-a"
func (s *Session) Stop(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return nil
	}

	s.cancelWatch()
	stopErr := s.speaker.Stop(ctx, false)
	stateChanged := s.established || s.retained.Len() > 0
	s.dropRetainedLocked(ctx)
	withdrawErr := s.fib.WithdrawPeer(ctx, s.peerKey)
	s.resetStoppedLocked()
	if stateChanged {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()

	joined := errors.Join(stopErr, withdrawErr)
	if joined != nil {
		s.log.WarnContext(ctx, "stop BGP session failed", "err", joined)
	}

	return joined
}

// StopRetaining stops the speaker with graceful restart while
// leaving kernel routes installed.
//
// Callstack: bgp > ebgp > [StopRetaining]
//
// What it does:
//  1. StopRetaining stops the BGP server with graceful
//     restart enabled so forwarding routes stay active.
//
// Example session name:
//
//	"isp-a"
func (s *Session) StopRetaining(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	if s.cfg.GracefulRestartSeconds == 0 {
		s.log.WarnContext(ctx, "graceful restart disabled for StopRetaining")

		return fmt.Errorf("%w: %q", ErrSessionNoGracefulRestart, s.cfg.Name)
	}

	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return nil
	}

	s.cancelWatch()
	s.retained.Cancel()
	stopErr := s.speaker.Stop(ctx, true)
	wasEstablished := s.established
	s.resetStoppedLocked()
	if wasEstablished {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()

	if stopErr != nil {
		s.log.WarnContext(ctx, "stop retaining BGP session failed", "err", stopErr)

		return fmt.Errorf("stop retaining bgp session %q: %w", s.cfg.Name, stopErr)
	}

	return nil
}

// SetAdvertisement originates or withdraws export prefixes based
// on session eligibility and backup state.
//
// Callstack: bgp > ebgp > [SetAdvertisement]
//
// What it does:
//  1. SetAdvertisement reconciles each export rule
//     against current eligibility and backup status.
//
// Example prefix:
//
//	"2001:db8::/48"
func (s *Session) SetAdvertisement(eligible bool, backupActive map[netip.Prefix]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		s.log.Warn("set advertisement called on stopped BGP session")

		return fmt.Errorf("%w: %q", ErrSessionNotStarted, s.cfg.Name)
	}

	var reconcileErr error

	for _, rule := range s.cfg.Export {
		wanted := ExportAdvertised(rule.Mode, eligible, backupActive[rule.Prefix])
		_, advertised := s.advertised[rule.Prefix]
		if wanted == advertised {
			continue
		}

		if err := s.reconcileExportLocked(rule, wanted); err != nil {
			reconcileErr = errors.Join(reconcileErr, err)
		}
	}

	return reconcileErr
}

// SweepStale deletes orphaned kernel routes for this session.
//
// Callstack: bgp > ebgp > [SweepStale]
//
// What it does:
//  1. SweepStale delegates stale route pruning to the
//     session FIB helper.
//
// Example protocol number:
//
//	186
func (s *Session) SweepStale(ctx context.Context) error {
	return s.fib.SweepStale(ctx)
}

// RefreshRoutes retries unresolved route installations and
// reconciles accepted routes against kernel tables.
//
// Callstack: bgp > ebgp > [RefreshRoutes]
//
// What it does:
//  1. RefreshRoutes retries each unresolved prefix and
//     calls FIB.Refresh to repair missing kernel routes.
//
// Example prefix:
//
//	"2001:db8::/32"
func (s *Session) RefreshRoutes(ctx context.Context) {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return
	}

	changed := false

	for prefix, nextHop := range s.unresolved {
		event := PathEvent{
			Peer:      s.peerKey,
			Prefix:    prefix,
			NextHop:   nextHop,
			Withdrawn: false,
		}
		if err := s.fib.Apply(ctx, event); err != nil {
			delete(s.accepted, prefix)
			_ = s.fib.WithdrawExact(ctx, s.peerKey, prefix)

			continue
		}

		delete(s.unresolved, prefix)
		s.accepted[prefix] = nextHop
		s.rejected = slices.DeleteFunc(
			s.rejected,
			func(rejection bgpsession.Rejection) bool {
				return rejection.Prefix == prefix
			},
		)
		changed = true
	}

	if err := s.fib.Refresh(ctx); err != nil {
		s.log.WarnContext(
			ctx,
			"refresh bgp session routes failed; the installed routes stay",
			"error",
			err,
		)
	}

	if changed {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()
}

func (s *Session) reconcileExportLocked(rule bgpsession.ExportRule, wanted bool) error {
	if !wanted {
		if err := s.speaker.DeletePath(BuildWithdrawalPath(rule.Prefix)); err != nil {
			s.log.Warn("withdraw BGP prefix failed", "prefix", rule.Prefix, "err", err)

			return fmt.Errorf("withdraw %s: %w", rule.Prefix, err)
		}

		delete(s.advertised, rule.Prefix)

		return nil
	}

	if err := s.speaker.AddPath(BuildExportPath(s.cfg, rule)); err != nil {
		s.log.Warn("advertise BGP prefix failed", "prefix", rule.Prefix, "err", err)

		return fmt.Errorf("advertise %s: %w", rule.Prefix, err)
	}

	s.advertised[rule.Prefix] = struct{}{}

	return nil
}

func (s *Session) peerConfig() PeerConfig {
	families := make([]RouteFamily, 0, len(s.cfg.Families))
	for _, family := range s.cfg.Families {
		if family == bgpsession.FamilyIPv6Unicast {
			families = append(families, RouteFamilyIPv6Unicast)
		}
	}

	neighbor := s.peerKey
	local := s.cfg.LocalAddress
	if s.cfg.BFD != nil {
		neighbor = BFDPeerAddress(s.cfg.PeerAddress, s.cfg.Interface).String()
		local = BFDPeerAddress(local, s.cfg.Interface)
	}

	var bfdCfg *BFDPeerConfig
	if s.cfg.BFD != nil {
		port, multihop := s.cfg.BFDTransport()
		bfdCfg = BFDParamsFromTimers(s.cfg.BFD, port, multihop)
	}

	return PeerConfig{
		Address:             neighbor,
		PeerASN:             s.cfg.RemoteASN,
		LocalAddress:        local,
		RemotePort:          uint32(s.cfg.PeerPort),
		BindInterface:       s.cfg.Interface,
		ConnectRetrySeconds: s.cfg.ConnectRetrySeconds,
		KeepaliveSeconds:    s.cfg.KeepaliveSeconds,
		HoldSeconds:         s.cfg.HoldSeconds,
		Families:            families,
		BFD:                 bfdCfg,
		MultihopTTL:         s.cfg.MultihopTTL,
		GracefulRestart:     s.cfg.GracefulRestartSeconds > 0,
		RestartTime:         s.cfg.GracefulRestartSeconds,
		LocalRestarting:     s.retained.Active(),
		PeerGroup:           "",
	}
}

func (s *Session) handlePeerEvent(ctx context.Context, event PeerEvent) {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return
	}

	wasEstablished := s.established
	s.fsmState = event.FSMState
	s.established = event.Established
	if event.Established && !wasEstablished {
		s.upSince = event.Timestamp
		s.gracefulRestart = s.cfg.GracefulRestartSeconds > 0 && event.IPv6GRCapable
	}

	if !event.Established && wasEstablished {
		s.upSince = time.Time{}
		s.gracefulRestart = false
		clear(s.accepted)
		clear(s.unresolved)
		s.dropRetainedLocked(ctx)

		for _, rule := range s.cfg.Export {
			if _, advertised := s.advertised[rule.Prefix]; advertised {
				_ = s.reconcileExportLocked(rule, false)
			}
		}

		_ = s.fib.WithdrawPeer(ctx, s.peerKey)
	}

	if event.Established != wasEstablished {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()
}

func (s *Session) handleBestPaths(ctx context.Context, paths []RoutePath) {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return
	}

	changed := false

	for _, path := range paths {
		if s.applyBestPathLocked(ctx, path) {
			changed = true
		}
	}

	if changed {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()
}

func (s *Session) handleEndOfRIB(ctx context.Context, family RouteFamily) {
	if family != RouteFamilyIPv6Unicast {
		return
	}

	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()

		return
	}

	changed, err := s.reapplyBestPathsLocked(ctx)
	if err == nil && s.endRetentionLocked(ctx, retentionEndOfRIB) {
		changed = true
	}

	if changed {
		s.enqueueChangeLocked()
	}

	s.mu.Unlock()

	s.deliverChanges()
}

func (s *Session) endRetention(ctx context.Context, generation uint64) {
	s.mu.Lock()
	if !s.retained.MatchesGeneration(generation) {
		s.mu.Unlock()

		return
	}

	if s.started {
		_, _ = s.reapplyBestPathsLocked(ctx)
	}

	s.endRetentionLocked(ctx, retentionDeadline)
	s.enqueueChangeLocked()
	s.mu.Unlock()

	s.deliverChanges()
}

func (s *Session) endRetentionLocked(ctx context.Context, reason string) bool {
	if !s.retained.Active() {
		return false
	}

	before := s.retained.Len()
	s.dropRetainedLocked(ctx)
	s.log.InfoContext(
		ctx,
		"bgp session deleted retained routes",
		"reason",
		reason,
		"withdrawn",
		before-s.retained.Len(),
		"failed",
		s.retained.Len(),
	)

	return true
}

func (s *Session) dropRetainedLocked(ctx context.Context) {
	remaining := s.retained.End()
	for _, prefix := range remaining {
		if err := s.fib.WithdrawExact(ctx, s.peerKey, prefix); err != nil {
			s.log.ErrorContext(
				ctx,
				"remove retained bgp route failed",
				"prefix",
				prefix,
				"error",
				err,
			)
		}
	}
}

func (s *Session) reapplyBestPathsLocked(ctx context.Context) (bool, error) {
	paths, err := s.speaker.ListPaths(RouteFamilyIPv6Unicast)
	if err != nil {
		s.log.WarnContext(ctx, "list BGP IPv6 best paths failed", "err", err)

		return false, fmt.Errorf("list bgp session %q IPv6 best paths: %w", s.cfg.Name, err)
	}

	changed := false

	for _, path := range paths {
		if path.Best && !path.Stale && !path.Withdrawal {
			if s.applyBestPathLocked(ctx, path) {
				changed = true
			}
		}
	}

	return changed, nil
}

func (s *Session) applyBestPathLocked(ctx context.Context, path RoutePath) bool {
	if path.Family != RouteFamilyIPv6Unicast || !path.PeerAddress.IsValid() ||
		!path.Prefix.IsValid() {
		return false
	}

	prefix := path.Prefix.Masked()
	if path.Withdrawal {
		delete(s.unresolved, prefix)
		if s.retained.MarkReceived(prefix) {
			_ = s.fib.WithdrawExact(ctx, s.peerKey, prefix)

			return true
		}

		if _, known := s.accepted[prefix]; !known {
			return false
		}

		delete(s.accepted, prefix)
		_ = s.fib.WithdrawExact(ctx, s.peerKey, prefix)

		return true
	}

	if path.Stale {
		return false
	}

	if reason := ImportRejection(s.cfg, prefix); reason != "" {
		s.rejectLocked(prefix, reason)

		return true
	}

	if !path.NextHop.IsValid() {
		s.rejectLocked(prefix, RejectedNoNextHop)

		return true
	}

	event := PathEvent{Peer: s.peerKey, Prefix: prefix, NextHop: path.NextHop, Withdrawn: false}
	if err := s.fib.Apply(ctx, event); err != nil {
		delete(s.accepted, prefix)
		_ = s.fib.WithdrawExact(ctx, s.peerKey, prefix)
		s.rejectLocked(prefix, fmt.Sprintf("%s: %v", RejectedNotInstalled, err))
		s.unresolved[prefix] = path.NextHop

		return true
	}

	previous, known := s.accepted[prefix]
	delete(s.unresolved, prefix)
	s.retained.MarkReceived(prefix)
	s.accepted[prefix] = path.NextHop
	s.rejected = slices.DeleteFunc(
		s.rejected,
		func(rejection bgpsession.Rejection) bool {
			return rejection.Prefix == prefix
		},
	)

	return !known || previous != path.NextHop
}

func (s *Session) rejectLocked(prefix netip.Prefix, reason string) {
	s.rejected = slices.DeleteFunc(
		s.rejected,
		func(rejection bgpsession.Rejection) bool {
			return rejection.Prefix == prefix
		},
	)
	s.rejected = append(s.rejected, bgpsession.Rejection{Prefix: prefix, Reason: reason})
	if len(s.rejected) > bgpsession.MaxSessionRejections {
		s.rejected = slices.Delete(s.rejected, 0, len(s.rejected)-bgpsession.MaxSessionRejections)
	}
}

func (s *Session) snapshotLocked() bgpsession.SessionState {
	accepted := make([]netip.Prefix, 0, len(s.accepted))
	for prefix := range s.accepted {
		accepted = append(accepted, prefix)
	}

	slices.SortFunc(accepted, netip.Prefix.Compare)

	advertised := make([]netip.Prefix, 0, len(s.advertised))
	for prefix := range s.advertised {
		advertised = append(advertised, prefix)
	}

	slices.SortFunc(advertised, netip.Prefix.Compare)

	return bgpsession.SessionState{
		Name:        s.cfg.Name,
		FSMState:    s.fsmState,
		Established: s.established,
		UpSince:     s.upSince,
		Accepted:    accepted,
		Advertised:  advertised,
		Retained:    s.retained.Prefixes(),
		Rejected:    slices.Clone(s.rejected),
	}
}

func (s *Session) enqueueChangeLocked() {
	s.pending = append(s.pending, s.snapshotLocked())
}

func (s *Session) deliverChanges() {
	s.mu.Lock()
	if s.delivering {
		s.mu.Unlock()

		return
	}

	s.delivering = true
	for len(s.pending) > 0 {
		state := s.pending[0]
		s.pending = s.pending[1:]
		listeners := slices.Clone(s.listeners)
		s.mu.Unlock()

		for _, listener := range listeners {
			listener(state)
		}

		s.mu.Lock()
	}

	s.delivering = false
	s.mu.Unlock()
}

func (s *Session) resetStoppedLocked() {
	s.started = false
	s.connected = false
	s.cancelWatch = nil
	s.fsmState = "IDLE"
	s.established = false
	s.gracefulRestart = false
	s.upSince = time.Time{}
	clear(s.accepted)
	clear(s.unresolved)
	clear(s.advertised)
	s.retained.Cancel()
}
