package ebgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

const (
	// ModuleName identifies the external BGP controller module.
	ModuleName = "bgp_sessions"
	// MainRouteTable matches Linux RT_TABLE_MAIN.
	MainRouteTable = 254
)

var (
	errShutdownPanic     = errors.New("bgp_sessions: shutdown panic")
	errInvalidConfigType = errors.New("bgp_sessions: invalid config type")
	errMissingSessionFn  = errors.New("bgp_sessions: missing session factory")
	errMissingTransport  = errors.New("bgp_sessions: missing transport adapter")
)

// Session is one configured external BGP session.
type Session = controller.BGPSessionEntry

// Config lists the configured external BGP sessions and configured IPv6
// main-table routes.
type Config = controller.BGPSessionsConfig

// ConfiguredRoute is one configured IPv6 main-table route.
type ConfiguredRoute = controller.ConfiguredBGPRoute

// InterfaceInfo reports kernel interface presence,
// index, and administrative up state.
type InterfaceInfo struct {
	Index int
	Up    bool
	Found bool
}

// Transport reads host interfaces, local addresses,
// and kernel routes for external BGP sessions.
type Transport interface {
	InterfaceByName(name string) (InterfaceInfo, error)
	HasReadyAddress(
		ctx context.Context,
		log *slog.Logger,
		iface string,
		linkIndex int,
		addr netip.Addr,
	) (bool, error)
	ListProtocolRoutes(
		ctx context.Context,
		log *slog.Logger,
		family string,
		tableID int,
		protocol int,
	) ([]netstate.CurrentRoute, error)
	DeleteTableRoute(
		ctx context.Context,
		log *slog.Logger,
		route netstate.RouteSpec,
	) error
}

// Dependencies supplies injected runtime adapters for
// external BGP session management.
type Dependencies struct {
	NewSession func(bgpsession.Config, *slog.Logger) (*bgp.Session, error)
	Transport  Transport
}

type sessionKey struct {
	iface  string
	metric uint32
}

// A pendingConnect marks a session that retained kernel routes at startup via
// KeepRoutes and starts the speaker without adding the peer yet. Reconcile or
// OnFamilyReadiness adds the peer once export rules are ready or connectBy
// passes. deferralDeadline records the in-memory RFC 4724 section 4.1 deferral
// timer deadline started when mwan-daemon booted.
type managedSession struct {
	cfg              Session
	session          *bgp.Session
	running          bool
	transport        string
	pendingConnect   bool
	connectBy        time.Time
	deferralDeadline time.Time
}

func (e *managedSession) retainingActive(now time.Time) bool {
	if e.deferralDeadline.IsZero() || !e.deferralDeadline.After(now) {
		return false
	}

	return !e.running || len(e.session.State().Retained) > 0
}

// Module starts, stops, and advertises through one bgp.Session for each
// configured session.
type Module struct {
	controller.BaseModule

	cfg      Config
	sessions []*managedSession
	// Reconcile and Reconfigure lock the module mutex before Session.Stop calls
	// the listeners. Listeners and publish read published under publishMu only.
	publishMu    sync.Mutex
	published    []*managedSession
	sweepPending atomic.Bool
	deps         Dependencies
	stopped      bool
	done         chan struct{}
}

// New builds the bgp_sessions module from cfg
// without starting any BGP peers yet.
//
// Callstack: start > controller > [ebgp]
//
// Called by:
//
//	runtime init -> controller.Register (kernel_modules.go)
//
// Calls:
//   - controller.NewBaseModule (in controller)
//
// What it does:
//  1. Rejects any non-nil cfg that is not an
//     ebgp.Config.
//  2. Stores injected session factory and transport
//     dependencies for Init and Reconfigure.
//
// Example:
//
//	A Config with one ISP-A session builds a
//	Module ready for Init without dialing early.
func New(cfg controller.ModuleConfig, deps Dependencies) (*Module, error) {
	var typed Config
	if cfg != nil {
		value, ok := cfg.(Config)
		if !ok {
			slog.Warn("bgpsessions: unexpected config type", "type", fmt.Sprintf("%T", cfg))

			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, cfg)
		}

		typed = value
	}

	if deps.NewSession == nil {
		slog.Warn("bgpsessions: missing session factory dependency")

		return nil, errMissingSessionFn
	}

	if deps.Transport == nil {
		slog.Warn("bgpsessions: missing transport dependency")

		return nil, errMissingTransport
	}

	return &Module{
		BaseModule:   controller.NewBaseModule(ModuleName),
		cfg:          typed,
		sessions:     nil,
		publishMu:    sync.Mutex{},
		published:    nil,
		sweepPending: atomic.Bool{},
		deps:         deps,
		stopped:      false,
		done:         nil,
	}, nil
}

// Init builds stopped external BGP sessions,
// starts in-memory RFC 4724 deferral timers for
// graceful-restart sessions, and starts the
// shutdown watcher.
//
// Callstack: start > controller > [ebgp setup]
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - newManagedSession (module.go)
//   - armStartupDeferral (module.go)
//   - stopOnShutdown (module.go, goroutine)
//
// What it does:
//  1. Builds stopped sessions for each entry in
//     cfg.Sessions and marks an initial stale
//     route sweep pending.
//  2. Arms in-memory RFC 4724 deferral timers
//     for sessions with GracefulRestartSeconds.
//  3. Spawns stopOnShutdown to clean up on exit.
//
// Example:
//
//	Startup with one ISP-A session arms its
//	deferral timer in memory and leaves existing
//	Linux EBGPRouteProtocol routes intact until
//	End-of-RIB or deferral expiry.
func (m *Module) Init(ctx context.Context, env *controller.Env) error {
	log := m.InitBase(env, "module", ModuleName)

	for _, cfg := range m.cfg.Sessions {
		entry, err := m.newManagedSession(ctx, log, cfg)
		if err != nil {
			return err
		}

		m.sessions = append(m.sessions, entry)
	}

	m.setPublished(m.sessions)
	m.sweepPending.Store(true)

	now := time.Now()

	for _, entry := range m.sessions {
		m.armStartupDeferral(ctx, log, entry, now)
		m.publish(entry.cfg.Key())
	}

	done := make(chan struct{})
	m.Lock()
	m.done = done
	m.Unlock()
	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Error(
					"bgp_sessions: shutdown panicked",
					"err",
					fmt.Errorf("%w: %v", errShutdownPanic, recovered),
				)
			}
		}()
		m.stopOnShutdown(ctx, log)
	}()

	return nil
}

// Reconfigure swaps external BGP sessions on
// SIGHUP while keeping unchanged peers running.
//
// Callstack: reload > controller > [ebgp]
//
// Called by:
//
//	Controller.Reconfigure (loop.go)
//
// Calls:
//   - newManagedSession (module.go)
//   - stopLocked (reconcile.go)
//   - retainRoutes (module.go)
//   - publishReconfiguredLocked (module.go)
//
// What it does:
//  1. Rejects OVSDataplane changes because
//     switching dataplanes requires a restart.
//  2. Keeps identical sessions, stops changed or
//     removed ones, and builds new ones.
//  3. Preserves any active startup deferral
//     deadline across replaced unstarted
//     sessions and publishes the updated list.
//
// Example:
//
//	Reloading with a new ISP-B session keeps
//	ISP-A up while ISP-B waits for Reconcile.
func (m *Module) Reconfigure(ctx context.Context, settings controller.ModuleConfig) error {
	next, ok := settings.(Config)
	if !ok {
		m.Log.WarnContext(
			ctx,
			"bgp_sessions: invalid reload settings",
			"err",
			controller.ErrReloadSettings,
		)

		return fmt.Errorf("%w: bgp_sessions received %T", controller.ErrReloadSettings, settings)
	}

	m.Lock()
	defer m.Unlock()

	if next.OVSDataplane != m.cfg.OVSDataplane {
		m.Log.WarnContext(ctx, "bgp_sessions: dataplane mode change requires restart")

		return fmt.Errorf(
			"%w: bgp_sessions dataplane requires a restart",
			controller.ErrReloadSettings,
		)
	}

	reused := make([]bool, len(m.sessions))
	nextSessions := make([]*managedSession, 0, len(next.Sessions))
	added := make([]*managedSession, 0, len(next.Sessions))

	for _, nextCfg := range next.Sessions {
		var matched *managedSession

		for i, entry := range m.sessions {
			if !reused[i] && reflect.DeepEqual(entry.cfg, nextCfg) {
				reused[i] = true
				matched = entry

				break
			}
		}

		if matched != nil {
			nextSessions = append(nextSessions, matched)

			continue
		}

		entry, err := m.newManagedSession(ctx, m.Log, nextCfg)
		if err != nil {
			return err
		}

		nextSessions = append(nextSessions, entry)
		added = append(added, entry)
	}

	now := time.Now()
	previous := m.sessions
	inheritedDeadlines := make(map[sessionKey]time.Time)
	removedAny := false

	for i, entry := range previous {
		if !reused[i] {
			removedAny = true
			if !entry.running && entry.deferralDeadline.After(now) {
				key := sessionKey{
					iface:  entry.cfg.Iface,
					metric: entry.cfg.Config.RouteMetric,
				}
				inheritedDeadlines[key] = entry.deferralDeadline
			}

			m.stopLocked(ctx, m.Log, entry)
		}
	}

	for _, entry := range added {
		if entry.cfg.Config.GracefulRestartSeconds == 0 {
			continue
		}

		key := sessionKey{
			iface:  entry.cfg.Iface,
			metric: entry.cfg.Config.RouteMetric,
		}
		if deadline, found := inheritedDeadlines[key]; found {
			m.retainRoutes(ctx, m.Log, entry, deadline)
		}
	}

	m.sessions = nextSessions
	m.cfg = next
	if removedAny {
		m.sweepPending.Store(true)
	}

	m.setPublished(nextSessions)
	m.publishReconfiguredLocked(previous, nextSessions)

	return nil
}

// Wait blocks until the shutdown goroutine
// finishes stopping every external BGP session.
//
// Callstack: stop > controller > [ebgp wait]
//
// Called by:
//
//	Controller.Run -> shutdownModules (loop.go)
//
// What it does:
//  1. Returns right away if Init did not launch
//     stopOnShutdown.
//  2. Waits until m.done closes after teardown.
//
// Example:
//
//	During shutdown, Wait blocks until every
//	external BGP session finishes stopping.
func (m *Module) Wait() {
	m.Lock()
	done := m.done
	m.Unlock()
	if done != nil {
		<-done
	}
}

// ForwardingFailureImpact reports false for both IPv4 and IPv6 families.
//
// A session that fails to start already marks its provider IPv6 family not
// ready, so reporting an extra module-wide failure would block other links.
//
// Example:
//
//	Input:  one ISP-A BGP session fails to start during Reconcile
//	Output: returns false for IPv4 and IPv6 so ISP-B keeps forwarding
func (m *Module) ForwardingFailureImpact() forwarding.State {
	return forwarding.State{IPv4: false, IPv6: false}
}

func (m *Module) armStartupDeferral(
	ctx context.Context,
	log *slog.Logger,
	entry *managedSession,
	now time.Time,
) {
	if entry.cfg.Config.GracefulRestartSeconds == 0 {
		return
	}

	deferral := time.Duration(entry.cfg.Config.GracefulRestartSeconds) * time.Second
	m.retainRoutes(ctx, log, entry, now.Add(deferral))
}

func (m *Module) retainRoutes(
	ctx context.Context,
	log *slog.Logger,
	entry *managedSession,
	deadline time.Time,
) {
	if err := entry.session.KeepRoutes(ctx, deadline); err != nil {
		log.ErrorContext(
			ctx,
			"bgp_sessions: retained kernel routes unreadable; the session starts without them",
			"session",
			entry.cfg.Config.Name,
			"err",
			err,
		)

		return
	}

	entry.deferralDeadline = deadline
	entry.pendingConnect = true
	if len(entry.cfg.Config.Export) > 0 {
		hold := time.Duration(entry.cfg.Config.HoldSeconds) * time.Second
		entry.connectBy = deadline.Add(-hold)
	} else {
		entry.connectBy = time.Time{}
	}

	log.InfoContext(
		ctx,
		"bgp_sessions: deferral timer armed in memory for retained routes",
		"session",
		entry.cfg.Config.Name,
		"deadline",
		deadline,
	)
}

func (m *Module) connectWhenDue(
	ctx context.Context,
	log *slog.Logger,
	entry *managedSession,
	now time.Time,
) error {
	if !entry.pendingConnect {
		return nil
	}

	if !entry.connectBy.IsZero() && now.Before(entry.connectBy) {
		return nil
	}

	reason := "no export rules pending"
	if !entry.connectBy.IsZero() {
		reason = "the restart deadline is near"
	}

	return m.connectLocked(ctx, log, entry, reason)
}

func (m *Module) connectLocked(
	ctx context.Context,
	log *slog.Logger,
	entry *managedSession,
	reason string,
) error {
	name := entry.cfg.Config.Name
	if err := entry.session.Connect(ctx); err != nil {
		log.WarnContext(
			ctx,
			"bgp_sessions: session peer connection failed",
			"session",
			name,
			"err",
			err,
		)

		return fmt.Errorf("connect bgp session %s to its peer: %w", name, err)
	}

	log.InfoContext(
		ctx,
		"bgp_sessions: session connects to the peer",
		"session",
		name,
		"reason",
		reason,
	)
	entry.pendingConnect = false
	entry.connectBy = time.Time{}

	return nil
}

func (m *Module) stopRetainingLocked(
	ctx context.Context,
	log *slog.Logger,
	entry *managedSession,
) {
	if err := entry.session.StopRetaining(ctx); err != nil {
		log.WarnContext(
			ctx,
			"bgp_sessions: session stop with retained routes failed",
			"session",
			entry.cfg.Config.Name,
			"err",
			err,
		)
	}

	entry.running = false
	entry.transport = ""
	entry.pendingConnect = false
	entry.connectBy = time.Time{}
	entry.deferralDeadline = time.Time{}
}

func ipv6PathEvaluated(snapshot wanstate.Snapshot, connectionID string) bool {
	state := snapshot.Connections[connectionID].IPv6.Path.State

	return state == wanstate.PathReady || state == wanstate.PathUnavailable
}

func (m *Module) publishReconfiguredLocked(previous, nextSessions []*managedSession) {
	if m.Env.LiveState == nil {
		return
	}

	activeIDs := make(map[string]bool, len(nextSessions))
	for _, entry := range nextSessions {
		connectionID := entry.cfg.Key()
		if !activeIDs[connectionID] {
			activeIDs[connectionID] = true
			m.publish(connectionID)
		}
	}

	clearedIDs := make(map[string]bool, len(previous))
	for _, entry := range previous {
		connectionID := entry.cfg.Key()
		if activeIDs[connectionID] || clearedIDs[connectionID] {
			continue
		}

		clearedIDs[connectionID] = true
		m.publishMu.Lock()
		m.Env.LiveState.SetBGPSessions(connectionID, nil)
		m.publishMu.Unlock()
	}
}

func (m *Module) newManagedSession(
	ctx context.Context,
	log *slog.Logger,
	cfg Session,
) (*managedSession, error) {
	sessionConfig := cfg.Config
	sessionConfig.Interface = cfg.Iface
	sessionConfig.Tables = []int{MainRouteTable}

	session, err := m.deps.NewSession(sessionConfig, log)
	if err != nil {
		log.ErrorContext(
			ctx,
			"bgp_sessions: session configuration rejected",
			"connection_id",
			cfg.Key(),
			"err",
			err,
		)

		return nil, fmt.Errorf("bgp_sessions: connection %s: %w", cfg.Key(), err)
	}

	session.OnChange(m.listener(cfg))

	return &managedSession{
		cfg:              cfg,
		session:          session,
		running:          false,
		transport:        "",
		pendingConnect:   false,
		connectBy:        time.Time{},
		deferralDeadline: time.Time{},
	}, nil
}

func (m *Module) setPublished(sessions []*managedSession) {
	m.publishMu.Lock()
	m.published = slices.Clone(sessions)
	m.publishMu.Unlock()
}

func (m *Module) stopOnShutdown(ctx context.Context, log *slog.Logger) {
	<-ctx.Done()
	stopContext := context.WithoutCancel(ctx)
	m.Lock()
	defer m.Unlock()
	m.stopped = true

	for _, entry := range m.sessions {
		if entry.cfg.Config.GracefulRestartSeconds > 0 {
			if entry.running && entry.session.GracefulRestartNegotiated() {
				m.stopRetainingLocked(stopContext, log, entry)

				continue
			}

			if !entry.running && len(entry.session.State().Retained) > 0 {
				entry.session.CancelRetention()

				continue
			}
		}

		m.stopLocked(stopContext, log, entry)
	}
}
