// Package ebgp runs the external BGP sessions of the WAN providers.
//
// controller uses this module to manage BGP sessions and publish their state on
// both Linux and OVS gateways. When Config.OVSDataplane is true,
// OnFamilyReadiness reconnects retained sessions after updating advertisements
// without waiting for an IPv6 path verdict.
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
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

const moduleName = "bgp_sessions"

var (
	errStateFileRequired = errors.New(
		"bgp_sessions: a configured bgp-session requires [daemon.modules.bgp_sessions] state_file",
	)
	errShutdownPanic     = errors.New("bgp_sessions: shutdown panic")
	errInvalidConfigType = errors.New("bgp_sessions: invalid config type")
)

// Session is one configured session, and an empty EndpointDest selects an
// interface without a tunnel.
type Session struct {
	controller.WANRef

	Config        bgp.SessionConfig
	BackupFor     map[netip.Prefix][]connectionid.ID
	EndpointDest  string
	EndpointTable int
}

// Config lists the sessions, the journal file of sessions that installed
// kernel routes, and the configured IPv6 main-table routes.
type Config struct {
	OVSDataplane     bool
	Sessions         []Session
	StateFile        string
	ConfiguredRoutes []ConfiguredRoute
}

// ConfiguredRoute is one configured IPv6 main-table route, and an empty Via
// matches every next hop.
type ConfiguredRoute struct {
	Interface string
	Dest      string
	Via       string
	Metric    int
}

// ModuleConfigName returns the registry key selecting this config.
//
// Controller reads this key when matching Config entries in ModuleConfigs
// during daemon startup and reload.
//
// Example:
//
//	Input:  moduleconfig.Build stores ebgp.Config in the set
//	Output: returns "bgp_sessions" as the registry key
func (Config) ModuleConfigName() string { return moduleName }

// A nonzero connectBy marks a session that retains the kernel routes of the
// previous process after KeepRoutes and starts without the peer. Reconcile adds
// the peer when the connection deadline of the retained session passes.
type managedSession struct {
	cfg       Session
	session   *bgp.Session
	running   bool
	transport string
	connectBy time.Time
}

// Module starts, stops, and advertises through one bgp.Session for each
// configured session.
type Module struct {
	controller.BaseModule

	cfg      Config
	sessions []*managedSession
	// Reconcile and Reconfigure lock the module mutex before Session.Stop calls
	// the listeners. Listeners and publish read published under publishMu only.
	publishMu   sync.Mutex
	published   []*managedSession
	owners      []routeOwner
	retaining   []retention
	makeSession func(bgp.SessionConfig, *slog.Logger) (*bgp.Session, error)
	stopped     bool
	done        chan struct{}
}

// New builds the bgp_sessions module from cfg
// without starting any BGP peers yet.
//
// Callstack: start > controller > [ebgp]
//
// Called by:
//
//	controller.New -> Lookup (loop.go)
//
// Calls:
//   - controller.NewBaseModule (in controller)
//
// What it does:
//  1. Rejects any non-nil cfg that is not an
//     ebgp.Config.
//  2. Wires bgp.NewSession as the session
//     factory for Init and Reconfigure.
//
// Example:
//
//	A Config with one ISP-A session builds a
//	Module ready for Init without dialing early.
func New(cfg controller.ModuleConfig) (*Module, error) {
	var typed Config
	if cfg != nil {
		value, ok := cfg.(Config)
		if !ok {
			slog.Warn("bgpsessions: unexpected config type", "type", fmt.Sprintf("%T", cfg))

			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, cfg)
		}

		typed = value
	}

	return &Module{
		BaseModule:  controller.NewBaseModule(moduleName),
		cfg:         typed,
		sessions:    nil,
		publishMu:   sync.Mutex{},
		published:   nil,
		owners:      nil,
		retaining:   nil,
		makeSession: bgp.NewSession,
		stopped:     false,
		done:        nil,
	}, nil
}

// Init loads the route journal, builds stopped
// BGP sessions, and starts the shutdown watcher.
//
// Callstack: start > controller > [ebgp setup]
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - loadJournal (journal.go)
//   - newManagedSession (module.go)
//   - retainRoutes (restart.go)
//   - stopOnShutdown (module.go, goroutine)
//
// What it does:
//  1. Disables the module when both sessions and
//     StateFile are empty; errors if sessions
//     exist without StateFile.
//  2. Loads retained routes, creates stopped
//     sessions, and publishes initial state.
//  3. Spawns stopOnShutdown to clean up on exit.
//
// Example:
//
//	Startup with one ISP-A session and a missing
//	journal builds a stopped session cleanly.
func (m *Module) Init(ctx context.Context, env *controller.Env) error {
	log := m.InitBase(env, "module", moduleName)
	if m.cfg.StateFile == "" {
		if len(m.cfg.Sessions) > 0 {
			log.ErrorContext(
				ctx,
				"bgp_sessions: state_file is absent",
				"sessions",
				len(m.cfg.Sessions),
				"err",
				errStateFileRequired,
			)

			return errStateFileRequired
		}

		log.DebugContext(ctx, "bgp_sessions: module disabled without a session and a state file")

		return fmt.Errorf(
			"%w: bgp_sessions: no session and no state_file",
			controller.ErrModuleDisabled,
		)
	}

	document, err := loadJournal(m.cfg.StateFile)
	if err != nil {
		log.ErrorContext(
			ctx,
			"bgp_sessions: journal unusable; routes of an earlier process stay in the kernel",
			"err",
			err,
		)
	}

	m.owners = document.Owners

	m.retaining = document.Retaining
	for _, cfg := range m.cfg.Sessions {
		entry, err := m.newManagedSession(ctx, log, cfg)
		if err != nil {
			return err
		}

		m.sessions = append(m.sessions, entry)
	}

	m.setPublished(m.sessions)

	now := time.Now()

	for _, entry := range m.sessions {
		m.retainRoutes(ctx, log, entry, now)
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
//   - retainRoutes (restart.go)
//   - publishReconfiguredLocked (module.go)
//
// What it does:
//  1. Rejects StateFile or OVSDataplane changes
//     because those require a daemon restart.
//  2. Keeps identical sessions, stops changed or
//     removed ones, and builds new ones.
//  3. Publishes the updated session list.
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

	if next.StateFile != m.cfg.StateFile {
		m.Log.WarnContext(ctx, "bgp_sessions: state_file change requires restart")

		return fmt.Errorf(
			"%w: bgp_sessions state_file requires a restart",
			controller.ErrReloadSettings,
		)
	}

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

	previous := m.sessions

	for i, entry := range previous {
		if !reused[i] {
			m.stopLocked(ctx, m.Log, entry)
		}
	}

	now := time.Now()

	for _, entry := range added {
		m.retainRoutes(ctx, m.Log, entry, now)
	}

	m.sessions = nextSessions
	m.cfg = next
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
// Calls:
//   - none (waits on m.done channel)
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
	sessionConfig.Tables = []int{unix.RT_TABLE_MAIN}
	makeSession := m.makeSession
	if makeSession == nil {
		makeSession = bgp.NewSession
	}

	session, err := makeSession(sessionConfig, log)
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
		cfg:       cfg,
		session:   session,
		running:   false,
		transport: "",
		connectBy: time.Time{},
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

	retainedOwners := m.persistShutdownRetention(stopContext, log, time.Now())

	for _, entry := range m.sessions {
		owner := sessionOwner(entry.cfg)
		if entry.running && slices.Contains(retainedOwners, owner) {
			m.stopRetainingLocked(stopContext, log, entry)

			continue
		}

		if !entry.running && slices.Contains(retainedOwners, owner) {
			continue
		}

		m.stopLocked(stopContext, log, entry)
	}
}

func init() {
	controller.Register(
		moduleName,
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return New(cfg)
		},
	)
}
