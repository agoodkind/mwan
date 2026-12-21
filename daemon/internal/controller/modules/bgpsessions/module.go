// Package bgpsessions runs the external BGP sessions of the WAN providers.
//
// controller uses this module to manage BGP sessions and publish their state on
// both Linux and OVS gateways. When Config.OVSDataplane is true,
// OnFamilyReadiness reconnects retained sessions after updating advertisements
// without waiting for an IPv6 path verdict.
package bgpsessions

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
	"goodkind.io/mwan/daemon/internal/clock"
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
//	Input:  moduleconfig.Build stores bgpsessions.Config in the set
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
	publishMu        sync.Mutex
	published        []*managedSession
	owners           []routeOwner
	retaining        []retention
	shutdownRetained map[string]bool
	clock            clock.Clock
	makeSession      func(bgp.SessionConfig, *slog.Logger) (*bgp.Session, error)
	stopped          bool
	done             chan struct{}
}

// New returns a module without sessions for a nil config and rejects any
// config of another type.
//
// It initializes an empty Module with the real clock and bgp.NewSession
// factory before Controller.Run invokes Init.
//
// Example:
//
//	Input:  Config with one ISP-A BGP session and a journal state file
//	Output: Module ready for Init without starting peers early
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
		BaseModule:       controller.NewBaseModule(moduleName),
		cfg:              typed,
		sessions:         nil,
		publishMu:        sync.Mutex{},
		published:        nil,
		owners:           nil,
		retaining:        nil,
		shutdownRetained: nil,
		clock:            clock.Real{},
		makeSession:      bgp.NewSession,
		stopped:          false,
		done:             nil,
	}, nil
}

// Init creates stopped BGP sessions and binds the module logger.
//
// If the journal file cannot be read, Init logs the failure and starts with an
// empty journal. Missing StateFile fails only when sessions are configured.
//
// Example:
//
//	Input:  startup with one ISP-A session and a missing journal file
//	Output: session created in stopped state with an empty route journal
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

	now := m.clock.Now()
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

// ProviderRoutesRetainedOnShutdown reports whether connectionID had
// configured WAN BGP sessions and whether all kept their kernel routes during
// daemon shutdown.
//
// Callers inspect this after Module.Wait returns to verify graceful-restart
// route retention for a provider. It acquires Module's mutex briefly and
// returns (configured, retained) without modifying kernel or journal state.
//
// Example:
//
//	Graceful restart peer: returns configured=true and retained=true
//	Standard BGP peer:     returns configured=true and retained=false
func (m *Module) ProviderRoutesRetainedOnShutdown(connectionID string) (bool, bool) {
	m.Lock()
	defer m.Unlock()

	retained, configured := m.shutdownRetained[connectionID]

	return configured, retained
}

// Reconfigure replaces configured BGP sessions during a runtime reload.
//
// Unchanged sessions stay running, changed and removed sessions stop, and
// next Reconcile pass starts added or replaced sessions. Changing StateFile
// or OVSDataplane requires a restart and returns ErrReloadSettings.
//
// Example:
//
//	Input:  reloaded Config adding a second session on ISP-B
//	Output: existing ISP-A peer stays up while ISP-B awaits Reconcile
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

	now := m.clock.Now()

	for _, entry := range added {
		m.retainRoutes(ctx, m.Log, entry, now)
	}

	m.sessions = nextSessions
	m.cfg = next
	m.setPublished(nextSessions)
	m.publishReconfiguredLocked(previous, nextSessions)

	return nil
}

// Wait returns after the shutdown goroutine stops every session.
//
// When Init did not start the shutdown goroutine, done is nil and Wait
// returns immediately without blocking.
//
// Example:
//
//	Input:  Controller finishes canceling context during daemon shutdown
//	Output: Wait blocks until stopOnShutdown finishes closing all sessions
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

	retainedOwners := m.persistShutdownRetention(stopContext, log, m.clock.Now())
	retainedByProvider := make(map[string]bool, len(m.sessions))

	for _, entry := range m.sessions {
		if _, exists := retainedByProvider[entry.cfg.Key()]; !exists {
			retainedByProvider[entry.cfg.Key()] = true
		}
	}

	for _, entry := range m.sessions {
		key := entry.cfg.Key()
		owner := sessionOwner(entry.cfg)
		if entry.running && slices.Contains(retainedOwners, owner) {
			if !m.stopRetainingLocked(stopContext, log, entry) {
				retainedByProvider[key] = false
			}

			continue
		}

		if !entry.running && slices.Contains(retainedOwners, owner) {
			continue
		}

		m.stopLocked(stopContext, log, entry)
		retainedByProvider[key] = false
	}

	m.shutdownRetained = retainedByProvider
}

func init() {
	controller.Register(
		moduleName,
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return New(cfg)
		},
	)
}
