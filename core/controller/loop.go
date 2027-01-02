package controller

// Controller startup loads the role's modules for link and lease events and
// forwarding status evaluation. Health probing runs in its own runtime service
// and publishes verdicts to LiveState.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/core/clock"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/wanstate"
)

// Controller runs modules for one gateway role, dispatches kernel link events,
// and publishes per-family forwarding status after each reconciliation pass.
type Controller struct {
	cfg              Config
	log              *slog.Logger
	role             string
	modules          []Module
	attemptedModules []Module
	env              *Env

	// reconcileReq lets a module request a prompt reconcile pass. The channel
	// has capacity one, so queued requests coalesce into one pass.
	reconcileReq  chan struct{}
	reloadSignals <-chan os.Signal
	reload        func(context.Context) error
	monitorEvents <-chan netstate.Event
	stopMonitors  context.CancelFunc
	clk           clock.Clock

	mu               sync.Mutex
	startedAt        time.Time
	forwardingStatus forwarding.FamilyStatus
}

// SpanAttr stores one key/value attribute for
// controller loop tracing spans.
type SpanAttr struct {
	Key   string
	Value string
}

// SpanStarter derives a traced child context for one
// controller loop operation.
type SpanStarter func(
	ctx context.Context,
	operation string,
	attrs ...SpanAttr,
) context.Context

// Config supplies the gateway role, monitored connections, module settings,
// live state store, and optional forwarding status callback for Controller.
type Config struct {
	Role              string
	Connections       []interfaceintent.Connection
	ReconcileInterval time.Duration

	// Dataplane selects forwarding modules and forwarding readiness rules.
	// When nil, controller infers kernel or OVS mode from ModuleConfigs.
	Dataplane dataplane.Dataplane

	// Notifier is the boundary every alert exits through. The controller wires
	// it directly into env.Alerts. A nil Notifier degrades to NullNotifier
	// (no alerts emitted).
	Notifier notify.Notifier

	// Each module's Constructor receives ModuleConfigs[Name()].
	ModuleConfigs ModuleConfigSet

	// LiveState receives each module's reconciled snapshot. The optional
	// management surface reads the same store when available.
	LiveState *wanstate.Store

	// OnForwardingStatus is called synchronously outside the controller lock
	// whenever reconciliation stores a new per-family forwarding status.
	OnForwardingStatus func(forwarding.FamilyStatus)

	// HealthStartupPending reports whether the standalone health service is
	// still completing its initial startup probe cycle.
	HealthStartupPending func() bool

	// MonitorFactory opens kernel interface monitors for configured links.
	MonitorFactory MonitorFactory

	// Sysctl provides kernel sysctl access to modules via Env.Sysctl.
	Sysctl netstate.SysctlRunner

	// NftWatcher observes nftables table and chain deletions.
	NftWatcher NftWatcher

	// Clock supplies wall-clock time and periodic ticks. Zero uses clock.NewReal().
	Clock clock.Clock

	// StartSpan optionally wraps controller loop iterations with correlation
	// or tracing context.
	StartSpan SpanStarter
}

const defaultReconcileInterval = 60 * time.Second

var (
	errDuplicateInterface  = errors.New("controller.New: multiple connections use interface")
	errLogRequired         = errors.New("controller.New: log is required")
	errRoleRequired        = errors.New("controller.New: cfg.Role is required")
	errModuleNotRegistered = errors.New("controller: module is not registered")
)

// New validates cfg and builds all modules for
// cfg.Role.
//
// Callstack: start > daemon > [controller] > loop
//
// Called by:
//
//	runDaemon -> prepareController
//	(daemon_start.go)
//
// Calls:
//   - Config.moduleNames (roles.go)
//   - Lookup and module constructors
//
// What it does:
//  1. Rejects a nil logger, empty role, or
//     duplicate connection interface names.
//  2. Picks module order for cfg.Role, using
//     Dataplane.ModuleNames when set.
//  3. Looks up and builds each module with its
//     entry from cfg.ModuleConfigs.
//
// Example:
//
//	Input: valid Config for role "wan" with
//	enwan0 and enlan0.
//	Output: Controller with every wan module.
func New(log *slog.Logger, cfg Config) (*Controller, error) {
	if log == nil {
		return nil, errLogRequired
	}

	if cfg.Role == "" {
		return nil, errRoleRequired
	}

	seen := make(map[string]bool, len(cfg.Connections))
	for _, connection := range cfg.Connections {
		if seen[connection.Name] {
			return nil, fmt.Errorf("%w %q", errDuplicateInterface, connection.Name)
		}

		seen[connection.Name] = true
	}

	if cfg.ReconcileInterval == 0 {
		cfg.ReconcileInterval = defaultReconcileInterval
	}

	dlog := log.With("component", "controller", "role", cfg.Role)
	dlog.Info(
		"controller: New entry",
		"reconcile_interval",
		cfg.ReconcileInterval.String(),
		"registered_modules",
		RegisteredNames(),
	)

	names, err := cfg.moduleNames()
	if err != nil {
		dlog.Warn("controller: cannot select modules", "err", err)

		return nil, err
	}

	modules := make([]Module, 0, len(names))
	for _, name := range names {
		ctor, ok := Lookup(name)
		if !ok {
			dlog.Warn("controller: module not registered", "module", name)

			return nil, fmt.Errorf(
				"%w: role %q references %q (registered: %v)",
				errModuleNotRegistered,
				cfg.Role,
				name,
				RegisteredNames(),
			)
		}

		mcfg := cfg.ModuleConfigs[name]

		mod, err := ctor(mcfg)
		if err != nil {
			dlog.Warn("controller: construct module failed", "module", name, "err", err)

			return nil, fmt.Errorf("construct module %q: %w", name, err)
		}

		dlog.Debug(
			"controller: module constructed",
			"module",
			name,
			"config_type",
			moduleConfigType(mcfg),
		)

		modules = append(modules, mod)
	}

	clk := cfg.Clock
	if clk == nil {
		clk = clock.NewReal()
	}

	ctrl := &Controller{
		cfg:              cfg,
		log:              dlog,
		role:             cfg.Role,
		modules:          modules,
		attemptedModules: nil,
		env:              nil,
		reloadSignals:    nil,
		reload:           nil,
		reconcileReq:     make(chan struct{}, 1),
		monitorEvents:    nil,
		stopMonitors:     nil,
		clk:              clk,
		mu:               sync.Mutex{},
		startedAt:        time.Time{},
		forwardingStatus: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
	}
	dlog.Info("controller: ready", "module_count", len(modules))

	return ctrl, nil
}

// ErrReloadSettings identifies settings a module cannot apply.
var ErrReloadSettings = errors.New("invalid module settings for reload")

// ModuleReconfigure allows a running module to replace its settings.
type ModuleReconfigure interface {
	Reconfigure(ctx context.Context, settings ModuleConfig) error
}

// SetReloadHandler registers the OS signal channel and reload callback that
// Controller.Run invokes when a reload signal arrives.
//
// Callers invoke SetReloadHandler before Controller.Run enters its main loop.
// Signals received on signals trigger handler synchronously on the loop
// goroutine; passing a nil channel or nil handler disables signal reloads.
//
// Example:
//
//	Signal received: SIGHUP pauses periodic reconciliation on the main loop
//	Handler invoked: reloads network.json or rolls back on failure
func (c *Controller) SetReloadHandler(
	signals <-chan os.Signal,
	handler func(context.Context) error,
) {
	c.reloadSignals = signals
	c.reload = handler
}

// Reconfigure applies updated module settings and connections from Run's reload
// handler, then runs apply.
//
// If module reconfiguration or apply fails, Reconfigure restores prior module
// settings, queues a reconciliation pass, and returns the joined errors.
//
// Example:
//
//	Input:  reloaded network.json changing ISP-A BGP timers
//	Output: bgpsessions updates timers or rolls back on failure
func (c *Controller) Reconfigure(
	ctx context.Context,
	settings Config,
	apply func() error,
) error {
	previous := maps.Clone(c.cfg.ModuleConfigs)
	requested := maps.Clone(settings.ModuleConfigs)
	previousConnections := c.env.reloadedConnections.Load()
	c.env.reloadedConnections.Store(&settings.Connections)
	err := c.configureModules(ctx, settings.ModuleConfigs, false)
	if err == nil {
		err = apply()
	}

	if err == nil {
		c.reportReloadFields(ctx, requested)
		c.replaceConnectionMonitors(ctx, settings.Connections)

		return nil
	}

	c.env.reloadedConnections.Store(previousConnections)
	rollbackErr := c.configureModules(ctx, previous, true)
	if rollbackErr != nil {
		c.log.ErrorContext(ctx, "restore module settings after failed reload", "err", rollbackErr)
	}

	c.requestReconcile("restore dataplane after failed reload")

	return errors.Join(err, rollbackErr)
}

func equalModuleSettings(next, current ModuleConfig) bool {
	if comparison, ok := next.(interface{ EqualSettings(other ModuleConfig) bool }); ok {
		return comparison.EqualSettings(current)
	}

	return reflect.DeepEqual(next, current)
}

// Run starts link monitors, initializes modules,
// and runs the main loop until ctx is canceled.
//
// Callstack: start > services > [loop] > modules
//
// Called by:
//
//	runService -> ControllerService.Run
//	(service.go)
//
// Calls:
//   - startConnectionMonitors (loop.go)
//   - initModules -> Module.Init (loop.go)
//   - runLoop (loop.go)
//   - shutdownModules -> Module.Shutdown (loop.go)
//
// What it does:
//  1. Starts kernel interface monitors.
//  2. Initializes every module in role order.
//  3. Loops on SIGHUP reloads, kernel events,
//     ticks, and reconcile requests.
//  4. Stops monitors, shuts down modules in
//     reverse order, and waits for workers.
//
// Example:
//
//	Daemon startup calls Run with the root ctx;
//	modules reconcile until SIGTERM cancels it.
func (c *Controller) Run(ctx context.Context) error {
	parentCtx := ctx
	moduleCtx, cancelModules := context.WithCancel(parentCtx)
	c.attemptedModules = nil

	c.mu.Lock()
	c.startedAt = c.now()
	c.mu.Unlock()

	c.log.InfoContext(moduleCtx, "controller: Run entry")

	defer func() {
		if c.stopMonitors != nil {
			c.stopMonitors()
		}

		cancelModules()
	}()

	c.startConnectionMonitors(moduleCtx)

	notifier := c.cfg.Notifier
	if notifier == nil {
		notifier = notify.NullNotifier{}
	}

	// Populate daemon-supplied runtime inputs before any module runs Init.
	// Shared state (OwnedLinks, OwnedAddresses, Delegations) and module-owned
	// hooks (PrepareOwnedLink, PrepareLocalIPv6, NPTAddresses,
	// TunnelEndpointRoutes) start nil and are set by their owning modules
	// during Init. OnLinkReady is allocated up front so links can start
	// monitors before addresses registers its symmetric IPv4 and IPv6 handler.
	c.env = &Env{
		monitorDispatch:      make(chan func()),
		Connections:          c.cfg.Connections,
		reloadedConnections:  atomic.Pointer[[]interfaceintent.Connection]{},
		Sysctl:               c.cfg.Sysctl,
		StartMonitor:         c.cfg.MonitorFactory,
		NftWatcher:           c.cfg.NftWatcher,
		Log:                  c.log,
		Alerts:               notifier,
		RequestReconcile:     c.requestReconcile,
		LiveState:            c.cfg.LiveState,
		ReconcileInterval:    c.cfg.ReconcileInterval,
		OwnedLinks:           nil,
		OwnedAddresses:       nil,
		Delegations:          nil,
		PrepareOwnedLink:     nil,
		PrepareLocalIPv6:     nil,
		OnLinkReady:          &LinkReadyHandler{mu: sync.RWMutex{}, handle: nil},
		NPTAddresses:         nil,
		TunnelEndpointRoutes: nil,
	}
	c.publishStartingPaths()

	runErr := c.initModules(moduleCtx)
	if runErr == nil {
		runErr = c.runLoop(moduleCtx)
	}

	if c.stopMonitors != nil {
		c.stopMonitors()
	}

	cancelModules()

	joinedErr := errors.Join(runErr, c.shutdownModules(context.WithoutCancel(parentCtx)))
	if joinedErr != nil {
		c.log.ErrorContext(parentCtx, "controller: daemon exited with error", "err", joinedErr)
	}

	return joinedErr
}

// ModuleRunning reports whether name initialized and remains active.
//
// It checks the active module slice after initModules drops modules that
// returned ErrModuleDisabled during startup.
//
// Example:
//
//	Input:  caller checks "bgp_sessions" after startup on a host with BGP
//	Output: returns true when bgp_sessions passed Init and stays enabled
func (c *Controller) ModuleRunning(name string) bool {
	return slices.ContainsFunc(
		c.modules,
		func(module Module) bool {
			return module.Name() == name
		},
	)
}

// RequestReconcile asks the controller loop to run a reconciliation pass
// promptly rather than waiting for the periodic interval.
//
// Callers outside the controller loop (such as the standalone health service)
// invoke RequestReconcile after committing new verdicts to LiveState. The call
// is non-blocking and coalesces concurrent requests.
//
// Example:
//
//	Input:  health service transitions wan-a from healthy to unhealthy
//	Output: controller loop wakes and reconciles routing without delay
func (c *Controller) RequestReconcile(reason string) {
	c.requestReconcile(reason)
}

func (c *Controller) configureModules(
	ctx context.Context,
	settings ModuleConfigSet,
	restoring bool,
) error {
	var failures error

	for _, attempted := range c.attemptedModules {
		name := attempted.Name()
		next := settings[name]
		mod, supported := attempted.(ModuleReconfigure)
		unchanged := equalModuleSettings(next, c.cfg.ModuleConfigs[name])
		if unchanged &&
			(restoring || !supported || next == nil || !slices.Contains(c.modules, attempted)) {
			continue
		}

		if !supported || !slices.Contains(c.modules, attempted) {
			settings[name] = c.cfg.ModuleConfigs[name]

			continue
		}

		if err := mod.Reconfigure(ctx, next); err != nil {
			c.log.ErrorContext(ctx, "module reload failed", "module", name, "err", err)
			failure := fmt.Errorf("reconfigure %s: %w", name, err)
			if !restoring {
				return failure
			}

			failures = errors.Join(failures, failure)

			continue
		}

		if c.cfg.ModuleConfigs == nil {
			c.cfg.ModuleConfigs = make(ModuleConfigSet)
		}

		c.cfg.ModuleConfigs[name] = next
	}

	return failures
}

func (c *Controller) reportReloadFields(ctx context.Context, requested ModuleConfigSet) {
	now := c.now()

	for _, attempted := range c.attemptedModules {
		name := attempted.Name()
		if equalModuleSettings(requested[name], c.cfg.ModuleConfigs[name]) {
			c.env.Alerts.Resolve(
				ctx,
				"reload-field",
				name,
				"module settings match running configuration",
			)

			continue
		}

		c.env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    "reload-field",
				Key:     name,
				Message: "module settings require restart",
				Fields:  []slog.Attr{slog.String("field", name)},
			},
		)
	}
}

func (c *Controller) monitorConnections(ctx context.Context) <-chan netstate.Event {
	events := make(chan netstate.Event)
	if c.cfg.MonitorFactory == nil {
		return events
	}

	interfaces := make([]string, 0, len(c.cfg.Connections))
	for _, connection := range c.cfg.Connections {
		interfaces = append(interfaces, connection.Name)
	}

	StartIfaceMonitors(
		ctx,
		c.log,
		c.cfg.MonitorFactory,
		"controller",
		interfaces,
		c.cfg.Connections,
		func(ctx context.Context, _ *slog.Logger, event netstate.Event) {
			select {
			case events <- event:
			case <-ctx.Done():
			}
		},
	)

	return events
}

func (c *Controller) startConnectionMonitors(ctx context.Context) {
	monitorCtx, stop := context.WithCancel(ctx)
	c.stopMonitors = stop
	c.monitorEvents = c.monitorConnections(monitorCtx)
}

func (c *Controller) replaceConnectionMonitors(
	ctx context.Context,
	connections []interfaceintent.Connection,
) {
	if reflect.DeepEqual(c.cfg.Connections, connections) {
		return
	}

	c.stopMonitors()
	c.cfg.Connections = connections
	c.startConnectionMonitors(ctx)
}

func (c *Controller) initModules(ctx context.Context) error {
	// Init each module in role order. Other initialization errors stop startup.
	// ErrModuleDisabled excludes a module with absent or unusable optional
	// configuration from the remaining dispatch calls.
	enabledModules := make([]Module, 0, len(c.modules))
	for _, mod := range c.modules {
		mlog := c.log.With("module", mod.Name(), "phase", "init")
		mlog.DebugContext(ctx, "controller: module Init")
		c.attemptedModules = append(c.attemptedModules, mod)
		err := mod.Init(ctx, c.env)
		if errors.Is(err, ErrModuleDisabled) {
			mlog.DebugContext(
				ctx,
				"controller: module disabled, skipping for controller lifetime",
				"reason",
				err.Error(),
			)

			continue
		}

		if err != nil {
			mlog.WarnContext(ctx, "controller: module init failed", "err", err)

			return fmt.Errorf("module %s Init: %w", mod.Name(), err)
		}

		enabledModules = append(enabledModules, mod)
	}

	c.modules = enabledModules

	return nil
}

func (c *Controller) shutdownModules(ctx context.Context) error {
	var failures error

	for _, module := range slices.Backward(c.attemptedModules) {
		if closer, ok := module.(ModuleShutdown); ok {
			if err := closer.Shutdown(
				ctx,
				c.log.With("module", module.Name(), "phase", "shutdown"),
			); err != nil {
				failures = errors.Join(
					failures,
					fmt.Errorf("module %s Shutdown: %w", module.Name(), err),
				)
			}
		}
	}

	for _, module := range slices.Backward(c.attemptedModules) {
		if worker, ok := module.(interface{ Wait() }); ok {
			worker.Wait()
		}
	}

	return failures
}

func (c *Controller) startLoopSpan(
	ctx context.Context,
	operation string,
	extra ...SpanAttr,
) context.Context {
	if c.cfg.StartSpan == nil {
		return ctx
	}

	return c.cfg.StartSpan(ctx, operation, extra...)
}

func (c *Controller) now() time.Time {
	if c.clk != nil {
		return c.clk.Now()
	}

	return time.Now()
}

func (c *Controller) runLoop(ctx context.Context) error {
	// Initial reconcile pass.
	initialCtx := c.startLoopSpan(ctx, "initial_reconcile")
	initLog := c.log.With("phase", "initial-reconcile")
	c.reconcileAll(initialCtx, initLog)

	clk := c.clk
	if clk == nil {
		clk = clock.NewReal()
	}

	tick := clk.NewTicker(c.cfg.ReconcileInterval)
	defer tick.Stop()

	c.log.InfoContext(ctx, "controller: entering main loop")

	for {
		select {
		case <-ctx.Done():
			c.log.DebugContext(ctx, "controller: ctx cancelled; exiting (kernel state preserved)")

			return nil
		case event := <-c.monitorEvents:
			eventCtx := c.startLoopSpan(
				ctx,
				"kernel_event",
				SpanAttr{Key: "event", Value: event.Kind.String()},
				SpanAttr{Key: "iface", Value: event.Iface},
			)
			elog := c.log.With(
				"phase",
				"kernel-event",
				"kind",
				event.Kind.String(),
				"iface",
				event.Iface,
			)
			c.dispatchEvent(eventCtx, elog, event)

			if event.Kind == netstate.EvResync {
				c.reconcileAll(eventCtx, elog)
			}

		case <-tick.C():
			tickCtx := c.startLoopSpan(ctx, "periodic_reconcile")
			tlog := c.log.With("phase", "periodic-reconcile")
			tlog.DebugContext(tickCtx, "controller: tick")
			c.reconcileAll(tickCtx, tlog)
			c.evaluateAlertsAll(tickCtx, tlog, c.now())

		case <-c.reloadSignals:
			// Use controller context for replacement link monitors so those
			// monitors continue running after reload.
			c.reloadDocument(ctx)

		case dispatch := <-c.env.monitorDispatch:
			dispatch()

		case <-c.reconcileReq:
			reqCtx := c.startLoopSpan(ctx, "requested_reconcile")
			rlog := c.log.With("phase", "requested-reconcile")
			rlog.DebugContext(reqCtx, "controller: reconcile on request")
			c.reconcileAll(reqCtx, rlog)
			c.evaluateAlertsAll(reqCtx, rlog, c.now())
		}
	}
}

func (c *Controller) reloadDocument(ctx context.Context) {
	if err := c.reload(ctx); err != nil {
		c.log.ErrorContext(ctx, "controller: network document reload failed", "err", err)
		c.env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     c.now(),
				Level:   slog.LevelError,
				Kind:    "network_reload",
				Key:     c.role,
				Message: err.Error(),
				Fields:  nil,
			},
		)

		return
	}

	c.env.Alerts.Resolve(ctx, "network_reload", c.role, "network document reloaded")
	c.reconcileAll(ctx, c.log)
}

func (c *Controller) requestReconcile(reason string) {
	select {
	case c.reconcileReq <- struct{}{}:
		c.log.Debug("controller: reconcile requested", "reason", reason)
	default:
		c.log.Debug("controller: reconcile already queued; coalescing", "reason", reason)
	}
}

// reconcileAll reconciles every active module in
// order and updates IPv4/IPv6 forwarding status.
// Remaining modules still run after one fails.
//
// Callstack: loop > [reconcile] > health > OVS
//
// Called by:
//
//	Controller.Run -> runLoop (loop.go)
//	Controller.reloadDocument (loop.go)
//
// Calls:
//   - Module.Reconcile (each active module)
//   - evaluateAndPublishReadiness (family_status.go)
//   - OnFamilyReadiness (readiness observers)
//   - setForwardingStatus (loop.go)
//
// What it does:
//  1. Reconciles each active module in role
//     order.
//  2. Delegates per-family forwarding readiness
//     evaluation to the active Dataplane.
//  3. Notifies readiness observers and publishes
//     the updated forwarding status.
func (c *Controller) reconcileAll(ctx context.Context, log *slog.Logger) {
	var routingGeneration uint64
	if c.cfg.LiveState != nil {
		routingGeneration = c.cfg.LiveState.Snapshot().RoutingGeneration
	}

	var (
		failed         forwarding.State
		routingFailure error
	)

	for _, mod := range c.modules {
		mlog := log.With("module", mod.Name())
		mlog.DebugContext(ctx, "controller: Reconcile")

		if err := mod.Reconcile(ctx, mlog); err != nil {
			mlog.WarnContext(ctx, "controller: module Reconcile failed", "err", err)
			if mod.Name() == wanRoutesModule {
				routingFailure = err
			} else if !isInitialApplyPending(mod) {
				impact := forwardingFailureImpact(mod, err)
				failed.IPv4 = failed.IPv4 || impact.IPv4
				failed.IPv6 = failed.IPv6 || impact.IPv6
			}
		}
	}

	// An interrupted check cannot establish that forwarding failed. Keep the last verdict.
	if ctx.Err() != nil {
		return
	}

	if c.role != roleWAN {
		c.setForwardingStatus(statusFromState(c.reportedForwardingReadiness()))

		return
	}

	// Sample pending flags before taking the readiness snapshot so a concurrent
	// OVS apply or startup health probe completion cannot clear pending after
	// EvaluateReadiness already observed the pre-completion state.
	basePending := c.ovsInitialApplyPending() || c.healthStartupProbePending()
	applyPending := c.ovsApplyPending()

	var state forwarding.State
	var starting forwarding.State
	if c.cfg.LiveState != nil {
		snapshot := c.cfg.LiveState.Snapshot()
		state, starting = c.evaluateAndPublishReadiness(
			snapshot,
			snapshot.RoutingGeneration != routingGeneration,
			routingFailure,
			failed,
		)

		for _, m := range c.modules {
			if observer, ok := m.(FamilyReadinessObserver); ok {
				observer.OnFamilyReadiness(ctx, log.With("module", m.Name()))
			}
		}
	}

	current := c.ForwardingStatus()
	pendingIPv4 := basePending ||
		((applyPending || starting.IPv4) && current.IPv4 == forwarding.StatusUnknown)
	pendingIPv6 := basePending ||
		((applyPending || starting.IPv6) && current.IPv6 == forwarding.StatusUnknown)
	status := forwarding.FamilyStatus{
		IPv4: familyForwardingStatus(state.IPv4, failed.IPv4, pendingIPv4),
		IPv6: familyForwardingStatus(state.IPv6, failed.IPv6, pendingIPv6),
	}
	c.setForwardingStatus(status)
}

func (c *Controller) internalForwardingReadiness(state forwarding.State) forwarding.State {
	for _, connection := range c.cfg.Connections {
		if connection.Owner != interfaceintent.OwnerMWAN ||
			connection.Roles&interfaceintent.RoleInternal == 0 ||
			connection.Enabled != nil && !*connection.Enabled {
			continue
		}

		linkReady := false
		if c.env.OwnedLinks != nil {
			result, found := c.env.OwnedLinks.Get(connection.ID.String())
			linkReady = found && result.Status == netstate.OwnedLinkReady
		}

		familyReady := func(family string, settings *interfaceintent.Family) bool {
			if settings.Forwarding != nil && !*settings.Forwarding {
				return false
			}

			return linkReady && c.env.OwnedAddresses != nil &&
				c.env.OwnedAddresses.FamilyReady(connection.ID.String(), family)
		}
		if connection.IPv4 != nil {
			state.IPv4 = state.IPv4 && familyReady("ipv4", &connection.IPv4.Family)
		}

		if connection.IPv6 != nil {
			state.IPv6 = state.IPv6 && familyReady("ipv6", &connection.IPv6.Family)
		}
	}

	return state
}

// dispatchEvent fans out one kernel event to every module.
func (c *Controller) dispatchEvent(ctx context.Context, log *slog.Logger, ev netstate.Event) {
	for _, m := range c.modules {
		mlog := log.With("module", m.Name())
		if err := m.OnKernelEvent(ctx, mlog, ev); err != nil {
			mlog.WarnContext(ctx, "controller: module OnKernelEvent failed", "err", err)
		}
	}
}

func (c *Controller) evaluateAlertsAll(ctx context.Context, log *slog.Logger, now time.Time) {
	for _, m := range c.modules {
		mlog := log.With("module", m.Name())
		m.EvaluateAlerts(ctx, mlog, now)
	}
}

func moduleConfigType(cfg ModuleConfig) string {
	if cfg == nil {
		return "<nil>"
	}

	return cfg.ModuleConfigName()
}
