package ifmgr

// Interface manager startup loads the role's modules for link and lease events
// and forwarding readiness. During reconciliation on an OVS gateway, the
// daemon runs the health module before the OVS module.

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

	"goodkind.io/mwan/gateway/interfaceintent"
	internalclock "goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/notify"
	"goodkind.io/mwan/gateway/internal/tracing"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

// Daemon runs modules for one gateway role.
//
// When wan1 loses its link, mwan ifmgr passes a kernel event to each
// module in its WAN role.
type Daemon struct {
	cfg              DaemonConfig
	log              *slog.Logger
	role             string
	modules          []Module
	attemptedModules []Module
	clock            internalclock.Clock
	env              *Env

	// reconcileReq lets a module request a prompt reconcile pass. The channel
	// has capacity one, so queued requests coalesce into one pass.
	reconcileReq  chan struct{}
	reloadSignals <-chan os.Signal
	reload        func(context.Context) error
	monitorEvents <-chan netif.Event
	stopMonitors  context.CancelFunc

	mu               sync.Mutex
	startedAt        time.Time
	forwardingReport forwardingready.Report
	readinessServer  *forwardingready.Server
}

// DaemonConfig supplies links to monitor and a reconciliation interval.
// For example, listing wan0 and wan1 in WANCONFIG makes mwan ifmgr monitor
// both links. TOML sets how often mwan ifmgr reconciles.
type DaemonConfig struct {
	Role              string
	Connections       []interfaceintent.Connection
	ReconcileInterval time.Duration

	// Notifier is the boundary every email exits through. The daemon wires
	// it into env.Alerts via WrapNotifier so existing module call sites
	// keep using the AlertManager surface. cmd/mwan builds the Notifier
	// from cfg.Email plus cfg.Notify (via notify.FromConfig) so the
	// per-(kind, key) state machine and the email sink share one path.
	// A nil Notifier degrades to NullNotifier (journald-only via the
	// daemon's own logger; no email).
	Notifier notify.Notifier

	// Each module's Constructor receives ModuleConfigs[Name()].
	ModuleConfigs ModuleConfigSet

	// LiveState receives each module's reconciled snapshot. The optional
	// management surface reads the same store when available.
	LiveState *wanstate.Store

	ForwardingReadySocket  string
	ForwardingReadyTimeout time.Duration
}

var errDuplicateInterface = errors.New("ifmgr.NewDaemon: multiple connections use interface")

// NewDaemon constructs the modules registered for the configured role.
// If a WAN configuration assigns wan0 to two connections, NewDaemon
// rejects it before starting any workers.
func NewDaemon(log *slog.Logger, cfg DaemonConfig) (*Daemon, error) {
	if log == nil {
		return nil, fmt.Errorf("ifmgr.NewDaemon: log is required")
	}

	if cfg.Role == "" {
		return nil, fmt.Errorf("ifmgr.NewDaemon: cfg.Role is required")
	}

	seen := make(map[string]bool, len(cfg.Connections))
	for _, connection := range cfg.Connections {
		if seen[connection.Name] {
			return nil, fmt.Errorf("%w %q", errDuplicateInterface, connection.Name)
		}

		seen[connection.Name] = true
	}

	if cfg.ReconcileInterval == 0 {
		cfg.ReconcileInterval = 60 * time.Second
	}

	dlog := log.With("daemon", "ifmgr", "role", cfg.Role)
	dlog.Info(
		"ifmgr: NewDaemon entry",
		"reconcile_interval",
		cfg.ReconcileInterval.String(),
		"registered_modules",
		RegisteredNames(),
	)

	names, err := cfg.moduleNames()
	if err != nil {
		dlog.Warn("ifmgr: cannot select modules", "err", err)
		return nil, err
	}

	modules := make([]Module, 0, len(names))
	for _, name := range names {
		ctor, ok := Lookup(name)
		if !ok {
			dlog.Warn("ifmgr: module not registered", "module", name)

			return nil, fmt.Errorf(
				"ifmgr: role %q references module %q which is not registered "+
					"(registered: %v)",
				cfg.Role,
				name,
				RegisteredNames(),
			)
		}

		mcfg := cfg.ModuleConfigs[name]

		mod, err := ctor(mcfg)
		if err != nil {
			dlog.Warn("ifmgr: construct module failed", "module", name, "err", err)
			return nil, fmt.Errorf("construct module %q: %w", name, err)
		}

		dlog.Debug(
			"ifmgr: module constructed",
			"module",
			name,
			"config_type",
			moduleConfigType(mcfg),
		)

		modules = append(modules, mod)
	}

	d := &Daemon{
		cfg:              cfg,
		log:              dlog,
		role:             cfg.Role,
		modules:          modules,
		attemptedModules: nil,
		clock:            nil,
		env:              nil,
		reloadSignals:    nil,
		reload:           nil,
		reconcileReq:     make(chan struct{}, 1),
		monitorEvents:    nil,
		stopMonitors:     nil,
		mu:               sync.Mutex{},
		startedAt:        time.Time{},
		forwardingReport: forwardingready.Report{
			IPv4:             forwardingready.StatusNotDetermined,
			IPv6:             forwardingready.StatusNotDetermined,
			Stopped:          false,
			IPv4StaysInPlace: false,
			IPv6StaysInPlace: false,
		},
		readinessServer: nil,
	}
	dlog.Info("ifmgr: Daemon ready", "module_count", len(modules))

	return d, nil
}

// ErrReloadSettings identifies settings a module cannot apply.
var ErrReloadSettings = errors.New("invalid module settings for reload")

// ModuleReconfigure allows a running module to replace its settings.
type ModuleReconfigure interface {
	Reconfigure(ctx context.Context, settings ModuleConfig) error
}

// SetReloadHandler registers the signal source before Run starts.
func (d *Daemon) SetReloadHandler(signals <-chan os.Signal, handler func(context.Context) error) {
	d.reloadSignals = signals
	d.reload = handler
}

// Reconfigure applies module settings from Run's reload handler.
// If a networkd write fails, Reconfigure restores previous module settings
// and requests reconciliation.
func (d *Daemon) Reconfigure(
	ctx context.Context,
	settings DaemonConfig,
	apply func() error,
) error {
	previous := maps.Clone(d.cfg.ModuleConfigs)
	requested := maps.Clone(settings.ModuleConfigs)
	previousConnections := d.env.reloadedConnections.Load()
	d.env.reloadedConnections.Store(&settings.Connections)
	err := d.configureModules(ctx, settings.ModuleConfigs, false)
	if err == nil {
		err = apply()
	}

	if err == nil {
		d.reportReloadFields(ctx, requested)
		d.replaceConnectionMonitors(ctx, settings.Connections)

		return nil
	}

	d.env.reloadedConnections.Store(previousConnections)
	rollbackErr := d.configureModules(ctx, previous, true)
	if rollbackErr != nil {
		d.log.ErrorContext(ctx, "restore module settings after failed reload", "err", rollbackErr)
	}

	d.requestReconcile("restore dataplane after failed reload")

	return errors.Join(err, rollbackErr)
}

func equalModuleSettings(next, current ModuleConfig) bool {
	if comparison, ok := next.(interface{ EqualSettings(other ModuleConfig) bool }); ok {
		return comparison.EqualSettings(current)
	}

	return reflect.DeepEqual(next, current)
}

// Run starts gateway modules and monitors their configured links.
// On shutdown, mwan's addresses module stops its DHCPv4 clients for
// active WAN connections.
func (d *Daemon) Run(ctx context.Context) (resultErr error) {
	parentCtx := ctx
	moduleCtx, cancelModules := context.WithCancel(parentCtx)
	d.attemptedModules = nil

	if d.clock == nil {
		d.clock = internalclock.Real{}
	}

	d.mu.Lock()
	d.startedAt = d.clock.Now()
	d.mu.Unlock()

	d.log.InfoContext(moduleCtx, "ifmgr: Run entry")

	readiness, err := d.startReadinessServer(parentCtx)
	if err != nil {
		cancelModules()
		return err
	}

	defer func() {
		if d.stopMonitors != nil {
			d.stopMonitors()
		}

		cancelModules()
		cleanStop := parentCtx.Err() != nil
		resultErr = errors.Join(resultErr, d.shutdownModules(context.WithoutCancel(parentCtx)))
		d.stopReadinessServer(readiness, cleanStop)
	}()

	d.startConnectionMonitors(moduleCtx)

	d.env = &Env{
		monitorDispatch:      make(chan func()),
		Connections:          d.cfg.Connections,
		reloadedConnections:  atomic.Pointer[[]interfaceintent.Connection]{},
		Sysctl:               netif.NewProcSysctlRunner(d.log, false),
		Log:                  d.log,
		Alerts:               WrapNotifier(d.cfg.Notifier),
		RequestReconcile:     d.requestReconcile,
		LiveState:            d.cfg.LiveState,
		OwnedLinks:           nil,
		OwnedAddresses:       nil,
		NPTAddresses:         nil,
		Delegations:          nil,
		TunnelEndpointRoutes: nil,
		PrepareLocalIPv6:     nil,
		PrepareOwnedLink:     nil,
		OwnedLinkUp:          &OwnedLinkUpHandler{mu: sync.RWMutex{}, handle: nil},
		VerifyDHCPv4:         &OwnedLinkUpHandler{mu: sync.RWMutex{}, handle: nil},
		ReconcileInterval:    d.cfg.ReconcileInterval,
	}
	d.publishStartingPaths()

	if err := d.initModules(moduleCtx); err != nil {
		return err
	}

	var readinessDone <-chan struct{}
	var readinessError *error
	if readiness != nil {
		readinessDone = readiness.done
		readinessError = &readiness.err
	}

	return d.runLoop(moduleCtx, readinessDone, readinessError)
}

// ForwardingReadiness reports the latest forwarding state for each IP family.
func (d *Daemon) ForwardingReadiness() forwardingready.State {
	return d.ForwardingReadinessReport().State()
}

// ModuleRunning reports whether the named module initialized and runs in this
// daemon.
func (d *Daemon) ModuleRunning(name string) bool {
	return slices.ContainsFunc(
		d.modules,
		func(module Module) bool {
			return module.Name() == name
		},
	)
}

func (d *Daemon) configureModules(
	ctx context.Context,
	settings ModuleConfigSet,
	restoring bool,
) error {
	var failures error

	for _, attempted := range d.attemptedModules {
		name := attempted.Name()
		next := settings[name]
		mod, supported := attempted.(ModuleReconfigure)
		unchanged := equalModuleSettings(next, d.cfg.ModuleConfigs[name])
		if unchanged &&
			(restoring || !supported || next == nil || !slices.Contains(d.modules, attempted)) {
			continue
		}

		if !supported || !slices.Contains(d.modules, attempted) {
			settings[name] = d.cfg.ModuleConfigs[name]
			continue
		}

		if err := mod.Reconfigure(ctx, next); err != nil {
			d.log.ErrorContext(ctx, "module reload failed", "module", name, "err", err)
			failure := fmt.Errorf("reconfigure %s: %w", name, err)
			if !restoring {
				return failure
			}

			failures = errors.Join(failures, failure)

			continue
		}

		d.cfg.ModuleConfigs[name] = next
	}

	return failures
}

func (d *Daemon) reportReloadFields(ctx context.Context, requested ModuleConfigSet) {
	now := d.clock.Now()
	for _, attempted := range d.attemptedModules {
		name := attempted.Name()
		if equalModuleSettings(requested[name], d.cfg.ModuleConfigs[name]) {
			d.env.Alerts.ResolveContext(
				ctx,
				now,
				"reload-field",
				name,
				"module settings match running configuration",
			)
			continue
		}

		d.env.Alerts.NotifyContext(
			ctx,
			now,
			slog.LevelWarn,
			"reload-field",
			name,
			"module settings require restart",
			slog.String("field", name),
		)
	}
}

func (d *Daemon) monitorConnections(ctx context.Context) <-chan netif.Event {
	events := make(chan netif.Event)

	interfaces := make([]string, 0, len(d.cfg.Connections))
	for _, connection := range d.cfg.Connections {
		interfaces = append(interfaces, connection.Name)
	}

	StartIfaceMonitors(
		ctx,
		d.log,
		"ifmgr",
		interfaces,
		d.cfg.Connections,
		func(ctx context.Context, _ *slog.Logger, event netif.Event) {
			select {
			case events <- event:
			case <-ctx.Done():
			}
		},
	)

	return events
}

func (d *Daemon) startConnectionMonitors(ctx context.Context) {
	monitorCtx, stop := context.WithCancel(ctx)
	d.stopMonitors = stop
	d.monitorEvents = d.monitorConnections(monitorCtx)
}

func (d *Daemon) replaceConnectionMonitors(
	ctx context.Context,
	connections []interfaceintent.Connection,
) {
	if reflect.DeepEqual(d.cfg.Connections, connections) {
		return
	}

	d.stopMonitors()
	d.cfg.Connections = connections
	d.startConnectionMonitors(ctx)
}

func (d *Daemon) setForwardingReadiness(state forwardingready.State) {
	d.setForwardingReadinessReport(reportFromState(state))
}

func (d *Daemon) initModules(ctx context.Context) error {
	// Init each module in role order. Other initialization errors stop startup.
	// ErrModuleDisabled excludes a module with absent or unusable optional
	// configuration from the remaining dispatch calls.
	enabledModules := make([]Module, 0, len(d.modules))
	for _, m := range d.modules {
		mlog := d.log.With("module", m.Name(), "phase", "init")
		mlog.DebugContext(ctx, "ifmgr: module Init")
		d.attemptedModules = append(d.attemptedModules, m)
		err := m.Init(ctx, d.env)
		if errors.Is(err, ErrModuleDisabled) {
			mlog.DebugContext(
				ctx,
				"ifmgr: module disabled, skipping for daemon lifetime",
				"reason",
				err.Error(),
			)
			continue
		}

		if err != nil {
			mlog.WarnContext(ctx, "ifmgr: module init failed", "err", err)
			return fmt.Errorf("module %s Init: %w", m.Name(), err)
		}

		enabledModules = append(enabledModules, m)
	}

	d.modules = enabledModules

	return nil
}

func (d *Daemon) shutdownModules(ctx context.Context) error {
	var failures error

	for _, module := range slices.Backward(d.attemptedModules) {
		if closer, ok := module.(ModuleShutdown); ok {
			if err := closer.Shutdown(
				ctx,
				d.log.With("module", module.Name(), "phase", "shutdown"),
			); err != nil {
				failures = errors.Join(
					failures,
					fmt.Errorf("module %s Shutdown: %w", module.Name(), err),
				)
			}
		}
	}

	for _, module := range slices.Backward(d.attemptedModules) {
		if worker, ok := module.(interface{ Wait() }); ok {
			worker.Wait()
		}
	}

	return failures
}

func (d *Daemon) runLoop(
	ctx context.Context,
	readinessDone <-chan struct{},
	readinessError *error,
) error {
	// Initial reconcile pass.
	initialCtx := tracing.WithOperation(ctx, "initial_reconcile")
	initialCtx, _ = tracing.StartTrace(initialCtx, "", "initial_reconcile")
	initLog := tracing.Logger(initialCtx, d.log).With("phase", "initial-reconcile")
	d.reconcileAll(initialCtx, initLog)

	tick := time.NewTicker(d.cfg.ReconcileInterval)
	defer tick.Stop()

	d.log.InfoContext(ctx, "ifmgr: entering main loop")

	for {
		select {
		case <-readinessDone:
			if *readinessError != nil {
				d.log.ErrorContext(
					ctx,
					"forwarding readiness socket failed",
					"err",
					*readinessError,
				)

				return fmt.Errorf("forwarding readiness socket: %w", *readinessError)
			}

			readinessDone = nil
		case <-ctx.Done():
			d.log.DebugContext(ctx, "ifmgr: ctx cancelled; exiting (kernel state preserved)")
			return nil
		case ev := <-d.monitorEvents:
			eventCtx := tracing.WithOperation(ctx, "kernel_event")
			eventCtx = tracing.WithEvent(eventCtx, ev.Kind.String())
			eventCtx = tracing.WithAttrs(eventCtx, slog.String("iface", ev.Iface))
			eventCtx, _ = tracing.StartTrace(eventCtx, "", "kernel_event")
			elog := tracing.Logger(eventCtx, d.log).With(
				"phase",
				"kernel-event",
				"kind",
				ev.Kind.String(),
				"iface",
				ev.Iface,
			)
			d.dispatchEvent(eventCtx, elog, ev)

			if ev.Kind == netif.EvResync {
				d.reconcileAll(eventCtx, elog)
			}

		case <-tick.C:
			tickCtx := tracing.WithOperation(ctx, "periodic_reconcile")
			tickCtx, _ = tracing.StartTrace(tickCtx, "", "periodic_reconcile")
			tlog := tracing.Logger(tickCtx, d.log).With("phase", "periodic-reconcile")
			tlog.DebugContext(tickCtx, "ifmgr: tick")
			d.reconcileAll(tickCtx, tlog)
			d.evaluateAlertsAll(tickCtx, tlog, d.clock.Now())

		case <-d.reloadSignals:
			// Use daemon context for replacement link monitors so those
			// monitors continue running after reload.
			d.reloadDocument(ctx)

		case dispatch := <-d.env.monitorDispatch:
			dispatch()

		case <-d.reconcileReq:
			reqCtx := tracing.WithOperation(ctx, "requested_reconcile")
			reqCtx, _ = tracing.StartTrace(reqCtx, "", "requested_reconcile")
			rlog := tracing.Logger(reqCtx, d.log).With("phase", "requested-reconcile")
			rlog.DebugContext(reqCtx, "ifmgr: reconcile on request")
			d.reconcileAll(reqCtx, rlog)
			d.evaluateAlertsAll(reqCtx, rlog, d.clock.Now())
		}
	}
}

func (d *Daemon) reloadDocument(ctx context.Context) {
	if err := d.reload(ctx); err != nil {
		d.log.ErrorContext(ctx, "ifmgr: network document reload failed", "err", err)
		d.env.Alerts.NotifyContext(
			ctx,
			d.clock.Now(),
			slog.LevelError,
			"network_reload",
			d.role,
			err.Error(),
		)

		return
	}

	d.env.Alerts.ResolveContext(
		ctx,
		d.clock.Now(),
		"network_reload",
		d.role,
		"network document reloaded",
	)
	d.reconcileAll(ctx, d.log)
}

func (d *Daemon) requestReconcile(reason string) {
	select {
	case d.reconcileReq <- struct{}{}:
		d.log.Debug("ifmgr: reconcile requested", "reason", reason)
	default:
		d.log.Debug("ifmgr: reconcile already queued; coalescing", "reason", reason)
	}
}

// The remaining modules still run after one module reports an error.
func (d *Daemon) reconcileAll(ctx context.Context, log *slog.Logger) {
	var routingGeneration uint64
	if d.cfg.LiveState != nil {
		routingGeneration = d.cfg.LiveState.Snapshot().RoutingGeneration
	}

	var (
		failed         forwardingready.State
		routingFailure error
	)

	for _, m := range d.modules {
		mlog := log.With("module", m.Name())
		mlog.DebugContext(ctx, "ifmgr: Reconcile")

		if err := m.Reconcile(ctx, mlog); err != nil {
			mlog.WarnContext(ctx, "ifmgr: module Reconcile failed", "err", err)
			if m.Name() == wanRoutesModule {
				routingFailure = err
			} else if !isInitialApplyPending(m) {
				impact := forwardingFailureImpact(m, err)
				failed.IPv4 = failed.IPv4 || impact.IPv4
				failed.IPv6 = failed.IPv6 || impact.IPv6
			}
		}
	}

	// An interrupted check cannot establish that forwarding failed. Keep the last verdict.
	if ctx.Err() != nil {
		return
	}

	if d.role != "wan" {
		if d.cfg.ForwardingReadySocket != "" {
			d.setForwardingReadiness(d.reportedForwardingReadiness())
		}

		return
	}

	var state forwardingready.State
	if d.cfg.LiveState != nil {
		snapshot := d.cfg.LiveState.Snapshot()
		evaluation := newRoutingEvaluation(
			snapshot.RoutingGeneration != routingGeneration,
			routingFailure,
		)
		apply := d.openFlowApply()
		state = d.publishFamilyReadiness(snapshot, evaluation, failed, apply)
		if apply == nil {
			state = forwardingready.State{IPv4: false, IPv6: false}
			if snapshot.RoutingGeneration != routingGeneration {
				state = d.internalForwardingReadiness(forwardingReadiness(snapshot))
				state.IPv4 = state.IPv4 && !failed.IPv4
				state.IPv6 = state.IPv6 && !failed.IPv6
			}
		}

		for _, m := range d.modules {
			if observer, ok := m.(FamilyReadinessObserver); ok {
				observer.OnFamilyReadiness(ctx, log.With("module", m.Name()))
			}
		}
	}

	pending := d.ovsInitialApplyPending() || d.healthStartupProbePending()
	report := forwardingready.Report{
		IPv4:             familyReadinessStatus(state.IPv4, failed.IPv4, pending),
		IPv6:             familyReadinessStatus(state.IPv6, failed.IPv6, pending),
		Stopped:          false,
		IPv4StaysInPlace: false,
		IPv6StaysInPlace: false,
	}
	d.setForwardingReadinessReport(report)
}

func (d *Daemon) internalForwardingReadiness(state forwardingready.State) forwardingready.State {
	for _, connection := range d.cfg.Connections {
		if connection.Owner != interfaceintent.OwnerMWAN ||
			connection.Roles&interfaceintent.RoleInternal == 0 ||
			connection.Enabled != nil && !*connection.Enabled {
			continue
		}

		linkReady := false
		if d.env.OwnedLinks != nil {
			result, found := d.env.OwnedLinks.Get(connection.ID.String())
			linkReady = found && result.Status == netif.OwnedLinkReady
		}

		familyReady := func(family string, settings *interfaceintent.Family) bool {
			if settings.Forwarding != nil && !*settings.Forwarding {
				return false
			}

			return linkReady && d.env.OwnedAddresses != nil &&
				d.env.OwnedAddresses.FamilyReady(connection.ID.String(), family)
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

func forwardingReadiness(snapshot wanstate.Snapshot) forwardingready.State {
	var state forwardingready.State

	for name, routing := range snapshot.Routing {
		// Steering cannot activate a tier for ordinary traffic without an eligible member.
		if !routing.SelectionEnabled {
			continue
		}

		health, known := snapshot.Health[name]
		member := memberForwardingReadiness(routing, health, known)
		state.IPv4 = state.IPv4 || member.IPv4
		state.IPv6 = state.IPv6 || member.IPv6
	}

	return state
}

// dispatchEvent fans out one kernel event to every module.
func (d *Daemon) dispatchEvent(ctx context.Context, log *slog.Logger, ev netif.Event) {
	for _, m := range d.modules {
		mlog := log.With("module", m.Name())
		if err := m.OnKernelEvent(ctx, mlog, ev); err != nil {
			mlog.WarnContext(ctx, "ifmgr: module OnKernelEvent failed", "err", err)
		}
	}
}

func (d *Daemon) evaluateAlertsAll(ctx context.Context, log *slog.Logger, now time.Time) {
	for _, m := range d.modules {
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
