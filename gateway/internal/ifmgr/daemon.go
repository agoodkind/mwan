package ifmgr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"goodkind.io/mwan/gateway/interfaceintent"
	internalclock "goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/notify"
	"goodkind.io/mwan/gateway/internal/tracing"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

// Daemon is the long-lived ifmgr process. One Daemon serves one role on
// one interface. Multiple roles on multiple interfaces would be multiple
// Daemons (or, future work, a multi-iface Daemon).
//
// Lifecycle:
//  1. NewDaemon constructs the Daemon and instantiates each role module
//     via the registry. Init is called in dependency order.
//  2. Run starts the netif Monitor (and DHCP/RA clients if requested),
//     runs an initial Reconcile pass, then enters the main loop.
//  3. Main loop selects on ctx.Done, monitor events, DHCP lease events,
//     and a periodic ticker. Each tick: Reconcile every module then
//     EvaluateAlerts every module.
//  4. Cancellation requests worker shutdown. Shutdown hooks release process-owned resources.
type Daemon struct {
	cfg               DaemonConfig
	log               *slog.Logger
	role              string
	modules           []Module
	attemptedModules  []Module
	clock             internalclock.Clock
	env               *Env
	primaryConnection *interfaceintent.Connection

	// reconcileReq lets a module request a prompt reconcile pass. The channel
	// has capacity one, so queued requests coalesce into one pass.
	reconcileReq  chan struct{}
	reloadSignals <-chan os.Signal
	reload        func(context.Context) error

	mu              sync.Mutex
	startedAt       time.Time
	forwardingState forwardingready.State
}

// DaemonConfig captures the subset of cfg.IfMgr that the daemon needs.
// It is built by main.go from the parsed TOML, after the explicit config
// schema has been adapted into typed runtime module configs.
type DaemonConfig struct {
	Role              string
	Iface             string
	Connections       []interfaceintent.Connection
	ReconcileInterval time.Duration
	LeaseDirectory    string

	// EnableDHCP causes the daemon to start a DHCPv4 client on Iface.
	// The client emits LeaseInfo events the daemon fans out to all
	// modules via OnDHCPLease.
	EnableDHCP  bool
	DHCPInitial time.Duration
	DHCPMax     time.Duration

	// EnableRA causes the daemon to open a Router Solicitation client
	// (mdlayher/ndp) and pass it to modules via env.RA. Without this,
	// modules that want to send RS get env.RA == nil and must operate
	// in passive (RA-monitoring-only) mode.
	EnableRA bool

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

// NewDaemon constructs a Daemon for the given config and role. Resolves
// the role to a list of module names, looks up each constructor, and
// instantiates the modules. Returns an error if any module is missing
// from the registry or any constructor fails.
func NewDaemon(log *slog.Logger, cfg DaemonConfig) (*Daemon, error) {
	if log == nil {
		return nil, fmt.Errorf("ifmgr.NewDaemon: log is required")
	}

	if cfg.Role == "" {
		return nil, fmt.Errorf("ifmgr.NewDaemon: cfg.Role is required")
	}

	if cfg.Iface == "" {
		return nil, fmt.Errorf("ifmgr.NewDaemon: cfg.Iface is required")
	}

	primaryConnection, err := primaryInterface(cfg)
	if err != nil {
		return nil, err
	}

	if cfg.ReconcileInterval == 0 {
		cfg.ReconcileInterval = 60 * time.Second
	}

	dlog := log.With("daemon", "ifmgr", "role", cfg.Role, "iface", cfg.Iface)
	dlog.Info(
		"ifmgr: NewDaemon entry",
		"reconcile_interval",
		cfg.ReconcileInterval.String(),
		"enable_dhcp",
		cfg.EnableDHCP,
		"enable_ra",
		cfg.EnableRA,
		"registered_modules",
		RegisteredNames(),
	)

	names, err := modulesForRole(cfg.Role)
	if err != nil {
		dlog.Warn("ifmgr: modulesForRole failed", "err", err)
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
		cfg:               cfg,
		log:               dlog,
		role:              cfg.Role,
		modules:           modules,
		attemptedModules:  nil,
		clock:             nil,
		env:               nil,
		primaryConnection: primaryConnection,
		reloadSignals:     nil,
		reload:            nil,
		reconcileReq:      make(chan struct{}, 1),
		mu:                sync.Mutex{},
		startedAt:         time.Time{},
		forwardingState:   forwardingready.State{IPv4: false, IPv6: false},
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
	settings ModuleConfigSet,
	apply func() error,
) error {
	previous := maps.Clone(d.cfg.ModuleConfigs)
	requested := maps.Clone(settings)
	err := d.configureModules(ctx, settings, false)
	if err == nil {
		err = apply()
	}

	if err == nil {
		d.reportReloadFields(ctx, requested)
		return nil
	}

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

func primaryInterface(cfg DaemonConfig) (*interfaceintent.Connection, error) {
	var primaryConnection *interfaceintent.Connection

	for i := range cfg.Connections {
		if cfg.Connections[i].Name != cfg.Iface {
			continue
		}

		if primaryConnection != nil {
			return nil, fmt.Errorf(
				"ifmgr.NewDaemon: multiple connections use interface %q",
				cfg.Iface,
			)
		}

		primaryConnection = &cfg.Connections[i]
	}

	if primaryConnection != nil && primaryConnection.Link == nil {
		primaryConnection = nil
	}

	return primaryConnection, nil
}

// Run starts the kernel monitor, optional DHCP+RA clients, calls Init on
// every module, runs an initial Reconcile, then enters the main loop.
// Run joins initialization, loop, and final shutdown errors. Transient
// Reconcile errors do not stop the daemon.
func (d *Daemon) Run(ctx context.Context) (resultErr error) {
	ctx, cancel := context.WithCancel(ctx)
	d.attemptedModules = nil
	defer func() {
		cancel()
		resultErr = errors.Join(resultErr, d.shutdownModules(context.WithoutCancel(ctx)))
	}()
	if d.clock == nil {
		d.clock = internalclock.Real{}
	}

	d.mu.Lock()
	d.startedAt = d.clock.Now()
	d.mu.Unlock()

	d.log.InfoContext(ctx, "ifmgr: Run entry")
	var readinessDone chan struct{}
	var readinessError error
	if d.cfg.ForwardingReadySocket != "" {
		readinessCtx, cancelReadiness := context.WithCancel(ctx)
		readinessDone = make(chan struct{})
		go func() {
			defer close(readinessDone)
			defer func() {
				if recovered := recover(); recovered != nil {
					readinessError = fmt.Errorf(
						"forwarding readiness server panicked: %v",
						recovered,
					)
				}
			}()
			readinessError = forwardingready.Serve(
				readinessCtx,
				d.cfg.ForwardingReadySocket,
				d.cfg.ForwardingReadyTimeout,
				d.ForwardingReadiness,
			)
		}()
		defer func() {
			d.setForwardingReadiness(forwardingready.State{
				IPv4: false,
				IPv6: false,
			})
			cancelReadiness()
			<-readinessDone
		}()
	}

	// Start the kernel event monitor first so any module Init that
	// triggers a netlink change (rare but possible) sees its own event.
	mon := netif.NewMonitor(
		ctx,
		d.log,
		netif.MonitorConfig{Iface: d.cfg.Iface, Connection: d.primaryConnection, ConnectionID: ""},
	)
	d.log.DebugContext(ctx, "ifmgr: monitor started")

	dhcp, err := d.startDHCP(ctx)
	if err != nil {
		return err
	}

	// Open RA client if requested. Failure to open is non-fatal; modules
	// receive env.RA == nil and degrade to passive RA monitoring.
	var raClient *netif.RAClient
	if d.cfg.EnableRA {
		ra, err := netif.NewRAClient(d.cfg.Iface, d.log)
		if err != nil {
			d.log.WarnContext(
				ctx,
				"ifmgr: RAClient open failed; modules will operate in passive RA mode",
				"err",
				err,
			)
		} else {
			raClient = ra
			d.log.DebugContext(
				ctx,
				"ifmgr: RA client opened",
				"link_local",
				ra.LinkLocal().String(),
			)
		}
	}

	d.setModuleEnvironment(mon, dhcp, raClient)

	d.publishStartingPaths()
	if err := d.initModules(ctx); err != nil {
		return err
	}

	return d.runLoop(
		ctx,
		mon,
		dhcp.client,
		raClient,
		readinessDone,
		&readinessError,
		dhcp.store,
		dhcp.connectionID,
	)
}

type dhcpStartup struct {
	client       *netif.DHCPClient
	store        *netif.LeaseRecoveryStore
	connectionID string
	cached       bool
}

func (d *Daemon) startDHCP(ctx context.Context) (dhcpStartup, error) {
	var empty dhcpStartup
	if !d.cfg.EnableDHCP {
		return empty, d.retireDisabledDHCPLease(ctx)
	}

	var startup dhcpStartup
	recoveryLoader, err := d.prepareRoleDHCPRecovery(ctx, &startup)
	if err != nil {
		return empty, err
	}

	dhcpConfig := netif.DHCPConfig{
		Iface:              d.cfg.Iface,
		InitialBackoff:     d.cfg.DHCPInitial,
		MaxBackoff:         d.cfg.DHCPMax,
		DiscoverTimeout:    0,
		RequestTimeout:     0,
		RenewTimeout:       0,
		MinimumRenewalWait: 0,
		ClientID:           nil,
		CachedLease:        nil,
		RestartWindow:      0,
	}
	if recoveryLoader != nil {
		startup.client = netif.StartDHCPClientWithRecovery(ctx, d.log, dhcpConfig, recoveryLoader)
	} else {
		startup.client = netif.StartDHCPClient(ctx, d.log, dhcpConfig)
	}

	d.log.DebugContext(ctx, "ifmgr: DHCP client started")

	return startup, nil
}

func (d *Daemon) retireDisabledDHCPLease(ctx context.Context) error {
	if d.cfg.LeaseDirectory == "" {
		return nil
	}

	store, err := netif.NewLeaseRecoveryStore(filepath.Join(d.cfg.LeaseDirectory, "roles"))
	if err != nil {
		return fmt.Errorf("configure DHCP lease recovery: %w", err)
	}

	if err := store.Delete(d.role+"/"+d.cfg.Iface, netif.LeaseProtocolDHCPv4); err != nil &&
		!errors.Is(err, os.ErrNotExist) {
		d.log.WarnContext(ctx, "ifmgr: retire disabled DHCP lease failed", "err", err)
	}

	return nil
}

func (d *Daemon) prepareRoleDHCPRecovery(
	ctx context.Context,
	startup *dhcpStartup,
) (func(context.Context) (*netif.LeaseInfo, error), error) {
	if d.cfg.LeaseDirectory == "" {
		return nil, nil
	}

	store, err := netif.NewLeaseRecoveryStore(filepath.Join(d.cfg.LeaseDirectory, "roles"))
	if err != nil {
		return nil, fmt.Errorf("configure DHCP lease recovery: %w", err)
	}

	startup.store = store
	startup.connectionID = d.role + "/" + d.cfg.Iface
	startup.cached, err = store.Has(startup.connectionID, netif.LeaseProtocolDHCPv4)
	if err != nil {
		d.log.WarnContext(ctx, "ifmgr: saved DHCP lease rejected", "iface", d.cfg.Iface, "err", err)
		startup.cached = false
	}

	if !startup.cached {
		return nil, nil
	}

	return func(loadContext context.Context) (*netif.LeaseInfo, error) {
		link, linkErr := waitForDHCPInterface(loadContext, d.log, d.cfg.Iface)
		if linkErr != nil {
			return nil, linkErr
		}

		return store.LoadDHCPv4(startup.connectionID, link, nil)
	}, nil
}

func waitForDHCPInterface(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (*net.Interface, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		link, err := net.InterfaceByName(iface)
		if err == nil {
			return link, nil
		}

		select {
		case <-ctx.Done():
			log.WarnContext(
				ctx,
				"ifmgr: DHCP recovery interface unavailable",
				"iface",
				iface,
				"err",
				ctx.Err(),
			)

			return nil, fmt.Errorf("wait for interface %s: %w", iface, ctx.Err())
		case <-ticker.C:
		}
	}
}

// ForwardingReadiness reports the last complete WAN reconcile result.
func (d *Daemon) ForwardingReadiness() forwardingready.State {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.forwardingState
}

func (d *Daemon) setModuleEnvironment(
	mon *netif.Monitor,
	dhcp dhcpStartup,
	raClient *netif.RAClient,
) {
	d.env = &Env{
		monitorDispatch:      make(chan func()),
		Iface:                d.cfg.Iface,
		Connections:          d.cfg.Connections,
		Sysctl:               netif.NewProcSysctlRunner(d.log, false),
		Log:                  d.log,
		Alerts:               WrapNotifier(d.cfg.Notifier),
		Monitor:              mon,
		DHCP:                 dhcp.client,
		DHCPRecoveryPending:  dhcp.cached,
		RA:                   raClient,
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
	}
	if dhcp.client != nil {
		d.env.VerifyDHCPv4.Set(func(iface string) {
			if iface == d.cfg.Iface {
				dhcp.client.VerifyLease()
			}
		})
	}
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
		if equalModuleSettings(next, d.cfg.ModuleConfigs[name]) {
			continue
		}

		mod, supported := attempted.(ModuleReconfigure)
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

func (d *Daemon) setForwardingReadiness(state forwardingready.State) {
	d.mu.Lock()
	d.forwardingState = state
	d.mu.Unlock()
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

func signalDHCPClient(client *netif.DHCPClient, ev netif.Event) {
	if client == nil {
		return
	}

	if ev.Kind == netif.EvUplinkReturned {
		client.VerifyLease()
		return
	}

	if ev.Kind != netif.EvLinkUp && ev.Kind != netif.EvLinkDown && ev.Kind != netif.EvResync {
		return
	}

	if ev.Kind == netif.EvLinkDown || (ev.Kind == netif.EvResync && !ev.Snapshot.LinkUp) {
		client.LinkDown()
	}

	client.LinkChanged()
}

func (d *Daemon) runLoop(
	ctx context.Context,
	mon *netif.Monitor,
	dhcpClient *netif.DHCPClient,
	raClient *netif.RAClient,
	readinessDone <-chan struct{},
	readinessError *error,
	recoveryStore *netif.LeaseRecoveryStore,
	recoveryConnectionID string,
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
				return fmt.Errorf("forwarding readiness socket: %w", *readinessError)
			}

			readinessDone = nil
		case <-ctx.Done():
			d.log.DebugContext(ctx, "ifmgr: ctx cancelled; exiting (kernel state preserved)")
			if raClient != nil {
				_ = raClient.Close()
			}

			return nil

		case ev, ok := <-mon.Events:
			if !ok {
				d.log.WarnContext(ctx, "ifmgr: monitor events channel closed")
				continue
			}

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
			signalDHCPClient(dhcpClient, ev)
			if ev.Kind == netif.EvResync {
				d.reconcileAll(eventCtx, elog)
			}

		case lease, ok := <-dhcpEvents(dhcpClient):
			if !ok {
				continue
			}

			leaseCtx := tracing.WithOperation(ctx, "dhcp_event")
			leaseCtx = tracing.WithEvent(leaseCtx, lease.State.String())
			leaseCtx, _ = tracing.StartTrace(leaseCtx, "", "dhcp_event")
			llog := tracing.Logger(leaseCtx, d.log).With(
				"phase",
				"dhcp-event",
				"state",
				lease.State.String(),
			)
			d.persistDHCPLease(leaseCtx, llog, recoveryStore, recoveryConnectionID, lease)
			d.dispatchLease(leaseCtx, llog, lease)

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

func (d *Daemon) persistDHCPLease(
	ctx context.Context,
	log *slog.Logger,
	store *netif.LeaseRecoveryStore,
	connectionID string,
	lease netif.LeaseInfo,
) {
	if store == nil {
		return
	}

	switch lease.State {
	case netif.LeaseBound:
		if err := store.SaveDHCPv4(connectionID, d.cfg.Iface, nil, lease); err != nil {
			log.WarnContext(
				ctx,
				"ifmgr: save DHCP lease failed",
				"operation",
				"persist-lease",
				"dependency",
				"storage",
				"result",
				"failed",
				"role",
				d.role,
				"iface",
				d.cfg.Iface,
				"err",
				err,
			)
		}
	case netif.LeaseExpired:
		if err := store.Delete(connectionID, netif.LeaseProtocolDHCPv4); err != nil &&
			!errors.Is(err, os.ErrNotExist) {
			log.WarnContext(
				ctx,
				"ifmgr: delete expired DHCP lease failed",
				"operation",
				"persist-lease",
				"dependency",
				"storage",
				"result",
				"failed",
				"role",
				d.role,
				"iface",
				d.cfg.Iface,
				"err",
				err,
			)
		}
	case netif.LeaseInit,
		netif.LeaseSelecting,
		netif.LeaseRequesting,
		netif.LeaseRenewing,
		netif.LeaseRebinding:
	}
}

// A health transition can require failover before the next tick.
// The buffered channel combines concurrent requests without blocking callers.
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

			if m.Name() == "wan.routes" {
				routingFailure = err
			} else {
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

	if d.cfg.LiveState != nil {
		snapshot := d.cfg.LiveState.Snapshot()
		evaluation := newRoutingEvaluation(
			snapshot.RoutingGeneration != routingGeneration,
			routingFailure,
		)
		d.publishFamilyReadiness(snapshot, evaluation, failed)

		for _, m := range d.modules {
			if observer, ok := m.(FamilyReadinessObserver); ok {
				observer.OnFamilyReadiness(ctx, log.With("module", m.Name()))
			}
		}
	}

	if d.cfg.ForwardingReadySocket == "" {
		return
	}

	if d.cfg.LiveState == nil {
		d.setForwardingReadiness(forwardingready.State{
			IPv4: false,
			IPv6: false,
		})

		return
	}

	snapshot := d.cfg.LiveState.Snapshot()
	if snapshot.RoutingGeneration == routingGeneration {
		d.setForwardingReadiness(forwardingready.State{
			IPv4: false,
			IPv6: false,
		})

		return
	}

	state := d.internalForwardingReadiness(forwardingReadiness(snapshot))
	state.IPv4 = state.IPv4 && !failed.IPv4
	state.IPv6 = state.IPv6 && !failed.IPv6
	d.setForwardingReadiness(state)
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
		// Steering cannot select an active tier for ordinary traffic without a selectable member.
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

// dispatchLease fans out one DHCP lease event to every module.
func (d *Daemon) dispatchLease(ctx context.Context, log *slog.Logger, lease netif.LeaseInfo) {
	for _, m := range d.modules {
		mlog := log.With("module", m.Name())
		if err := m.OnDHCPLease(ctx, mlog, lease); err != nil {
			mlog.WarnContext(ctx, "ifmgr: module OnDHCPLease failed", "err", err)
		}
	}
}

// evaluateAlertsAll runs EvaluateAlerts on every module.
func (d *Daemon) evaluateAlertsAll(ctx context.Context, log *slog.Logger, now time.Time) {
	for _, m := range d.modules {
		mlog := log.With("module", m.Name())
		m.EvaluateAlerts(ctx, mlog, now)
	}
}

// dhcpEvents returns the lease events channel of c, or a nil channel
// (which blocks forever in select) when c is nil. Lets us write a single
// select arm regardless of whether DHCP is enabled.
func dhcpEvents(c *netif.DHCPClient) <-chan netif.LeaseInfo {
	if c == nil {
		return nil
	}

	return c.Events
}

// mapKeys returns the sorted key set of m. Used for diagnostic logging
// of module config trees without dumping potentially-large values.
func moduleConfigType(cfg ModuleConfig) string {
	if cfg == nil {
		return "<nil>"
	}

	return cfg.ModuleConfigName()
}
