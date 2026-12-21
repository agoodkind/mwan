package controller

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/daemon/interfaceintent"
	internalclock "goodkind.io/mwan/daemon/internal/clock"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/tracing"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// fakeModule is a Module implementation that records every dispatch the
// daemon makes into it. Used to verify the framework's lifecycle wiring
// without depending on any real netlink/iface operations.
type fakeModule struct {
	name      string
	initCount int32
	reconcile int32
	kernelEv  int32
	dhcpEv    int32
	alertEv   int32
	traceSeen int32
	mu        sync.Mutex
	lastEnv   *Env
}

type reconfigurableModule struct {
	fakeModule
	settings ModuleConfig
	reject   reloadTestConfig
}

type reloadTestConfig string

func (reloadTestConfig) ModuleConfigName() string { return "reload" }

func (m *reconfigurableModule) Reconfigure(_ context.Context, settings ModuleConfig) error {
	if settings == m.reject {
		return io.ErrUnexpectedEOF
	}

	m.settings = settings

	return nil
}

func TestReconfigureRestoresRunningSettingsWhenApplyFails(t *testing.T) {
	t.Parallel()

	const (
		current = reloadTestConfig("current")
		next    = reloadTestConfig("next")
	)
	moduleName := current.ModuleConfigName()
	module := &reconfigurableModule{fakeModule: fakeModule{name: moduleName}, settings: current}
	oldConnections := []interfaceintent.Connection{{ID: "wan-a", Name: "wan0"}}
	newConnections := []interfaceintent.Connection{{ID: "wan-b", Name: "wan1"}}
	daemon := &Controller{
		cfg: Config{
			ModuleConfigs: ModuleConfigSet{moduleName: current},
			Connections:   oldConnections,
		},
		log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		modules:          []Module{module},
		attemptedModules: []Module{module},
		env:              &Env{Connections: oldConnections},
		reconcileReq:     make(chan struct{}, 1),
	}

	err := daemon.Reconfigure(
		t.Context(),
		Config{
			ModuleConfigs: ModuleConfigSet{moduleName: next},
			Connections:   newConnections,
		},
		func() error {
			if module.settings != next {
				t.Fatalf("settings before applying document = %v, want next", module.settings)
			}

			return io.ErrClosedPipe
		},
	)

	if got := daemon.env.ConfiguredConnections(); len(got) != 1 || got[0].ID != "wan-a" {
		t.Fatalf("connections after failed reload = %+v, want wan-a", got)
	}

	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("reload error = %v, want %v", err, io.ErrClosedPipe)
	}

	if module.settings != current || daemon.cfg.ModuleConfigs[moduleName] != current {
		t.Fatalf(
			"failed reload retained settings %v in module and %v in daemon",
			module.settings,
			daemon.cfg.ModuleConfigs[moduleName],
		)
	}

	select {
	case <-daemon.reconcileReq:
	default:
		t.Fatal("failed reload did not request reconciliation of the restored settings")
	}
}

type reloadMonitorTestModule struct {
	reconfigurableModule
	beforeConfigure func(ModuleConfig)
}

func (m *reloadMonitorTestModule) Reconfigure(ctx context.Context, settings ModuleConfig) error {
	m.beforeConfigure(settings)

	return m.reconfigurableModule.Reconfigure(ctx, settings)
}

func TestReconfigureDeliversMonitorEventsAfterApplyOrRollback(t *testing.T) {
	t.Parallel()

	const (
		current = reloadTestConfig("current")
		next    = reloadTestConfig("next")
	)
	for _, tc := range []struct {
		name     string
		applyErr error
		want     reloadTestConfig
	}{
		{"apply succeeds", nil, next},
		{"apply fails", io.ErrClosedPipe, current},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				synctest.Test(
					t,
					func(t *testing.T) {
						testReloadMonitorEvents(t, current, next, tc.want, tc.applyErr)
					},
				)
			},
		)
	}
}

func testReloadMonitorEvents(
	t *testing.T,
	current reloadTestConfig,
	next reloadTestConfig,
	want reloadTestConfig,
	applyErr error,
) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	moduleName := current.ModuleConfigName()
	restoring := make(chan struct{})
	finishRestore := make(chan struct{})
	module := &reloadMonitorTestModule{
		reconfigurableModule: reconfigurableModule{
			fakeModule: fakeModule{name: moduleName},
			settings:   current,
		},
		beforeConfigure: func(settings ModuleConfig) {
			if settings == current {
				close(restoring)
				<-finishRestore
			}
		},
	}
	env := &Env{
		Alerts:          NewAlertManager(logger, AlertConfig{}),
		monitorDispatch: make(chan func(), 2),
	}
	daemon := &Controller{
		cfg: Config{
			ModuleConfigs:     ModuleConfigSet{moduleName: current},
			ReconcileInterval: time.Hour,
		},
		log:              logger,
		clock:            internalclock.Real{},
		env:              env,
		modules:          []Module{module},
		attemptedModules: []Module{module},
		reconcileReq:     make(chan struct{}, 1),
	}
	applying := make(chan ModuleConfig, 1)
	finishApply := make(chan struct{})
	reloadSignals := make(chan os.Signal, 1)
	reloadResult := make(chan error, 1)
	daemon.SetReloadHandler(
		reloadSignals,
		func(ctx context.Context) error {
			err := daemon.Reconfigure(
				ctx,
				Config{ModuleConfigs: ModuleConfigSet{moduleName: next}},
				func() error {
					applying <- module.settings
					<-finishApply

					return applyErr
				},
			)
			reloadResult <- err

			return err
		},
	)
	loopResult := make(chan error, 1)
	go func() {
		loopResult <- daemon.runLoop(ctx)
	}()
	reloadSignals <- syscall.SIGHUP
	synctest.Wait()
	select {
	case got := <-applying:
		if got != next {
			t.Errorf("module settings during apply = %v, want %v", got, next)
		}
	default:
		t.Fatal("reload did not enter apply")
	}

	type observation struct {
		iface    string
		settings ModuleConfig
	}
	observed := make(chan observation, 2)
	handle := func(_ context.Context, _ *slog.Logger, event netif.Event) {
		observed <- observation{iface: event.Iface, settings: module.settings}
	}
	const activeIface = "lan0"
	staleCtx, cancelStale := context.WithCancel(ctx)
	activeDone := make(chan struct{})
	go func() {
		defer close(activeDone)
		env.dispatchMonitorEvent(
			ctx,
			logger,
			netif.Event{Kind: netif.EvLinkUp, Iface: activeIface},
			handle,
		)
	}()
	go env.dispatchMonitorEvent(
		staleCtx,
		logger,
		netif.Event{Kind: netif.EvLinkUp, Iface: "lan1"},
		handle,
	)
	synctest.Wait()
	cancelStale()
	if len(observed) != 0 {
		t.Error("a monitor callback ran while reload apply was pending")
	}

	select {
	case <-activeDone:
		t.Error("active monitor dispatch returned before its callback ran")
	default:
	}

	close(finishApply)
	if applyErr != nil {
		synctest.Wait()
		select {
		case <-restoring:
		default:
			t.Error("failed reload did not start restoring module settings")
		}

		if len(observed) != 0 {
			t.Error("a monitor callback ran while reload rollback was pending")
		}

		close(finishRestore)
	}

	synctest.Wait()
	if err := <-reloadResult; !errors.Is(err, applyErr) {
		t.Errorf("reload error = %v, want %v", err, applyErr)
	}

	if len(observed) != 1 {
		t.Fatalf(
			"monitor callback count after reload = %d, want one active callback",
			len(observed),
		)
	}

	if got := <-observed; got.iface != activeIface || got.settings != want {
		t.Errorf(
			"monitor callback = %+v, want interface %s with settings %v",
			got,
			activeIface,
			want,
		)
	}

	select {
	case <-activeDone:
	default:
		t.Error("active monitor dispatch did not return after its callback ran")
	}

	cancel()
	if err := <-loopResult; err != nil {
		t.Fatalf("daemon loop stopped with an error: %v", err)
	}
}

func TestMonitorDispatchReturnsHandlerPanicToCaller(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			env := &Env{monitorDispatch: make(chan func())}
			panicValue := errors.New("monitor handler panic")
			handle := func(context.Context, *slog.Logger, netif.Event) {
				panic(panicValue)
			}
			result := make(chan error, 1)
			go func() {
				result <- env.dispatchMonitorEvent(ctx, slog.Default(), netif.Event{}, handle)
			}()

			synctest.Wait()
			select {
			case dispatch := <-env.monitorDispatch:
				dispatch()
			default:
				t.Fatal("monitor handler did not queue for dispatch")
			}

			synctest.Wait()
			select {
			case got := <-result:
				want := errMonitorCallbackPanic.Error() + ": " + panicValue.Error()
				if !errors.Is(got, errMonitorCallbackPanic) || got.Error() != want {
					t.Errorf("monitor dispatch returned %v, want %q", got, want)
				}
			default:
				t.Error("monitor dispatch did not return the panic to its caller")
			}
		},
	)
}

func TestReconfigureContinuesAfterRestoreFailure(t *testing.T) {
	t.Parallel()

	const (
		current = reloadTestConfig("current")
		next    = reloadTestConfig("next")
	)
	first := &reconfigurableModule{
		fakeModule: fakeModule{name: "first"},
		settings:   current,
		reject:     current,
	}
	second := &reconfigurableModule{
		fakeModule: fakeModule{name: "second"},
		settings:   current,
	}
	modules := []Module{first, second}
	previous := ModuleConfigSet{first.Name(): current, second.Name(): current}
	requested := Config{
		ModuleConfigs: ModuleConfigSet{first.Name(): next, second.Name(): next},
	}
	daemon := &Controller{
		cfg:              Config{ModuleConfigs: previous},
		log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
		modules:          modules,
		attemptedModules: modules,
		env:              &Env{},
		reconcileReq:     make(chan struct{}, 1),
	}
	failApply := func() error { return io.ErrClosedPipe }
	err := daemon.Reconfigure(t.Context(), requested, failApply)
	if !errors.Is(err, io.ErrClosedPipe) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("reload error = %v, want apply and restore errors", err)
	}

	if first.settings != next || daemon.cfg.ModuleConfigs[first.Name()] != next {
		t.Fatal("daemon discarded settings for a module that could not restore")
	}

	if second.settings != current || daemon.cfg.ModuleConfigs[second.Name()] != current {
		t.Fatal("daemon skipped restoring a later module")
	}
}

func TestFailedReloadKeepsRestartRequiredAlert(t *testing.T) {
	t.Parallel()

	const (
		current   = reloadTestConfig("current")
		next      = reloadTestConfig("next")
		alertKind = "reload-field"
	)
	moduleName := current.ModuleConfigName()
	module := &fakeModule{name: moduleName}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	alerts := NewAlertManager(logger, AlertConfig{})
	daemon := &Controller{
		cfg:              Config{ModuleConfigs: ModuleConfigSet{moduleName: current}},
		log:              logger,
		clock:            internalclock.Real{},
		env:              &Env{Alerts: alerts},
		modules:          []Module{module},
		attemptedModules: []Module{module},
		reconcileReq:     make(chan struct{}, 1),
	}
	apply := func() error { return nil }
	if err := daemon.Reconfigure(
		t.Context(),
		Config{ModuleConfigs: ModuleConfigSet{moduleName: next}},
		apply,
	); err != nil {
		t.Fatal(err)
	}

	if !alerts.Active(alertKind, moduleName) {
		t.Fatal("successful reload did not report settings that require a restart")
	}

	applyFailed := func() error { return io.ErrClosedPipe }
	if err := daemon.Reconfigure(
		t.Context(),
		Config{ModuleConfigs: ModuleConfigSet{moduleName: current}},
		applyFailed,
	); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("reload error = %v, want %v", err, io.ErrClosedPipe)
	}

	if !alerts.Active(alertKind, moduleName) {
		t.Fatal("failed reload cleared an active restart-required alert")
	}

	if err := daemon.Reconfigure(
		t.Context(),
		Config{ModuleConfigs: ModuleConfigSet{moduleName: current}},
		apply,
	); err != nil {
		t.Fatal(err)
	}

	if alerts.Active(alertKind, moduleName) {
		t.Fatal("successful reload did not clear a restart-required alert")
	}
}

func TestSuccessfulReloadStopsMonitoringRemovedConnection(t *testing.T) {
	t.Parallel()

	connections := []interfaceintent.Connection{
		{
			ID:    "internal-a",
			Name:  "lan0",
			Owner: interfaceintent.OwnerMWAN,
			Roles: interfaceintent.RoleInternal,
			IPv4:  &interfaceintent.IPv4{},
		},
	}
	oldEvents := make(chan netif.Event)
	stopped := false
	daemon := &Controller{
		cfg:           Config{Connections: connections},
		log:           slog.Default(),
		clock:         internalclock.Real{},
		env:           &Env{Connections: connections},
		monitorEvents: oldEvents,
		stopMonitors:  func() { stopped = true },
	}
	ready := forwarding.State{IPv4: true}
	if daemon.internalForwardingReadiness(ready).IPv4 {
		t.Fatal("missing owned internal link did not suppress IPv4 readiness")
	}

	apply := func() error { return nil }
	if err := daemon.Reconfigure(t.Context(), Config{}, apply); err != nil {
		t.Fatal(err)
	}

	if !stopped || daemon.monitorEvents == oldEvents {
		t.Fatal("successful reload did not replace previous monitor subscription")
	}

	if len(daemon.env.ConfiguredConnections()) != 0 ||
		!daemon.internalForwardingReadiness(ready).IPv4 {
		t.Fatal("removed connection still affects forwarding readiness")
	}
}

func (f *fakeModule) Name() string { return f.name }

func (f *fakeModule) Init(_ context.Context, env *Env) error {
	atomic.AddInt32(&f.initCount, 1)
	f.mu.Lock()
	f.lastEnv = env
	f.mu.Unlock()

	return nil
}

func (f *fakeModule) Reconcile(ctx context.Context, _ *slog.Logger) error {
	atomic.AddInt32(&f.reconcile, 1)
	if tracing.TraceID(ctx) != "" {
		atomic.AddInt32(&f.traceSeen, 1)
	}

	return nil
}

func (f *fakeModule) OnKernelEvent(_ context.Context, _ *slog.Logger, _ netif.Event) error {
	atomic.AddInt32(&f.kernelEv, 1)

	return nil
}

func (f *fakeModule) EvaluateAlerts(_ context.Context, _ *slog.Logger, _ time.Time) {
	atomic.AddInt32(&f.alertEv, 1)
}

// withFakeRole registers a role+module pair scoped to one test, restoring
// the previous registration on cleanup.
func withFakeRole(t *testing.T, role, modName string, mod Module) {
	t.Helper()

	// Save previous registration if any, then install ours.
	prev, hadPrev := Lookup(modName)
	registryMu.Lock()
	registry[modName] = func(ModuleConfig) (Module, error) { return mod, nil }
	registryMu.Unlock()

	prevRole, hadRole := roleModules[role]
	roleModules[role] = []string{modName}

	t.Cleanup(func() {
		registryMu.Lock()
		if hadPrev {
			registry[modName] = prev
		} else {
			delete(registry, modName)
		}

		registryMu.Unlock()
		if hadRole {
			roleModules[role] = prevRole
		} else {
			delete(roleModules, role)
		}
	})
}

func TestDaemonInitAndReconcile(t *testing.T) {
	mod := &fakeModule{name: "fake1"}
	withFakeRole(t, "test-role", "fake1", mod)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	d, err := New(
		log,
		Config{
			Role:              "test-role",
			Connections:       []interfaceintent.Connection{{ID: "loopback", Name: "lo"}},
			ReconcileInterval: 50 * time.Millisecond,
		},
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	if err := d.Run(ctx); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Init runs once, Reconcile runs at least twice (initial + at least one tick).
	if got := atomic.LoadInt32(&mod.initCount); got != 1 {
		t.Errorf("initCount=%d, want 1", got)
	}

	if got := atomic.LoadInt32(&mod.reconcile); got < 2 {
		t.Errorf("reconcile count=%d, want >=2", got)
	}

	if got := atomic.LoadInt32(&mod.traceSeen); got < 1 {
		t.Errorf("traceSeen=%d, want >=1", got)
	}

	// Env was populated.
	mod.mu.Lock()
	defer mod.mu.Unlock()

	if mod.lastEnv == nil {
		t.Fatal("Env not provided to module Init")
	}

	if len(mod.lastEnv.Connections) != 1 || mod.lastEnv.Connections[0].ID != "loopback" {
		t.Errorf("env.Connections=%+v, want loopback", mod.lastEnv.Connections)
	}

	if mod.lastEnv.Alerts == nil {
		t.Error("env.Alerts is nil")
	}

	if mod.lastEnv.Sysctl == nil {
		t.Error("env.Sysctl is nil")
	}
}

type failedRoutingCheck struct {
	fakeModule
	cancel context.CancelFunc
}

func (m *failedRoutingCheck) Reconcile(ctx context.Context, _ *slog.Logger) error {
	if m.cancel != nil {
		m.cancel()

		return ctx.Err()
	}

	return errors.New("routing check failed")
}

func TestReconcileRoutingFailureDuringShutdown(t *testing.T) {
	for _, tc := range []struct {
		name     string
		shutdown bool
		want     wanstate.PathState
	}{
		{"shutdown cancels the check", true, wanstate.PathReady},
		{"routing fails while running", false, wanstate.PathUnavailable},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				routes := &failedRoutingCheck{fakeModule: fakeModule{name: "wan.routes"}}
				if tc.shutdown {
					routes.cancel = cancel
				}

				connections := []interfaceintent.Connection{
					{
						ID:    "transit",
						Roles: interfaceintent.RoleProvider,
						IPv6:  &interfaceintent.IPv6{},
					},
				}
				store := wanstate.New()
				store.SetConnections(connections)
				store.SetFamilyReadiness(
					"transit",
					"ipv6",
					"ready",
					wanstate.PathVerdict{State: wanstate.PathReady},
				)
				daemon := &Controller{
					role:    "wan",
					modules: []Module{routes},
					cfg:     Config{Connections: connections, LiveState: store},
				}
				daemon.reconcileAll(ctx, slog.Default())
				family := store.Snapshot().Connections["transit"].IPv6
				if family.Path.State != tc.want ||
					family.Readiness != readinessVerdict(tc.want == wanstate.PathReady) {
					t.Fatalf(
						"IPv6 path = %+v, readiness = %q; want %s",
						family.Path,
						family.Readiness,
						tc.want,
					)
				}
			},
		)
	}
}

type reconcileFuncModule struct {
	Module
	reconcile func() error
}

func (m reconcileFuncModule) Reconcile(context.Context, *slog.Logger) error {
	return m.reconcile()
}

func TestReconcilePublishesSteeringFailureByFamily(t *testing.T) {
	t.Parallel()

	const provider = "transit"
	connections := []interfaceintent.Connection{
		{
			ID:    provider,
			Roles: interfaceintent.RoleProvider,
			IPv4:  &interfaceintent.IPv4{},
			IPv6:  &interfaceintent.IPv6{},
		},
	}
	store := wanstate.New()
	store.SetConnections(connections)
	store.SetFirewallProtection(provider, "ipv4", firewallReady)
	store.SetFirewallProtection(provider, "ipv6", firewallReady)
	routes := reconcileFuncModule{
		Module: &fakeModule{name: "wan.routes"},
		reconcile: func() error {
			store.SetRouting(
				1,
				map[string]wanstate.MemberRouting{
					provider: {V4Ready: true, V6Ready: true},
				},
			)

			return nil
		},
	}
	var steeringError error
	steering := reconcileFuncModule{
		Module:    &fakeModule{name: "steering"},
		reconcile: func() error { return steeringError },
	}
	daemon := &Controller{
		role:    "wan",
		modules: []Module{routes, steering},
		cfg:     Config{Connections: connections, LiveState: store},
	}

	for _, pass := range []struct {
		name      string
		err       error
		ipv4Ready bool
		ipv6Ready bool
	}{
		{"IPv6 route read fails", IPv6ForwardingFailure(io.ErrUnexpectedEOF), true, false},
		{"nftables apply fails", io.ErrClosedPipe, false, false},
		{"steering recovers", nil, true, true},
	} {
		t.Run(
			pass.name,
			func(t *testing.T) {
				steeringError = pass.err
				daemon.reconcileAll(t.Context(), slog.Default())

				state := store.Snapshot().Connections[provider]
				if state.IPv4.Readiness != readinessVerdict(pass.ipv4Ready) ||
					state.IPv6.Readiness != readinessVerdict(pass.ipv6Ready) {
					t.Fatalf(
						"readiness = IPv4 %s, IPv6 %s, want IPv4 %s, IPv6 %s",
						state.IPv4.Readiness,
						state.IPv6.Readiness,
						readinessVerdict(pass.ipv4Ready),
						readinessVerdict(pass.ipv6Ready),
					)
				}
			},
		)
	}
}

func TestDaemonRejectsDuplicateConfiguredInterface(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	_, err := New(
		log,
		Config{
			Role: "test-role",
			Connections: []interfaceintent.Connection{
				{ID: "first", Name: "enwan0"},
				{ID: "second", Name: "enwan0"},
			},
		},
	)
	if err == nil {
		t.Fatal("New accepted two connections for enwan0")
	}

	if got, want := err.Error(), `controller.New: multiple connections use interface "enwan0"`; got != want {
		t.Fatalf("New error = %q, want %q", got, want)
	}
}

func TestUnknownRoleErrors(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	_, err := New(
		log,
		Config{
			Role:              "no-such-role",
			ReconcileInterval: 50 * time.Millisecond,
		},
	)
	if err == nil {
		t.Fatal("expected error for unknown role")
	}
}

func TestUnknownModuleErrors(t *testing.T) {
	registryMu.Lock()
	prev, hadPrev := roleModules["test-role-with-missing"]
	roleModules["test-role-with-missing"] = []string{"definitely-not-registered"}
	registryMu.Unlock()
	t.Cleanup(func() {
		if hadPrev {
			roleModules["test-role-with-missing"] = prev
		} else {
			delete(roleModules, "test-role-with-missing")
		}
	})

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	_, err := New(
		log,
		Config{
			Role:              "test-role-with-missing",
			ReconcileInterval: 50 * time.Millisecond,
		},
	)
	if err == nil {
		t.Fatal("expected error for unregistered module")
	}
}

func TestAlertManagerNotifyTransitionAndRepeat(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	am := NewAlertManager(log, AlertConfig{RepeatEvery: 100 * time.Millisecond})

	now := time.Now()
	if am.Active("kind", "key") {
		t.Fatal("should not be active before first Notify")
	}

	am.Notify(now, slog.LevelWarn, "kind", "key", "first")
	if !am.Active("kind", "key") {
		t.Fatal("should be active after Notify")
	}

	// Resolve clears.
	am.Resolve(now, "kind", "key", "fixed")
	if am.Active("kind", "key") {
		t.Fatal("should not be active after Resolve")
	}
}

func TestBaseModuleStoresSharedModuleState(t *testing.T) {
	t.Parallel()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := &Env{
		Sysctl: nil,
		Log:    log,
		Alerts: nil,
	}
	base := NewBaseModule("test_module")
	base.InitBase(env, "module", "test_module")

	if got := base.Name(); got != "test_module" {
		t.Fatalf("Name() = %q, want %q", got, "test_module")
	}

	if got := base.Env; got != env {
		t.Fatalf("Env = %p, want %p", got, env)
	}

	if got := base.Log; got == nil {
		t.Fatal("Log is nil after InitBase")
	}

	base.Lock()
	base.Unlock()
}

func TestBaseModuleDefaultLifecycleHooksAreNoOps(t *testing.T) {
	t.Parallel()

	base := NewBaseModule("test_module")
	if err := base.OnKernelEvent(
		context.Background(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		netif.Event{},
	); err != nil {
		t.Fatalf("OnKernelEvent returned error: %v", err)
	}

	base.EvaluateAlerts(
		context.Background(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		time.Now(),
	)
}

// AlertConfig is the test-only entry point for constructing an AlertManager
// with a repeat cadence.
type AlertConfig struct {
	RepeatEvery time.Duration
}

// NewAlertManager builds an AlertManager wired to notify.FromConfig for
// package-local tests.
func NewAlertManager(log *slog.Logger, cfg AlertConfig) *AlertManager {
	if log == nil {
		log = slog.Default()
	}

	notifyCfg := notify.Config{RepeatEvery: 0, PerKind: nil}
	if cfg.RepeatEvery > 0 {
		notifyCfg.RepeatEvery = cfg.RepeatEvery
	}

	return WrapNotifier(notify.FromConfig(notify.EmailConfig{}, notifyCfg, log, "mwan-daemon"))
}
