package health

// Reload tests verify runtime SIGHUP reconfiguration of WAN health probe
// policies, preservation of unchanged verdicts, effective interval comparison,
// and resolution of active outage alerts after recovery.
//
// Example:
//
//	isp-a fails 192.0.2.2 -> wan-health alert becomes active
//	SIGHUP updates isp-a to 192.0.2.1 -> unknown-to-healthy transition resolves alert

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/observation"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

type wrongHealthConfig struct{}

func (wrongHealthConfig) ModuleConfigName() string { return "wrong" }

type trackingNotifier struct {
	mu       sync.Mutex
	active   map[string]bool
	resolves map[string]int
}

func (n *trackingNotifier) Notify(_ context.Context, event notify.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.active == nil {
		n.active = make(map[string]bool)
	}

	n.active[event.Kind+":"+event.Key] = true
}

func (n *trackingNotifier) Resolve(
	_ context.Context,
	kind string,
	key string,
	_ string,
	_ ...slog.Attr,
) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.resolves == nil {
		n.resolves = make(map[string]int)
	}

	composite := kind + ":" + key
	n.resolves[composite]++
	delete(n.active, composite)
}

func (n *trackingNotifier) Active(kind, key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.active[kind+":"+key]
}

func (n *trackingNotifier) resolveCount(kind, key string) int {
	n.mu.Lock()
	defer n.mu.Unlock()

	return n.resolves[kind+":"+key]
}

func reloadTestWAN(id, iface, targetV4 string) WAN {
	return WAN{
		WANRef: controller.WANRef{
			ID:    connectionid.ID(id),
			Name:  id,
			Iface: iface,
		},
		TargetsV4:         []netip.Addr{netip.MustParseAddr(targetV4)},
		TargetsV6:         []netip.Addr{},
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  1,
		RecoveryThreshold: 1,
	}
}

func TestHealthReconfigureValidationAndImmutability(t *testing.T) {
	t.Parallel()

	stateFile := filepath.Join(t.TempDir(), "health.state")
	wanA := reloadTestWAN("isp-a", "en0", "192.0.2.1")
	initial := Config{
		StateFile: stateFile,
		Timeout:   time.Second,
		Interval:  10 * time.Second,
		WANs:      []WAN{wanA},
	}

	raw, err := New(initial)
	if err != nil {
		t.Fatal(err)
	}

	mod := raw.(*Module)
	mod.probeV4 = func(context.Context, string, netip.Addr, time.Duration) (time.Duration, error) {
		return time.Millisecond, nil
	}
	mod.probeV6 = mod.probeV4
	mod.probeHTTP4 = func(context.Context, string, string, time.Duration) (int, error) {
		return 0, errors.New("unused")
	}
	mod.probeHTTP6 = mod.probeHTTP4
	mod.checkInterfaceReady = alwaysReadyInterface

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		mod.Wait()
	})

	if err := mod.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconfigure(ctx, wrongHealthConfig{}); !errors.Is(err, controller.ErrReloadSettings) {
		t.Fatalf("wrong type error = %v, want ErrReloadSettings", err)
	}

	changedStateFile := initial
	changedStateFile.StateFile = filepath.Join(t.TempDir(), "other.state")
	if err := mod.Reconfigure(ctx, changedStateFile); !errors.Is(err, controller.ErrReloadSettings) {
		t.Fatalf("changed state_file error = %v, want ErrReloadSettings", err)
	}

	changedObs := initial
	changedObs.Observations = &observation.ContinuousSettings{}
	if err := mod.Reconfigure(ctx, changedObs); !errors.Is(err, controller.ErrReloadSettings) {
		t.Fatalf("changed observations error = %v, want ErrReloadSettings", err)
	}

	invalidWAN := initial
	invalidWAN.WANs = []WAN{
		{
			WANRef:            controller.WANRef{ID: "isp-a", Name: "isp-a", Iface: "en0"},
			TargetsV4:         []netip.Addr{},
			TargetsV6:         []netip.Addr{},
			PingCount:         1,
			SuccessThreshold:  1,
			FailureThreshold:  1,
			RecoveryThreshold: 1,
		},
	}
	if err := mod.Reconfigure(ctx, invalidWAN); err == nil {
		t.Fatal("expected error for WAN with empty target lists")
	}
}

func TestHealthReconfigurePreservesUnchangedResetsChangedAndResolvesRemovedAlerts(t *testing.T) {
	t.Parallel()

	stateFile := filepath.Join(t.TempDir(), "health.state")
	wanA := reloadTestWAN("isp-a", "en0", "192.0.2.1")
	wanB := reloadTestWAN("isp-b", "en1", "192.0.2.2")
	wanC := reloadTestWAN("isp-c", "en2", "192.0.2.3")

	raw, err := New(Config{
		StateFile: stateFile,
		Timeout:   time.Second,
		Interval:  time.Hour,
		WANs:      []WAN{wanA, wanB},
	})
	if err != nil {
		t.Fatal(err)
	}

	mod := raw.(*Module)
	mod.probeV4 = func(_ context.Context, _ string, target netip.Addr, _ time.Duration) (
		time.Duration,
		error,
	) {
		if target == netip.MustParseAddr("192.0.2.2") {
			return 0, errors.New("isp-b down")
		}

		return time.Millisecond, nil
	}
	mod.probeV6 = mod.probeV4
	mod.probeHTTP4 = func(context.Context, string, string, time.Duration) (int, error) {
		return 0, errors.New("unused")
	}
	mod.probeHTTP6 = mod.probeHTTP4
	mod.checkInterfaceReady = alwaysReadyInterface

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	alerts := controller.WrapNotifier(&trackingNotifier{})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		mod.Wait()
	})

	if err := mod.Init(ctx, &controller.Env{Log: log, LiveState: store, Alerts: alerts}); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	if snap := store.Snapshot(); snap.Health["isp-a"].Verdict != wanstate.HealthHealthy ||
		snap.Health["isp-b"].Verdict != wanstate.HealthUnhealthy {
		t.Fatalf("initial verdicts = %+v, want healthy/unhealthy", snap.Health)
	}

	if !alerts.Active(alertKindWANUnhealthy, "isp-b") {
		t.Fatal("expected active wan-health alert for unhealthy isp-b")
	}

	// Keep isp-a unchanged, remove isp-b (resolving its alert), and add isp-c.
	if err := mod.Reconfigure(
		ctx,
		Config{
			StateFile: stateFile,
			Timeout:   time.Second,
			Interval:  time.Hour,
			WANs:      []WAN{wanA, wanC},
		},
	); err != nil {
		t.Fatalf("Reconfigure add/remove failed: %v", err)
	}

	if alerts.Active(alertKindWANUnhealthy, "isp-b") {
		t.Fatal("removing unhealthy isp-b did not resolve its wan-health alert")
	}

	snap := store.Snapshot()
	if snap.Health["isp-a"].Verdict != wanstate.HealthHealthy {
		t.Fatalf("unchanged isp-a verdict = %s, want healthy", snap.Health["isp-a"].Verdict)
	}

	if snap.Health["isp-c"].Verdict != wanstate.HealthUnknown {
		t.Fatalf("added isp-c verdict = %s, want unknown", snap.Health["isp-c"].Verdict)
	}

	if _, exists := snap.Health["isp-b"]; exists {
		t.Fatalf("removed isp-b still present in LiveState: %+v", snap.Health)
	}

	// Changing isp-a's target resets isp-a to StateUnknown and triggers probing on Reconcile.
	wanAChanged := reloadTestWAN("isp-a", "en0", "192.0.2.99")
	if err := mod.Reconfigure(
		ctx,
		Config{
			StateFile: stateFile,
			Timeout:   time.Second,
			Interval:  time.Hour,
			WANs:      []WAN{wanAChanged, wanC},
		},
	); err != nil {
		t.Fatalf("Reconfigure target edit failed: %v", err)
	}

	if verdict := store.Snapshot().Health["isp-a"].Verdict; verdict != wanstate.HealthUnknown {
		t.Fatalf("changed isp-a verdict = %s, want unknown", verdict)
	}

	if err := mod.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	snap = store.Snapshot()
	if snap.Health["isp-a"].Verdict != wanstate.HealthHealthy ||
		snap.Health["isp-c"].Verdict != wanstate.HealthHealthy {
		t.Fatalf("post-reconcile verdicts = %+v, want both healthy", snap.Health)
	}

	data, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}

	if string(data) != "isp-a:healthy\nisp-c:healthy\n" {
		t.Fatalf("state file = %q, want isp-a and isp-c healthy", string(data))
	}
}

func TestHealthReconfigureZeroToManyToZeroAndIntervalReset(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "health.state")
			raw, err := New(Config{
				StateFile: stateFile,
				Timeout:   time.Second,
				Interval:  time.Hour,
				WANs:      nil,
			})
			if err != nil {
				t.Fatal(err)
			}

			mod := raw.(*Module)
			var mu sync.Mutex
			probed := make(chan netip.Addr, 16)
			mod.probeV4 = func(_ context.Context, _ string, target netip.Addr, _ time.Duration) (
				time.Duration,
				error,
			) {
				mu.Lock()
				defer mu.Unlock()
				probed <- target

				return time.Millisecond, nil
			}
			mod.probeV6 = mod.probeV4
			mod.probeHTTP4 = func(context.Context, string, string, time.Duration) (int, error) {
				return 0, errors.New("unused")
			}
			mod.probeHTTP6 = mod.probeHTTP4
			mod.checkInterfaceReady = alwaysReadyInterface

			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			store := wanstate.New()
			ctx, cancel := context.WithCancel(t.Context())
			defer func() {
				cancel()
				mod.Wait()
			}()

			// Starts with 0 WANs without returning ErrModuleDisabled.
			if err := mod.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
				t.Fatalf("Init with 0 WANs failed: %v", err)
			}

			if err := mod.Reconcile(ctx, log); err != nil {
				t.Fatalf("Reconcile with 0 WANs failed: %v", err)
			}

			// Transition 0 -> 1 WAN with a 5s interval; probeLoop wakes and probes at 5s.
			wanA := reloadTestWAN("isp-a", "en0", "192.0.2.10")
			if err := mod.Reconfigure(
				ctx,
				Config{
					StateFile: stateFile,
					Timeout:   time.Second,
					Interval:  5 * time.Second,
					WANs:      []WAN{wanA},
				},
			); err != nil {
				t.Fatalf("Reconfigure 0->1 failed: %v", err)
			}

			synctest.Wait()
			select {
			case target := <-probed:
				t.Fatalf("unexpected probe before 5s interval: %s", target)
			default:
			}

			timer := time.NewTimer(5 * time.Second)
			<-timer.C
			synctest.Wait()

			select {
			case target := <-probed:
				if target != netip.MustParseAddr("192.0.2.10") {
					t.Fatalf("probed target = %s, want 192.0.2.10", target)
				}
			default:
				t.Fatal("probeLoop did not run after 5s interval")
			}

			// Transition 1 -> 0 WANs clears LiveState and parks probeLoop.
			if err := mod.Reconfigure(
				ctx,
				Config{
					StateFile: stateFile,
					Timeout:   time.Second,
					Interval:  5 * time.Second,
					WANs:      nil,
				},
			); err != nil {
				t.Fatalf("Reconfigure 1->0 failed: %v", err)
			}

			if len(store.Snapshot().Health) != 0 {
				t.Fatalf("LiveState health after 1->0 = %+v, want empty", store.Snapshot().Health)
			}

			data, err := os.ReadFile(stateFile)
			if err != nil {
				t.Fatal(err)
			}

			if strings.TrimSpace(string(data)) != "" {
				t.Fatalf("state file after 1->0 = %q, want empty", string(data))
			}

			timer = time.NewTimer(30 * time.Second)
			<-timer.C
			synctest.Wait()

			select {
			case target := <-probed:
				t.Fatalf("probeLoop ran while configured with 0 WANs: %s", target)
			default:
			}
		},
	)
}

type requiredInterfacesTestFixture struct {
	mod         *Module
	store       *wanstate.Store
	log         *slog.Logger
	stateFile   string
	mu          sync.Mutex
	readyIfaces map[string]bool
	probeCount  int
}

func newRequiredInterfacesTestFixture(
	t *testing.T,
	ctx context.Context,
	initialRequired []string,
	ready map[string]bool,
) *requiredInterfacesTestFixture {
	t.Helper()

	stateFile := filepath.Join(t.TempDir(), "health.state")
	wan := reloadTestWAN("isp-a", "en0", "192.0.2.1")
	wan.RequiredInterfaces = initialRequired

	raw, err := New(Config{
		StateFile: stateFile,
		Timeout:   time.Second,
		Interval:  time.Hour,
		WANs:      []WAN{wan},
	})
	if err != nil {
		t.Fatal(err)
	}

	fixture := &requiredInterfacesTestFixture{
		mod:         raw.(*Module),
		store:       wanstate.New(),
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		stateFile:   stateFile,
		mu:          sync.Mutex{},
		readyIfaces: ready,
		probeCount:  0,
	}
	fixture.mod.checkInterfaceReady = func(iface string, _ addressRequirement) (bool, string) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		if fixture.readyIfaces[iface] {
			return true, ""
		}

		return false, "interface not ready"
	}
	fixture.mod.probeV4 = func(
		context.Context,
		string,
		netip.Addr,
		time.Duration,
	) (time.Duration, error) {
		fixture.mu.Lock()
		fixture.probeCount++
		fixture.mu.Unlock()

		return time.Millisecond, nil
	}
	fixture.mod.probeV6 = fixture.mod.probeV4
	fixture.mod.probeHTTP4 = func(context.Context, string, string, time.Duration) (int, error) {
		return 0, errors.New("unused")
	}
	fixture.mod.probeHTTP6 = fixture.mod.probeHTTP4

	if err := fixture.mod.Init(
		ctx,
		&controller.Env{Log: fixture.log, LiveState: fixture.store},
	); err != nil {
		t.Fatal(err)
	}

	return fixture
}

func (f *requiredInterfacesTestFixture) probes() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.probeCount
}

func (f *requiredInterfacesTestFixture) setReady(iface string, ready bool) {
	f.mu.Lock()
	f.readyIfaces[iface] = ready
	f.mu.Unlock()
}

func (f *requiredInterfacesTestFixture) reconfigureRequired(
	t *testing.T,
	ctx context.Context,
	required []string,
) {
	t.Helper()

	wan := reloadTestWAN("isp-a", "en0", "192.0.2.1")
	wan.RequiredInterfaces = required
	if err := f.mod.Reconfigure(
		ctx,
		Config{
			StateFile: f.stateFile,
			Timeout:   time.Second,
			Interval:  time.Hour,
			WANs:      []WAN{wan},
		},
	); err != nil {
		t.Fatalf("Reconfigure(%v) failed: %v", required, err)
	}
}

func TestHealthReconfigureRequiredInterfacesUnchangedPreservesState(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	fixture := newRequiredInterfacesTestFixture(
		t,
		ctx,
		[]string{"underlay0"},
		map[string]bool{"en0": true, "underlay0": true},
	)
	t.Cleanup(func() {
		cancel()
		fixture.mod.Wait()
	})

	if err := fixture.mod.Reconcile(ctx, fixture.log); err != nil {
		t.Fatal(err)
	}

	initialProbedAt, hasInitialProbe := fixture.mod.snapshotLastProbeAt()["isp-a"]
	if !hasInitialProbe {
		t.Fatal("expected lastProbeAt after initial probe")
	}

	fixture.reconfigureRequired(t, ctx, []string{"underlay0"})
	verdict := fixture.store.Snapshot().Health["isp-a"].Verdict
	if verdict != wanstate.HealthHealthy {
		t.Fatalf("unchanged reload verdict = %s, want healthy", verdict)
	}

	afterReload, ok := fixture.mod.snapshotLastProbeAt()["isp-a"]
	if !ok || !afterReload.Equal(initialProbedAt) {
		t.Fatalf(
			"unchanged reload lastProbeAt = (%v, %t), want %v",
			afterReload,
			ok,
			initialProbedAt,
		)
	}

	if err := fixture.mod.Reconcile(ctx, fixture.log); err != nil {
		t.Fatal(err)
	}

	if got := fixture.probes(); got != 1 {
		t.Fatalf("probe count after unchanged reload = %d, want 1", got)
	}
}

func TestHealthReconfigureRequiredInterfacesChangeResetsAndDelaysProbe(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	fixture := newRequiredInterfacesTestFixture(
		t,
		ctx,
		[]string{"underlay0"},
		map[string]bool{"en0": true, "underlay0": true},
	)
	t.Cleanup(func() {
		cancel()
		fixture.mod.Wait()
	})

	if err := fixture.mod.Reconcile(ctx, fixture.log); err != nil {
		t.Fatal(err)
	}

	fixture.reconfigureRequired(t, ctx, []string{"underlay1"})
	verdict := fixture.store.Snapshot().Health["isp-a"].Verdict
	if verdict != wanstate.HealthUnknown {
		t.Fatalf("changed reload verdict = %s, want unknown", verdict)
	}

	if _, ok := fixture.mod.snapshotLastProbeAt()["isp-a"]; ok {
		t.Fatal("expected lastProbeAt to be cleared after RequiredInterfaces change")
	}

	// While underlay1 is not ready, Reconcile skips probing.
	if err := fixture.mod.Reconcile(ctx, fixture.log); err != nil {
		t.Fatal(err)
	}

	if got := fixture.probes(); got != 1 {
		t.Fatalf("probe count while underlay1 not ready = %d, want 1", got)
	}

	// Once underlay1 is ready, Reconcile probes and transitions back to healthy.
	fixture.setReady("underlay1", true)
	if err := fixture.mod.Reconcile(ctx, fixture.log); err != nil {
		t.Fatal(err)
	}

	if got := fixture.probes(); got != 2 {
		t.Fatalf("probe count after underlay1 ready = %d, want 2", got)
	}

	verdict = fixture.store.Snapshot().Health["isp-a"].Verdict
	if verdict != wanstate.HealthHealthy {
		t.Fatalf("verdict after underlay1 ready = %s, want healthy", verdict)
	}
}

func TestHealthReconfigureUnknownToHealthyResolvesActiveOutageAlert(t *testing.T) {
	t.Parallel()

	stateFile := filepath.Join(t.TempDir(), "health.state")
	wanBroken := reloadTestWAN("isp-a", "en0", "192.0.2.2")
	wanHealthy := reloadTestWAN("isp-cold", "en1", "192.0.2.1")

	raw, err := New(Config{
		StateFile: stateFile,
		Timeout:   time.Second,
		Interval:  time.Hour,
		WANs:      []WAN{wanBroken, wanHealthy},
	})
	if err != nil {
		t.Fatal(err)
	}

	mod := raw.(*Module)
	mod.probeV4 = func(
		_ context.Context,
		_ string,
		target netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		if target == netip.MustParseAddr("192.0.2.2") {
			return 0, errors.New("unreachable target")
		}

		return time.Millisecond, nil
	}
	mod.probeV6 = mod.probeV4
	mod.probeHTTP4 = func(context.Context, string, string, time.Duration) (int, error) {
		return 0, errors.New("unused")
	}
	mod.probeHTTP6 = mod.probeHTTP4
	mod.checkInterfaceReady = alwaysReadyInterface

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	notifier := &trackingNotifier{}
	alerts := controller.WrapNotifier(notifier)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		mod.Wait()
	})

	if err := mod.Init(ctx, &controller.Env{Log: log, LiveState: store, Alerts: alerts}); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	if !alerts.Active(alertKindWANUnhealthy, "isp-a") {
		t.Fatal("expected active wan-health alert for broken isp-a")
	}

	if got := notifier.resolveCount(alertKindWANUnhealthy, "isp-cold"); got != 0 {
		t.Fatalf("cold startup unknown->healthy resolve count = %d, want 0", got)
	}

	// Reload isp-a with a reachable target; isp-a resets to StateUnknown while alert remains active.
	wanFixed := reloadTestWAN("isp-a", "en0", "192.0.2.1")
	if err := mod.Reconfigure(
		ctx,
		Config{
			StateFile: stateFile,
			Timeout:   time.Second,
			Interval:  time.Hour,
			WANs:      []WAN{wanFixed, wanHealthy},
		},
	); err != nil {
		t.Fatalf("Reconfigure fixed target failed: %v", err)
	}

	if !alerts.Active(alertKindWANUnhealthy, "isp-a") {
		t.Fatal("expected wan-health alert to remain active while isp-a awaits probe")
	}

	if err := mod.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	if verdict := store.Snapshot().Health["isp-a"].Verdict; verdict != wanstate.HealthHealthy {
		t.Fatalf("recovered isp-a verdict = %s, want healthy", verdict)
	}

	if alerts.Active(alertKindWANUnhealthy, "isp-a") {
		t.Fatal("unknown->healthy transition after SIGHUP did not resolve active wan-health alert")
	}

	if got := notifier.resolveCount(alertKindWANUnhealthy, "isp-a"); got != 1 {
		t.Fatalf("isp-a resolve count = %d, want 1", got)
	}
}

func TestSameEffectiveWANPolicyComparesEffectiveIntervals(t *testing.T) {
	t.Parallel()

	baseWAN := reloadTestWAN("isp-a", "en0", "192.0.2.1")
	inheritedCfg := Config{
		Timeout:  time.Second,
		Interval: 15 * time.Second,
	}

	explicitSameWAN := baseWAN
	explicitSameWAN.CheckInterval = 15 * time.Second
	differentDefaultCfg := Config{
		Timeout:  time.Second,
		Interval: 30 * time.Second,
	}

	if !sameEffectiveWANPolicy(baseWAN, inheritedCfg, explicitSameWAN, differentDefaultCfg) {
		t.Fatal("expected equal effective 15s intervals (inherited vs explicit) to match")
	}

	if !sameEffectiveWANPolicy(explicitSameWAN, differentDefaultCfg, baseWAN, inheritedCfg) {
		t.Fatal("expected equal effective 15s intervals (explicit vs inherited) to match")
	}

	if sameEffectiveWANPolicy(baseWAN, inheritedCfg, baseWAN, differentDefaultCfg) {
		t.Fatal("expected inherited module interval change (15s -> 30s) to differ")
	}

	stateFile := filepath.Join(t.TempDir(), "health.state")
	raw, err := New(Config{
		StateFile: stateFile,
		Timeout:   time.Second,
		Interval:  15 * time.Second,
		WANs:      []WAN{baseWAN},
	})
	if err != nil {
		t.Fatal(err)
	}

	mod := raw.(*Module)
	mod.probeV4 = func(
		context.Context,
		string,
		netip.Addr,
		time.Duration,
	) (time.Duration, error) {
		return time.Millisecond, nil
	}
	mod.probeV6 = mod.probeV4
	mod.probeHTTP4 = func(context.Context, string, string, time.Duration) (int, error) {
		return 0, errors.New("unused")
	}
	mod.probeHTTP6 = mod.probeHTTP4
	mod.checkInterfaceReady = alwaysReadyInterface

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		mod.Wait()
	})

	if err := mod.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	// Explicit 15s override matches prior inherited 15s interval and preserves healthy state.
	if err := mod.Reconfigure(
		ctx,
		Config{
			StateFile: stateFile,
			Timeout:   time.Second,
			Interval:  30 * time.Second,
			WANs:      []WAN{explicitSameWAN},
		},
	); err != nil {
		t.Fatalf("Reconfigure matching effective interval failed: %v", err)
	}

	if verdict := store.Snapshot().Health["isp-a"].Verdict; verdict != wanstate.HealthHealthy {
		t.Fatalf("matching effective interval verdict = %s, want healthy", verdict)
	}

	// Dropping the explicit override while module interval is 30s changes the
	// effective interval from 15s to 30s.
	if err := mod.Reconfigure(
		ctx,
		Config{
			StateFile: stateFile,
			Timeout:   time.Second,
			Interval:  30 * time.Second,
			WANs:      []WAN{baseWAN},
		},
	); err != nil {
		t.Fatalf("Reconfigure changed effective interval failed: %v", err)
	}

	if verdict := store.Snapshot().Health["isp-a"].Verdict; verdict != wanstate.HealthUnknown {
		t.Fatalf("changed effective interval verdict = %s, want unknown", verdict)
	}
}
