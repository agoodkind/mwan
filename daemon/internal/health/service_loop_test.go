package health

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const serviceLoopTestTimeout = 2 * time.Second

var errTestProbeFailed = errors.New("probe failed")

func TestTriggerStartupProbeRunsAsyncAndNotifiesOnCompletion(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), serviceLoopTestTimeout)
	defer cancel()

	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	var startOnce sync.Once

	blockingProbe := func(
		probeCtx context.Context,
		_ string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		startOnce.Do(func() { close(probeStarted) })
		select {
		case <-releaseProbe:
			return time.Millisecond, nil
		case <-probeCtx.Done():
			return 0, probeCtx.Err()
		}
	}

	module := testProbeModule(blockingProbe, blockingProbe)
	module.cfg.StateFile = filepath.Join(t.TempDir(), "health.state")
	module.cfg.Interval = time.Hour
	module.cfg.FailureThreshold = 1
	module.cfg.RecoveryThreshold = 1
	module.cfg.WANs[0].ID = "wan-a"

	store := wanstate.New()
	reconcileReasons := make(chan string, 4)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	requestReconcile := func(reason string) {
		select {
		case reconcileReasons <- reason:
		default:
		}
	}
	deps := Dependencies{
		Log:          logger,
		LiveState:    store,
		OnTransition: requestReconcile,
	}

	if err := module.InitWithDependencies(ctx, deps); err != nil {
		t.Fatalf("InitWithDependencies failed: %v", err)
	}

	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	module.TriggerStartupProbe()

	select {
	case <-probeStarted:
	case <-ctx.Done():
		t.Fatal("background startup probe did not start")
	}

	if !module.StartupProbePending() {
		t.Fatal("StartupProbePending = false while startup probe is still blocked, want true")
	}

	close(releaseProbe)

	for {
		select {
		case <-reconcileReasons:
			if !module.StartupProbePending() &&
				store.Snapshot().Health["wan-a"].Verdict == wanstate.HealthHealthy {
				return
			}
		case <-ctx.Done():
			t.Fatalf(
				"startup probe did not complete cleanly: pending=%t health=%+v",
				module.StartupProbePending(),
				store.Snapshot().Health,
			)
		}
	}
}

func TestTriggerProbeIfPendingProbesReloadedWANImmediately(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), serviceLoopTestTimeout)
	defer cancel()

	fastProbe := func(
		_ context.Context,
		_ string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		return time.Millisecond, nil
	}

	stateFile := filepath.Join(t.TempDir(), "health.state")
	wanA := WAN{
		WANRef:    controller.WANRef{ID: "wan-a", Name: "wan-a", Iface: "eth0"},
		TargetsV4: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6: []netip.Addr{},
	}
	wanB := WAN{
		WANRef:    controller.WANRef{ID: "wan-b", Name: "wan-b", Iface: "eth1"},
		TargetsV4: []netip.Addr{netip.MustParseAddr("192.0.2.2")},
		TargetsV6: []netip.Addr{},
	}

	module := &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		cfg: Config{
			StateFile:         stateFile,
			Timeout:           time.Second,
			Interval:          time.Hour,
			PingCount:         1,
			SuccessThreshold:  1,
			FailureThreshold:  1,
			RecoveryThreshold: 1,
			TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
			TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			WANs:              []WAN{wanA},
		},
		probeV4:             fastProbe,
		probeV6:             fastProbe,
		checkInterfaceReady: alwaysReadyInterface,
	}

	store := wanstate.New()
	reconcileReasons := make(chan string, 4)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	requestReconcile := func(reason string) {
		select {
		case reconcileReasons <- reason:
		default:
		}
	}
	deps := Dependencies{
		Log:          logger,
		LiveState:    store,
		OnTransition: requestReconcile,
	}

	if err := module.InitWithDependencies(ctx, deps); err != nil {
		t.Fatalf("InitWithDependencies failed: %v", err)
	}

	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	nextCfg := Config{
		StateFile:         stateFile,
		Timeout:           time.Second,
		Interval:          time.Hour,
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  1,
		RecoveryThreshold: 1,
		TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		WANs:              []WAN{wanA, wanB},
	}

	if err := module.Reconfigure(ctx, nextCfg); err != nil {
		t.Fatalf("Reconfigure failed: %v", err)
	}

	module.TriggerProbeIfPending()

	for {
		select {
		case <-reconcileReasons:
			if store.Snapshot().Health["wan-b"].Verdict == wanstate.HealthHealthy {
				return
			}
		case <-ctx.Done():
			t.Fatalf("reloaded wan-b did not reach healthy state: %+v", store.Snapshot().Health)
		}
	}
}

func TestAdvanceFamiliesPublishesGenericHealthTransitions(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), serviceLoopTestTimeout)
	defer cancel()

	failV4 := func(
		_ context.Context,
		_ string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		return 0, errTestProbeFailed
	}
	passV6 := func(
		_ context.Context,
		_ string,
		_ netip.Addr,
		_ time.Duration,
	) (time.Duration, error) {
		return time.Millisecond, nil
	}

	module := testProbeModule(passV6, failV4)
	module.cfg.StateFile = filepath.Join(t.TempDir(), "health.state")
	module.cfg.Interval = time.Hour
	module.cfg.FailureThreshold = 1
	module.cfg.RecoveryThreshold = 1
	module.cfg.WANs[0].ID = "wan-a"

	store := wanstate.New()
	transitions := make(chan wanstate.HealthTransition, 4)
	recordTransition := func(event wanstate.HealthTransition) {
		transitions <- event
	}
	store.AddHealthTransitionListener(recordTransition)

	deps := Dependencies{
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		LiveState: store,
	}
	if err := module.InitWithDependencies(ctx, deps); err != nil {
		t.Fatalf("InitWithDependencies failed: %v", err)
	}

	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	module.TriggerStartupProbe()

	seen := make(map[string]wanstate.HealthTransition, 2)
	for len(seen) < 2 {
		select {
		case event := <-transitions:
			seen[event.Family] = event
		case <-ctx.Done():
			t.Fatalf("expected ipv4 and ipv6 health transitions, got %+v", seen)
		}
	}

	wantV4 := wanstate.HealthTransition{
		Iface:    module.cfg.WANs[0].Iface,
		Family:   "ipv4",
		Previous: wanstate.HealthUnknown,
		Current:  wanstate.HealthUnhealthy,
	}
	if seen["ipv4"] != wantV4 {
		t.Fatalf("ipv4 transition = %+v, want %+v", seen["ipv4"], wantV4)
	}

	wantV6 := wanstate.HealthTransition{
		Iface:    module.cfg.WANs[0].Iface,
		Family:   "ipv6",
		Previous: wanstate.HealthUnknown,
		Current:  wanstate.HealthHealthy,
	}
	if seen["ipv6"] != wantV6 {
		t.Fatalf("ipv6 transition = %+v, want %+v", seen["ipv6"], wantV6)
	}
}
