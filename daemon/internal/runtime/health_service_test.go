package runtime

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/health"
	"goodkind.io/mwan/daemon/internal/observation"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestHealthServiceLifecycleAndReload(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	store := wanstate.New()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	initialCfg := health.Config{
		Timeout:           time.Second,
		Interval:          time.Hour,
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  1,
		RecoveryThreshold: 1,
		TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		WANs: []health.WAN{
			{WANRef: controller.WANRef{ID: "wan-a", Name: "wan-a", Iface: "eth0"}},
		},
	}

	app := &App{
		logger: logger,
		daemonConfig: controller.Config{
			LiveState:     store,
			ModuleConfigs: controller.ModuleConfigSet{"health": initialCfg},
		},
	}

	service := HealthService()
	if err := service.Start(ctx, app); err != nil {
		t.Fatalf("HealthService.Start failed: %v", err)
	}

	t.Cleanup(func() {
		service.Stop(context.Background(), app)
	})

	if service.mod.Load() == nil {
		t.Fatal("HealthService.Start left service module nil")
	}

	initialSnap := store.Snapshot()
	if member, ok := initialSnap.Health["wan-a"]; !ok || member.Verdict != wanstate.HealthUnknown {
		t.Fatalf("initial health snapshot = %+v, want wan-a unknown", initialSnap.Health)
	}

	reloadedCfg := health.Config{
		Timeout:           time.Second,
		Interval:          time.Hour,
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  1,
		RecoveryThreshold: 1,
		TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.2")},
		TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::2")},
		WANs: []health.WAN{
			{WANRef: controller.WANRef{ID: "wan-b", Name: "wan-b", Iface: "eth1"}},
		},
	}

	update := ReloadUpdate{
		Applied:  &config.Config{},
		Settings: controller.ModuleConfigSet{"health": reloadedCfg},
		Rejected: nil,
	}
	if err := service.ValidateReload(ctx, app, update); err != nil {
		t.Fatalf("HealthService.ValidateReload failed: %v", err)
	}

	service.ApplyReload(ctx, app, update)

	reloadedSnap := waitForHealthReloadSnapshot(t, store, "wan-a", "wan-b")
	if _, stillPresent := reloadedSnap.Health["wan-a"]; stillPresent {
		t.Fatalf("reloaded health snapshot still contains removed wan-a: %+v", reloadedSnap.Health)
	}

	if _, ok := reloadedSnap.Health["wan-b"]; !ok {
		t.Fatalf("reloaded health snapshot missing added wan-b: %+v", reloadedSnap.Health)
	}

	service.Stop(ctx, app)
	if service.mod.Load() != nil {
		t.Fatal("HealthService.Stop did not clear service module")
	}
}

func waitForHealthReloadSnapshot(
	t *testing.T,
	store *wanstate.Store,
	removed string,
	added string,
) wanstate.Snapshot {
	t.Helper()

	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()

	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()

	for {
		snap := store.Snapshot()
		_, hasRemoved := snap.Health[removed]
		_, hasAdded := snap.Health[added]
		if !hasRemoved && hasAdded {
			return snap
		}

		select {
		case <-deadline.C:
			return snap
		case <-ticker.C:
		}
	}
}

func TestHealthServiceSkippedWhenUnconfigured(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := &App{
		logger: logger,
		daemonConfig: controller.Config{
			LiveState:     wanstate.New(),
			ModuleConfigs: controller.ModuleConfigSet{},
		},
	}

	service := HealthService()
	if err := service.Start(t.Context(), app); err != nil {
		t.Fatalf("HealthService.Start without health config returned error: %v", err)
	}

	if service.mod.Load() != nil {
		t.Fatal("HealthService.Start without health config should leave service module nil")
	}
}

func TestHealthServiceValidateReloadRejectsObservationsChange(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	store := wanstate.New()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	initialCfg := health.Config{
		Timeout:           time.Second,
		Interval:          time.Hour,
		PingCount:         1,
		SuccessThreshold:  1,
		FailureThreshold:  1,
		RecoveryThreshold: 1,
		TargetsV4:         []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		TargetsV6:         []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		WANs: []health.WAN{
			{WANRef: controller.WANRef{ID: "wan-a", Name: "wan-a", Iface: "eth0"}},
		},
	}

	peerSvc := &spyReloadService{name: "spy"}
	healthSvc := HealthService()
	app := &App{
		logger: logger,
		daemonConfig: controller.Config{
			LiveState:     store,
			ModuleConfigs: controller.ModuleConfigSet{"health": initialCfg},
		},
		services: []Service{peerSvc, healthSvc},
	}

	if err := healthSvc.Start(ctx, app); err != nil {
		t.Fatalf("HealthService.Start failed: %v", err)
	}

	t.Cleanup(func() {
		healthSvc.Stop(context.Background(), app)
	})

	changedCfg := initialCfg
	changedCfg.Observations = &observation.ContinuousSettings{}
	update := ReloadUpdate{
		Applied:  &config.Config{},
		Settings: controller.ModuleConfigSet{"health": changedCfg},
		Rejected: nil,
	}

	alerts := newRecordingAlerts()
	ctrl, err := controller.New(
		logger,
		controller.Config{
			Role:     daemonWANRole,
			Notifier: alerts,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	signals := make(chan os.Signal, 1)
	ctrl.SetReloadHandler(
		signals,
		func(reloadCtx context.Context) error {
			if err := validateServiceReloads(reloadCtx, app, update); err != nil {
				return err
			}

			for _, svc := range app.services {
				svc.ApplyReload(reloadCtx, app, update)
			}

			return nil
		},
	)

	done := make(chan error, 1)
	go func() {
		done <- ctrl.Run(ctx)
	}()

	signals <- syscall.SIGHUP
	event := <-alerts.notified
	cancel()
	<-done

	if event.Kind != "network_reload" {
		t.Fatalf("alert kind = %q, want network_reload", event.Kind)
	}

	reloadErr := healthSvc.ValidateReload(context.Background(), app, update)
	if !errors.Is(reloadErr, controller.ErrReloadSettings) {
		t.Fatal("ValidateReload did not wrap controller.ErrReloadSettings")
	}

	if peerSvc.applyCalls != 0 {
		t.Fatalf("peerSvc.applyCalls = %d, want 0", peerSvc.applyCalls)
	}

	snap := store.Snapshot()
	if _, ok := snap.Health["wan-a"]; !ok {
		t.Fatalf("active health snapshot missing wan-a after rejected reload: %+v", snap.Health)
	}
}
