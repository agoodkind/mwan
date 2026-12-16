package ovs

// Controlled connection attempts and retry timers exercise switch loss during
// an update. Replacing the management socket must stop the old worker first.

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestSwitchMonitorApplyAndReplacement(t *testing.T) {
	synctest.Test(t, checkSwitchMonitor)
}

func checkSwitchMonitor(t *testing.T) {
	settings := ovsconfig.Config{
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Socket:              "first",
			UpdateTimeoutMillis: 400,
			ReconnectMaxMillis:  1000,
		},
	}

	instance, err := newModule(Loader(func() (ovsconfig.Config, error) { return settings, nil }))
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.DiscardHandler)
	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{"wan": {Verdict: wanstate.HealthHealthy}})
	requests := make(chan string, 10)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	if err := instance.Init(
		ctx,
		&ifmgr.Env{
			LiveState:         store,
			Log:               log,
			RequestReconcile:  func(reason string) { requests <- reason },
			ReconcileInterval: time.Minute,
		},
	); err != nil {
		t.Fatal(err)
	}

	retry := make(chan time.Time, 1)
	scheduled := make(chan time.Duration, 4)
	instance.after = func(delay time.Duration) <-chan time.Time {
		scheduled <- delay

		return retry
	}

	attempts := make(chan string, 4)
	permit := make(chan bool, 4)
	loss := make(chan struct{}, 1)
	stopped := make(chan string, 4)
	instance.listen = func(target monitorTarget, ctx context.Context, connected func()) error {
		attempts <- target.socket

		select {
		case <-ctx.Done():
			return ctx.Err()
		case available := <-permit:
			if !available {
				return errors.New("listener unavailable")
			}
		}

		connected()
		defer func() { stopped <- target.socket }()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-loss:
			return errors.New("switch stopped")
		}
	}

	var setupErr error
	during := func() {}
	instance.setup = func(
		context.Context,
		ovsconfig.Config,
		map[string]wanstate.MemberHealth,
		bool,
		slowAlert,
	) error {
		during()

		return setupErr
	}

	reconcile := func() {
		t.Helper()
		if err := instance.Reconcile(ctx, log); err != nil {
			t.Fatal(err)
		}
	}

	check := func(want bool) {
		t.Helper()
		_, ready := instance.OpenFlowApplied()
		if ready != want {
			t.Fatalf("OpenFlow applied = %t, want %t", ready, want)
		}
	}

	reconcile()
	check(false)
	if socket := <-attempts; socket != "first" {
		t.Fatal(socket)
	}

	permit <- false
	if delay := <-scheduled; delay <= 0 || delay > 400*time.Millisecond {
		t.Fatal(delay)
	}

	retry <- time.Time{}
	<-attempts
	permit <- true
	<-requests
	check(false)
	reconcile()
	check(true)
	setupErr = errors.New("rule update rejected")
	if err := instance.Reconcile(ctx, log); !errors.Is(err, setupErr) {
		t.Fatal(err)
	}

	check(false)
	setupErr = nil
	during = func() {
		store.SetHealth(map[string]wanstate.MemberHealth{
			"wan": {Verdict: wanstate.HealthUnhealthy},
		})
	}

	reconcile()
	health, ready := instance.OpenFlowApplied()
	if !ready || health["wan"].Verdict != wanstate.HealthHealthy {
		t.Fatalf("applied health %+v, ready %t", health, ready)
	}

	during = func() {
		loss <- struct{}{}
		<-requests
	}

	reconcile()
	check(false)
	<-stopped
	<-scheduled
	retry <- time.Time{}
	<-attempts
	permit <- true
	<-requests
	check(false)
	during = func() {}
	if err := instance.Reconcile(ctx, log); !errors.Is(err, errMonitorDisconnected) {
		t.Fatal(err)
	}

	<-requests
	reconcile()
	check(true)
	settings.OpenFlow.Socket = "second"
	reconcile()
	if socket := <-stopped; socket != "first" {
		t.Fatal(socket)
	}

	if socket := <-attempts; socket != "second" {
		t.Fatal(socket)
	}

	check(false)
	permit <- true
	<-requests
	reconcile()
	check(true)
	settings.OpenFlow = nil
	reconcile()
	if socket := <-stopped; socket != "second" {
		t.Fatal(socket)
	}

	check(false)
	settings.OpenFlow = &ovsconfig.OpenFlowConfig{
		Socket:              "third",
		UpdateTimeoutMillis: 400,
		ReconnectMaxMillis:  1000,
	}
	reconcile()
	<-attempts
	permit <- true
	<-requests
	cancel()
	if err := instance.Shutdown(t.Context(), log); err != nil {
		t.Fatal(err)
	}

	if socket := <-stopped; socket != "third" {
		t.Fatal(socket)
	}

	check(false)
}
