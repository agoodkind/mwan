package ovs

// Switch monitor and worker completion tests verify lock ordering and
// connection lifecycle transitions with deterministic hooks.
//
// Example:
//
//	worker finishes setup before reconcileLoaded acquires m.Lock -> single apply

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

type reconcileHookClock struct {
	mu     sync.Mutex
	now    time.Time
	once   sync.Once
	armed  bool
	onOnce func()
}

func (c *reconcileHookClock) arm(hook func()) {
	c.mu.Lock()
	c.onOnce = hook
	c.armed = true
	c.mu.Unlock()
}

func (c *reconcileHookClock) Now() time.Time {
	c.mu.Lock()
	now := c.now
	armed := c.armed
	hook := c.onOnce
	c.mu.Unlock()

	if armed {
		fire := false
		c.once.Do(func() { fire = true })
		if fire && hook != nil {
			hook()
		}
	}

	return now
}

func TestReconcileLoadedObservesWorkerCompletionBeforeLock(t *testing.T) {
	t.Parallel()

	settings := ovsconfig.Config{
		Socket:             "",
		TimeoutMillis:      0,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		Bridge:             "br-mwan",
		DatapathType:       "",
		Offload:            "",
		Ports:              nil,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 400,
			ReconnectMaxMillis:  1000,
			Mappings:            nil,
			Socket:              "first",
			Flows:               nil,
			Groups:              nil,
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		return cloneOVSConfig(settings), nil
	})
	instance, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.DiscardHandler)
	store := wanstate.New()
	healthy := map[string]wanstate.MemberHealth{
		"wan": {
			Verdict:             wanstate.HealthHealthy,
			ConsecutiveFailures: 0,
			LastTransition:      time.Time{},
			V4:                  wanstate.ProbePass,
			V6:                  wanstate.ProbePass,
			V4Verdict:           wanstate.HealthHealthy,
			V6Verdict:           wanstate.HealthHealthy,
		},
	}
	store.SetHealth(healthy)

	requests := make(chan string, 16)
	clock := &reconcileHookClock{
		mu:     sync.Mutex{},
		now:    time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC),
		once:   sync.Once{},
		armed:  false,
		onOnce: nil,
	}
	instance.clock = clock

	permit := make(chan bool, 1)
	instance.listen = func(
		_ monitorTarget,
		ctx context.Context,
		connected func(*tableWatch),
		_ func(string),
	) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case allowed := <-permit:
			if !allowed {
				return errors.New("listener unavailable")
			}
		}

		connected(nil)
		<-ctx.Done()

		return ctx.Err()
	}

	var gateActive atomic.Bool
	var setupCalls atomic.Int32
	setupEntered := make(chan struct{})
	releaseSetup := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() { close(releaseSetup) })
	}

	instance.setup = func(
		context.Context,
		ovsconfig.Config,
		map[string]wanstate.MemberHealth,
		bool,
		slowAlert,
	) error {
		if !gateActive.Load() {
			return nil
		}

		if setupCalls.Add(1) == 1 {
			close(setupEntered)
			<-releaseSetup
		}

		return nil
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		release()
		cancel()
		_ = instance.Shutdown(context.Background(), logger)
	})

	env := testOVSEnv(logger, store, time.Minute)
	env.RequestReconcile = func(reason string) { requests <- reason }
	if err := instance.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	waitWorkerCompletion := func() {
		t.Helper()

		for {
			reason := <-requests
			if isWorkerCompletionReason(reason) {
				return
			}
		}
	}

	if err := instance.Reconcile(ctx, logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	waitWorkerCompletion()
	permit <- true
	waitForRequestReason(t, requests, "OpenFlow monitor connected", "monitor connect")

	gateActive.Store(true)
	if err := instance.Reconcile(ctx, logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("post-connect enqueue = %v, want errApplyPending", err)
	}

	<-setupEntered

	onFirstClockRead := func() {
		release()
		waitWorkerCompletion()
	}
	clock.arm(onFirstClockRead)

	if err := instance.Reconcile(ctx, logger); err != nil {
		t.Fatalf("concurrent completion reconcile = %v, want nil", err)
	}

	if _, ready := instance.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() ready = false, want true")
	}

	if !instance.workerIdle() {
		t.Fatal("worker is not idle; duplicate pass was enqueued")
	}

	if got := setupCalls.Load(); got != 1 {
		t.Fatalf("setup calls = %d, want 1", got)
	}
}
