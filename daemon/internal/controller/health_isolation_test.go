package controller

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const healthIsolationTimeout = 2 * time.Second

type isolationProbeModule struct {
	name          string
	reconcileCh   chan struct{}
	kernelEventCh chan netif.Event
}

func (m *isolationProbeModule) Name() string { return m.name }

func (m *isolationProbeModule) Init(_ context.Context, _ *Env) error { return nil }

func (m *isolationProbeModule) Reconcile(_ context.Context, _ *slog.Logger) error {
	select {
	case m.reconcileCh <- struct{}{}:
	default:
	}

	return nil
}

func (m *isolationProbeModule) OnKernelEvent(
	_ context.Context,
	_ *slog.Logger,
	ev netif.Event,
) error {
	m.kernelEventCh <- ev

	return nil
}

func (m *isolationProbeModule) EvaluateAlerts(_ context.Context, _ *slog.Logger, _ time.Time) {}

func TestControllerHandlesKernelEventsWhileHealthProbePending(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), healthIsolationTimeout)
	defer cancel()

	var healthPending atomic.Bool
	healthPending.Store(true)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	mod := &isolationProbeModule{
		name:          "probe-observer",
		reconcileCh:   make(chan struct{}, 4),
		kernelEventCh: make(chan netif.Event, 4),
	}

	monitorEvents := make(chan netif.Event, 4)
	ctrl := &Controller{
		cfg: Config{
			Role:                 roleWAN,
			ReconcileInterval:    time.Hour,
			LiveState:            store,
			HealthStartupPending: healthPending.Load,
		},
		log:           logger,
		role:          roleWAN,
		modules:       []Module{mod},
		reconcileReq:  make(chan struct{}, 1),
		monitorEvents: monitorEvents,
		env: &Env{
			monitorDispatch: make(chan func()),
			Log:             logger,
			Alerts:          notify.NullNotifier{},
			LiveState:       store,
		},
		forwardingStatus: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- ctrl.runLoop(ctx)
	}()

	select {
	case <-mod.reconcileCh:
	case <-ctx.Done():
		t.Fatal("initial controller reconcile did not complete while health probe was pending")
	}

	if got := ctrl.ForwardingStatus(); got.IPv4 != forwarding.StatusUnknown ||
		got.IPv6 != forwarding.StatusUnknown {
		t.Fatalf("ForwardingStatus while health pending = %+v, want unknown/unknown", got)
	}

	expectedEvents := []netif.Event{
		{Kind: netif.EvLinkUp, Iface: "wan0"},
		{Kind: netif.EvAddrAdded, Family: "inet6", Iface: "wan0", CIDR: "2001:db8::1/64"},
	}
	for _, ev := range expectedEvents {
		monitorEvents <- ev

		select {
		case got := <-mod.kernelEventCh:
			if got.Kind != ev.Kind || got.Iface != ev.Iface {
				t.Fatalf("received event = %+v, want %+v", got, ev)
			}
		case <-ctx.Done():
			t.Fatalf("controller did not dispatch %v while health probe was pending", ev.Kind)
		}
	}

	healthPending.Store(false)
	ctrl.RequestReconcile("health startup probe cycle completed")

	select {
	case <-mod.reconcileCh:
	case <-ctx.Done():
		t.Fatal("controller did not reconcile after RequestReconcile from health service")
	}

	cancel()

	select {
	case <-runDone:
	case <-time.After(healthIsolationTimeout):
		t.Fatal("controller did not exit after cancellation")
	}
}
