package ovs

// OVS module unit tests verify background worker scheduling, explicit-rejection
// rollback, hard-timeout handling, monitor disconnect readiness gating, and
// failed-probe table-0 refresh triggers using fake clocks and bounded waits.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

type otherModuleConfig struct{}

func (otherModuleConfig) ModuleConfigName() string { return "other" }

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *fakeClock) Advance(step time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(step)
	c.mu.Unlock()
}

func testOVSEnv(
	logger *slog.Logger,
	store *wanstate.Store,
	interval time.Duration,
) *controller.Env {
	return &controller.Env{
		Connections:          nil,
		Sysctl:               nil,
		Log:                  logger,
		Alerts:               nil,
		RequestReconcile:     nil,
		LiveState:            store,
		OwnedLinks:           nil,
		OwnedAddresses:       nil,
		NPTAddresses:         nil,
		TunnelEndpointRoutes: nil,
		Delegations:          nil,
		PrepareLocalIPv6:     nil,
		PrepareOwnedLink:     nil,
		OwnedLinkUp:          nil,
		VerifyDHCPv4:         nil,
		ReconcileInterval:    interval,
	}
}

func sendRequestReason(requests chan<- string, reason string) {
	select {
	case requests <- reason:
	default:
	}
}

func sendChannelErr[Value any](ch chan<- Value, value Value, label string) error {
	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	select {
	case ch <- value:
		return nil
	case <-timer.C:
		return fmt.Errorf("timed out sending %s", label)
	}
}

func receiveChannelErr[Value any](ch <-chan Value, label string) (Value, error) {
	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	select {
	case value := <-ch:
		return value, nil
	case <-timer.C:
		var zero Value

		return zero, fmt.Errorf("timed out waiting for %s", label)
	}
}

func (m *module) workerIdle() bool {
	m.Lock()
	defer m.Unlock()

	return !m.workerRunning && m.workerPending == nil
}

func waitForRequestReason(
	t *testing.T,
	requests <-chan string,
	want string,
	label string,
) {
	t.Helper()

	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	for {
		select {
		case reason := <-requests:
			if reason == want {
				return
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for %s (%q)", label, want)
		}
	}
}

func isWorkerCompletionReason(reason string) bool {
	return reason == "OVS configuration applied" || reason == "OVS configuration failed"
}

func convergeOpenFlow(
	t *testing.T,
	mod *module,
	harness *simulatedOVSHarness,
	logger *slog.Logger,
	requests <-chan string,
	wantConnects int,
	priorSetupCalls int,
	label string,
) {
	t.Helper()

	seenConnects := 0
	seenApplied := 0

	for range 16 {
		reason := receiveChannel(t, requests, label)
		if reason == "OpenFlow monitor connected" {
			seenConnects++
		}

		if reason == "OVS configuration applied" {
			seenApplied++
		}

		if seenConnects < wantConnects {
			continue
		}

		err := mod.Reconcile(t.Context(), logger)
		_, ready := mod.OpenFlowApplied()
		if err == nil && ready && mod.workerIdle() &&
			seenApplied >= harness.setupCallCount()-priorSetupCalls {
			return
		}
	}

	t.Fatalf("OpenFlow did not converge during %s", label)
}

func waitForWorkerReconcile(
	t *testing.T,
	mod *module,
	logger *slog.Logger,
	requests <-chan string,
	label string,
) error {
	t.Helper()

	receiveChannel(t, requests, label)

	return mod.Reconcile(t.Context(), logger)
}

func assertZeroForwardingImpact(t *testing.T, err error) {
	t.Helper()

	var impact interface {
		ForwardingFailureImpact() forwarding.State
	}
	if !errors.As(err, &impact) ||
		impact.ForwardingFailureImpact() != (forwarding.State{IPv4: false, IPv6: false}) {
		t.Fatalf("error %v missing zero forwarding impact", err)
	}
}

func assertBlockingForwardingImpact(t *testing.T, err error) {
	t.Helper()

	var impact interface {
		ForwardingFailureImpact() forwarding.State
	}
	if errors.As(err, &impact) &&
		impact.ForwardingFailureImpact() == (forwarding.State{IPv4: false, IPv6: false}) {
		t.Fatalf("error %v unexpectedly reported zero forwarding impact", err)
	}
}

func TestReconcileUsesCurrentLoaderResult(t *testing.T) {
	var mu sync.Mutex
	bridge := "br-first"
	loader := Loader(func() (ovsconfig.Config, error) {
		mu.Lock()
		currentBridge := bridge
		mu.Unlock()

		return ovsconfig.Config{
			Socket:             "",
			TimeoutMillis:      0,
			StatusPollMillis:   50,
			PortRetryMaxMillis: 300000,
			Bridge:             currentBridge,
			DatapathType:       "",
			Offload:            "",
			Ports:              nil,
			OpenFlow:           nil,
		}, nil
	})

	otherLoader := Loader(func() (ovsconfig.Config, error) {
		return ovsconfig.Config{
			Socket:             "",
			TimeoutMillis:      0,
			StatusPollMillis:   0,
			PortRetryMaxMillis: 0,
			Bridge:             "",
			DatapathType:       "",
			Offload:            "",
			Ports:              nil,
			OpenFlow:           nil,
		}, nil
	})
	if !loader.EqualSettings(otherLoader) {
		t.Fatal("EqualSettings returned false for another Loader")
	}

	if loader.EqualSettings(otherModuleConfig{}) {
		t.Fatal("EqualSettings returned true for another ModuleConfig type")
	}

	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	var receivedMu sync.Mutex
	var received []ovsconfig.Config
	mod.setup = func(
		_ context.Context,
		settings ovsconfig.Config,
		_ map[string]wanstate.MemberHealth,
		_ bool,
		_ slowAlert,
	) error {
		receivedMu.Lock()
		received = append(received, settings)
		receivedMu.Unlock()

		return nil
	}

	requests := make(chan string, 8)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, nil, time.Minute)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	if err := waitForWorkerReconcile(t, mod, logger, requests, "first bridge apply"); err != nil {
		t.Fatalf("first apply confirm = %v", err)
	}

	mu.Lock()
	bridge = "br-second"
	mu.Unlock()

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("second reconcile enqueue = %v, want nil", err)
	}

	if err := waitForWorkerReconcile(t, mod, logger, requests, "second bridge apply"); err != nil {
		t.Fatalf("second apply confirm = %v", err)
	}

	receivedMu.Lock()
	defer receivedMu.Unlock()
	if len(received) != 2 {
		t.Fatalf("setup called %d times, want 2", len(received))
	}

	if received[0].Bridge != "br-first" || received[1].Bridge != "br-second" {
		t.Fatalf(
			"bridges = [%q, %q], want [br-first, br-second]",
			received[0].Bridge,
			received[1].Bridge,
		)
	}
}

func TestIsOVSRejection(t *testing.T) {
	t.Parallel()

	rejection := &openFlowRejectionError{xid: 1, kind: 2, code: 6}

	for _, testCase := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "OpenFlow rejection", err: rejection, want: true},
		{
			name: "OpenFlow rejection joined with discard timeout",
			err:  errors.Join(rejection, context.DeadlineExceeded),
			want: true,
		},
		{name: "interface options rejected", err: errInterfaceRejected, want: true},
		{name: "port renumber rejected", err: errRenumber, want: true},
		{name: "unapplied MTU after barrier", err: errInterfaceMTU, want: true},
		{
			name: "waitForPorts timeout joined with prior MTU mismatch",
			err:  errors.Join(context.DeadlineExceeded, errInterfaceMTU),
			want: false,
		},
		{
			name: "OS deadline exceeded joined with prior MTU mismatch",
			err:  errors.Join(os.ErrDeadlineExceeded, errInterfaceMTU),
			want: false,
		},
		{
			name: "closed socket joined with prior MTU mismatch",
			err:  errors.Join(net.ErrClosed, errInterfaceMTU),
			want: false,
		},
		{name: "deadline exceeded", err: context.DeadlineExceeded, want: false},
		{name: "OS deadline exceeded", err: os.ErrDeadlineExceeded, want: false},
		{name: "context canceled", err: context.Canceled, want: false},
		{name: "closed socket", err: net.ErrClosed, want: false},
		{name: "monitor disconnected", err: errMonitorDisconnected, want: false},
		{name: "bridge lookup mismatch", err: errOpenFlowBridge, want: false},
		{name: "referenced group conflict", err: errReferencedGroup, want: false},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				if got := isOVSRejection(testCase.err); got != testCase.want {
					t.Fatalf("isOVSRejection(%v) = %t, want %t", testCase.err, got, testCase.want)
				}
			},
		)
	}
}

func TestSetupPreflightSkipsNewBridgeAndBlocksExistingPortChange(t *testing.T) {
	t.Parallel()

	preflightCalls := 0
	reconcileCalls := 0
	installCalls := 0
	driver := setupDriver{
		snapshot: func() (*portSnapshot, error) {
			return &portSnapshot{
				bridge:        bridgeRow{Name: "br-new"},
				ports:         nil,
				liveMTU:       nil,
				createdBridge: true,
				changed:       true,
			}, nil
		},
		preflight: func(*portSnapshot) error {
			preflightCalls++

			return errOpenFlowBridge
		},
		reconcile: func() error {
			reconcileCalls++

			return nil
		},
		install: func() error {
			installCalls++

			return nil
		},
		restore: func(*portSnapshot) error {
			return nil
		},
	}

	if err := runSetupSteps(t.Context(), "br-new", true, driver); err != nil {
		t.Fatalf("new bridge setup returned %v", err)
	}

	if preflightCalls != 0 || reconcileCalls != 1 || installCalls != 1 {
		t.Fatalf(
			"new bridge calls = (preflight=%d reconcile=%d install=%d), want (0, 1, 1)",
			preflightCalls,
			reconcileCalls,
			installCalls,
		)
	}

	restoreCalls := 0
	driver.snapshot = func() (*portSnapshot, error) {
		return &portSnapshot{
			bridge: bridgeRow{
				UUID:         "br-uuid",
				Name:         "br-existing",
				DatapathType: "netdev",
				FailMode:     nil,
				Ports:        nil,
				ExternalIDs:  nil,
				Controllers:  nil,
				Protocols:    []string{"OpenFlow15"},
				DatapathID:   nil,
			},
			ports:   []ovsconfig.Port{{Name: "p0", Type: "internal", MTU: new(1600)}},
			changed: true,
		}, nil
	}
	driver.restore = func(*portSnapshot) error {
		restoreCalls++

		return nil
	}

	err := runSetupSteps(t.Context(), "br-existing", true, driver)
	if !errors.Is(err, errOpenFlowBridge) {
		t.Fatalf("existing bridge preflight error = %v, want %v", err, errOpenFlowBridge)
	}

	if preflightCalls != 1 || reconcileCalls != 1 || restoreCalls != 0 {
		t.Fatalf(
			"existing bridge calls = (preflight=%d reconcile=%d restore=%d), want (1, 1, 0)",
			preflightCalls,
			reconcileCalls,
			restoreCalls,
		)
	}
}

func TestSetupPreflightSkipsWhenPortsUnchanged(t *testing.T) {
	t.Parallel()

	preflightCalls := 0
	reconcileCalls := 0
	installCalls := 0
	driver := setupDriver{
		snapshot: func() (*portSnapshot, error) {
			return &portSnapshot{
				bridge: bridgeRow{
					UUID:         "br-uuid",
					Name:         "br-existing",
					DatapathType: "netdev",
					Protocols:    []string{"OpenFlow15"},
				},
				ports:         []ovsconfig.Port{{Name: "p0", Type: "internal", MTU: new(1600)}},
				createdBridge: false,
				changed:       false,
			}, nil
		},
		preflight: func(*portSnapshot) error {
			preflightCalls++

			return errOpenFlowBridge
		},
		reconcile: func() error {
			reconcileCalls++

			return nil
		},
		install: func() error {
			installCalls++

			return nil
		},
		restore: func(*portSnapshot) error {
			return nil
		},
	}

	if err := runSetupSteps(t.Context(), "br-existing", true, driver); err != nil {
		t.Fatalf("unchanged ports setup returned %v", err)
	}

	if preflightCalls != 0 || reconcileCalls != 1 || installCalls != 1 {
		t.Fatalf(
			"unchanged ports calls = (preflight=%d reconcile=%d install=%d), want (0, 1, 1)",
			preflightCalls,
			reconcileCalls,
			installCalls,
		)
	}
}

type simulatedOVSHarness struct {
	mu                sync.Mutex
	setupCalls        int
	livePorts         []ovsconfig.Port
	reconcileErr      error
	installErr        error
	restoreErr        error
	onReconcile       func(context.Context, ovsconfig.Config, slowAlert) error
	onRestore         func(context.Context, slowAlert) error
	reconcileCalls    int
	installCalls      int
	restoreCalls      int
	lastHealth        map[string]wanstate.MemberHealth
	lastRefreshTable0 bool
	lastInstallCfg    ovsconfig.Config
}

type harnessStats struct {
	reconciles int
	installs   int
	restores   int
	ports      []ovsconfig.Port
}

func (h *simulatedOVSHarness) setupCallCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.setupCalls
}

func (h *simulatedOVSHarness) snapshotStats() harnessStats {
	h.mu.Lock()
	defer h.mu.Unlock()

	return harnessStats{
		reconciles: h.reconcileCalls,
		installs:   h.installCalls,
		restores:   h.restoreCalls,
		ports:      cloneOVSPorts(h.livePorts),
	}
}

func (h *simulatedOVSHarness) setErrors(reconcileErr, installErr, restoreErr error) {
	h.mu.Lock()
	h.reconcileErr = reconcileErr
	h.installErr = installErr
	h.restoreErr = restoreErr
	h.mu.Unlock()
}

func (h *simulatedOVSHarness) setup(
	ctx context.Context,
	settings ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
	alert slowAlert,
) error {
	h.mu.Lock()
	h.setupCalls++
	h.mu.Unlock()

	driver := setupDriver{
		snapshot: func() (*portSnapshot, error) {
			h.mu.Lock()
			defer h.mu.Unlock()

			if len(h.livePorts) == 0 {
				return &portSnapshot{
					bridge:        bridgeRow{Name: settings.Bridge},
					ports:         nil,
					liveMTU:       nil,
					createdBridge: true,
					changed:       true,
				}, nil
			}

			prior := cloneOVSPorts(h.livePorts)

			origOFPortRequest := make(map[string]*int, len(prior))
			for _, port := range prior {
				origOFPortRequest[port.Name] = cloneOptionalInt(port.OFPortRequest)
			}

			return &portSnapshot{
				bridge: bridgeRow{
					UUID:         "br-uuid",
					Name:         settings.Bridge,
					DatapathType: settings.DatapathType,
					FailMode:     nil,
					Ports:        nil,
					ExternalIDs:  nil,
					Controllers:  nil,
					Protocols:    []string{"OpenFlow15"},
					DatapathID:   nil,
				},
				ports:             prior,
				origOFPortRequest: origOFPortRequest,
				changed:           portsDiffer(prior, settings.Ports),
			}, nil
		},
		preflight: func(*portSnapshot) error {
			return nil
		},
		reconcile: func() error {
			h.mu.Lock()
			h.reconcileCalls++
			h.livePorts = cloneOVSPorts(settings.Ports)
			hook := h.onReconcile
			err := h.reconcileErr
			h.mu.Unlock()

			if hook != nil {
				return hook(ctx, settings, alert)
			}

			return err
		},
		install: func() error {
			h.mu.Lock()
			h.installCalls++
			h.lastHealth = health
			h.lastRefreshTable0 = refreshTable0
			h.lastInstallCfg = cloneOVSConfig(settings)
			err := h.installErr
			h.mu.Unlock()

			return err
		},
		restore: func(snapshot *portSnapshot) error {
			h.mu.Lock()
			h.restoreCalls++
			hook := h.onRestore
			restoreErr := h.restoreErr
			h.mu.Unlock()

			if hook != nil {
				if err := hook(ctx, alert); err != nil {
					return err
				}
			}

			if restoreErr != nil {
				return restoreErr
			}

			h.mu.Lock()
			if snapshot.createdBridge {
				h.livePorts = nil
			} else {
				h.livePorts = cloneOVSPorts(snapshot.ports)
			}

			h.mu.Unlock()

			return nil
		},
	}

	return runSetupSteps(ctx, settings.Bridge, settings.OpenFlow != nil, driver)
}

type ovsAlertRecorder struct {
	mu      sync.Mutex
	active  map[string]bool
	lastErr map[string]error
}

func (r *ovsAlertRecorder) Notify(_ context.Context, event notify.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active == nil {
		r.active = make(map[string]bool)
		r.lastErr = make(map[string]error)
	}

	id := event.Kind + ":" + event.Key
	r.active[id] = true

	for _, field := range event.Fields {
		if field.Key == "err" {
			if err, ok := field.Value.Any().(error); ok {
				r.lastErr[id] = err
			}
		}
	}
}

func (r *ovsAlertRecorder) Resolve(_ context.Context, kind, key, _ string, _ ...slog.Attr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.active, kind+":"+key)
	delete(r.lastErr, kind+":"+key)
}

func (r *ovsAlertRecorder) Active(kind, key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.active[kind+":"+key]
}

func (r *ovsAlertRecorder) LastError(kind, key string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.lastErr[kind+":"+key]
}

func stubConnectedMonitor(mod *module) {
	mod.listen = func(
		_ monitorTarget,
		ctx context.Context,
		connected func(*tableWatch),
		_ func(string),
	) error {
		connected(nil)
		<-ctx.Done()

		return ctx.Err()
	}
}

type workerModuleFixture struct {
	mod        *module
	loader     Loader
	harness    *simulatedOVSHarness
	clk        *fakeClock
	store      *wanstate.Store
	recorder   *ovsAlertRecorder
	requests   chan string
	mu         sync.Mutex
	current    ovsconfig.Config
	retryWaits []time.Duration
	retryCh    chan time.Time
	logger     *slog.Logger
}

func (f *workerModuleFixture) setPortMTU(mtu int) {
	f.mu.Lock()
	f.current.Ports[0].MTU = new(mtu)
	f.mu.Unlock()
}

func (f *workerModuleFixture) setPortOptions(options []ovsconfig.Option) {
	f.mu.Lock()
	f.current.Ports[0].Options = options
	f.mu.Unlock()
}

func (f *workerModuleFixture) bridgeName() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.current.Bridge
}

func (f *workerModuleFixture) recordedRetryWaits() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]time.Duration(nil), f.retryWaits...)
}

func (f *workerModuleFixture) fireRetryTimer(t *testing.T) {
	t.Helper()

	f.mu.Lock()
	ch := f.retryCh
	f.mu.Unlock()
	if ch == nil {
		t.Fatal("retry timer channel was not armed")
	}

	sendChannel(t, ch, f.clk.Now(), "port retry backoff timer")
}

func newWorkerModuleFixture(t *testing.T) *workerModuleFixture {
	t.Helper()

	fixture := &workerModuleFixture{
		clk:      &fakeClock{now: time.Unix(1_700_000_000, 0)},
		harness:  new(simulatedOVSHarness),
		store:    wanstate.New(),
		recorder: new(ovsAlertRecorder),
		requests: make(chan string, 16),
		current: ovsconfig.Config{
			Socket:             "/run/openvswitch/db.sock",
			TimeoutMillis:      5000,
			StatusPollMillis:   50,
			PortRetryMaxMillis: 35000,
			Bridge:             "br-readiness",
			DatapathType:       "netdev",
			Ports:              []ovsconfig.Port{{Name: "p0", Type: "internal", MTU: new(1600)}},
			OpenFlow: &ovsconfig.OpenFlowConfig{
				UpdateTimeoutMillis: 2500,
				ReconnectMaxMillis:  1000,
				Socket:              "/run/openvswitch/br-readiness.mgmt",
			},
		},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()

		return cloneOVSConfig(fixture.current), nil
	})
	fixture.loader = loader
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	mod.clock = fixture.clk
	mod.retryAfter = func(delay time.Duration) (<-chan time.Time, func()) {
		ch := make(chan time.Time, 1)
		fixture.mu.Lock()
		fixture.retryWaits = append(fixture.retryWaits, delay)
		fixture.retryCh = ch
		fixture.mu.Unlock()

		return ch, func() {}
	}
	stubConnectedMonitor(mod)
	mod.setup = fixture.harness.setup
	mod.subscribeNeigh = func(
		_ chan<- netlink.NeighUpdate,
		done <-chan struct{},
		_ netlink.NeighSubscribeOptions,
	) error {
		go func() { <-done }()

		return nil
	}
	fixture.mod = mod

	fixture.store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthHealthy},
	})
	env := testOVSEnv(fixture.logger, fixture.store, 10*time.Second)
	env.Alerts = controller.WrapNotifier(fixture.recorder)
	env.RequestReconcile = func(reason string) { sendRequestReason(fixture.requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), fixture.logger) })

	// First reconcile enqueues startup work and keeps forwarding not-ready until
	// the monitor connects and the worker finishes installing rules.
	if err := mod.Reconcile(t.Context(), fixture.logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	convergeOpenFlow(
		t,
		mod,
		fixture.harness,
		fixture.logger,
		fixture.requests,
		1,
		0,
		"startup convergence",
	)

	return fixture
}

func TestReconcileHardTimeoutSkipsRollbackKeepsReadinessAndRetriesNextPass(t *testing.T) {
	f := newWorkerModuleFixture(t)
	initialReconciles := f.harness.snapshotStats().reconciles

	f.setPortMTU(1500)
	f.harness.setErrors(nil, context.DeadlineExceeded, nil)

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("enqueue reconcile error = %v, want nil while applied", err)
	}

	err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "timeout completion")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout reconcile error = %v, want DeadlineExceeded", err)
	}

	assertZeroForwardingImpact(t, err)

	stats := f.harness.snapshotStats()
	if stats.reconciles != initialReconciles+1 || stats.restores != 0 ||
		*stats.ports[0].MTU != 1500 {
		t.Fatalf(
			"after timeout: reconciles=%d restores=%d liveMTU=%d, want %d/0/1500",
			stats.reconciles,
			stats.restores,
			*stats.ports[0].MTU,
			initialReconciles+1,
		)
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after hard timeout, want true")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active(ovsSlowAlertKind, f.bridgeName()) {
		t.Fatal("ovs_slow alert inactive after hard timeout")
	}

	if !f.recorder.Active("ovs_reconcile", f.bridgeName()) {
		t.Fatal("ovs_reconcile alert inactive after hard timeout")
	}

	// Next pass retries desired settings and clears alerts when OVS recovers.
	f.harness.setErrors(nil, nil, nil)
	retryErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(retryErr, context.DeadlineExceeded) {
		t.Fatalf("retry enqueue error = %v, want DeadlineExceeded", retryErr)
	}

	assertZeroForwardingImpact(t, retryErr)

	if err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "retry recovery"); err != nil {
		t.Fatalf("recovery reconcile error = %v, want nil", err)
	}

	statsAfter := f.harness.snapshotStats()
	if statsAfter.reconciles != initialReconciles+2 || statsAfter.restores != 0 ||
		*statsAfter.ports[0].MTU != 1500 {
		t.Fatalf(
			"after retry recovery: reconciles=%d restores=%d liveMTU=%d, want %d/0/1500",
			statsAfter.reconciles,
			statsAfter.restores,
			*statsAfter.ports[0].MTU,
			initialReconciles+2,
		)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if f.recorder.Active(ovsSlowAlertKind, f.bridgeName()) {
		t.Fatal("ovs_slow alert remained active after recovery")
	}

	if f.recorder.Active("ovs_reconcile", f.bridgeName()) {
		t.Fatal("ovs_reconcile alert remained active after recovery")
	}
}

func TestReconcileSkipsRepeatedPortChangeAfterRollback(t *testing.T) {
	f := newWorkerModuleFixture(t)
	initialReconciles := f.harness.snapshotStats().reconciles

	f.setPortMTU(1500)
	f.harness.setErrors(nil, &openFlowRejectionError{xid: 9, kind: 2, code: 6}, nil)

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("enqueue reconcile error = %v, want nil while applied", err)
	}

	err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "rejection rollback")
	if !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("OVS rejection reconcile error = %v, want errOpenFlowRejected", err)
	}

	assertZeroForwardingImpact(t, err)

	stats := f.harness.snapshotStats()
	if stats.reconciles != initialReconciles+1 || stats.restores != 1 ||
		*stats.ports[0].MTU != 1600 {
		t.Fatalf(
			"after OVS rejection: reconciles=%d restores=%d liveMTU=%d, want %d/1/1600",
			stats.reconciles,
			stats.restores,
			*stats.ports[0].MTU,
			initialReconciles+1,
		)
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after live port rollback, want true")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active("ovs_reconcile", f.bridgeName()) {
		t.Fatal("ovs_reconcile alert inactive after OVS rejection")
	}

	if f.recorder.Active(ovsSlowAlertKind, f.bridgeName()) {
		t.Fatal("ovs_slow alert became active after explicit OVS rejection")
	}

	// Unchanged config stays suppressed during the backoff window without invoking port reconcile.
	f.clk.Advance(5 * time.Second)
	f.harness.setErrors(nil, nil, nil)
	cachedErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(cachedErr, errOpenFlowRejected) {
		t.Fatalf("repeated rejected reconcile error = %v, want errOpenFlowRejected", cachedErr)
	}

	assertZeroForwardingImpact(t, cachedErr)

	reconcilesCached := f.harness.snapshotStats().reconciles
	if reconcilesCached != initialReconciles+1 {
		t.Fatalf(
			"OVS rejection retried before backoff elapsed: reconciles=%d, want %d",
			reconcilesCached,
			initialReconciles+1,
		)
	}

	// Changing the config clears suppression and applies the update.
	f.setPortOptions([]ovsconfig.Option{{Name: "n_rxq", Value: "2"}})
	if err := f.mod.Reconcile(t.Context(), f.logger); !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("config fix enqueue error = %v, want prior rejection until applied", err)
	}

	err = waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "config fix apply")
	if err != nil {
		t.Fatalf("recovery reconcile error = %v, want nil", err)
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after config fix recovery, want true")
	}

	// A failed rollback during an OVS rejection blocks readiness and must not suppress retries.
	f.setPortMTU(1600)
	restoreFailure := errors.New("OVSDB rollback write failed")
	f.harness.setErrors(nil, &openFlowRejectionError{xid: 10, kind: 2, code: 6}, restoreFailure)
	_ = f.mod.Reconcile(t.Context(), f.logger)

	failedErr := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "failed rollback")
	if !errors.Is(failedErr, restoreFailure) {
		t.Fatalf("failed rollback reconcile error = %v, want %v", failedErr, restoreFailure)
	}

	assertBlockingForwardingImpact(t, failedErr)

	f.harness.setErrors(nil, nil, nil)
	_ = f.mod.Reconcile(t.Context(), f.logger)

	retryErr := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "retry after rollback fail")
	if retryErr != nil {
		t.Fatalf("retry after failed rollback error = %v, want nil", retryErr)
	}
}

func TestNewBridgeTimeoutKeepsNotReadyAndRejectionRemovesBridge(t *testing.T) {
	current := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-fresh",
		DatapathType:       "netdev",
		Ports:              []ovsconfig.Port{{Name: "p0", Type: "internal", MTU: new(1500)}},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              "/run/openvswitch/br-fresh.mgmt",
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		return cloneOVSConfig(current), nil
	})
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	mod.clock = &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.retryAfter = func(time.Duration) (<-chan time.Time, func()) { return nil, nil }
	stubConnectedMonitor(mod)
	harness := new(simulatedOVSHarness)
	mod.setup = harness.setup

	requests := make(chan string, 16)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, nil, 10*time.Second)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	// Before first successful apply, timeout does not roll back and keeps forwarding blocked.
	harness.setErrors(nil, context.DeadlineExceeded, nil)
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	var timeoutErr error
	seenConnects := 0
	seenCompletions := 0

	for range 12 {
		reason := receiveChannel(t, requests, "new bridge timeout")
		if reason == "OpenFlow monitor connected" {
			seenConnects++
		}

		if isWorkerCompletionReason(reason) {
			seenCompletions++
		}

		timeoutErr = mod.Reconcile(t.Context(), logger)
		if errors.Is(timeoutErr, context.DeadlineExceeded) && mod.workerIdle() &&
			seenConnects >= 1 && seenCompletions >= harness.setupCallCount() {
			break
		}
	}

	if !errors.Is(timeoutErr, context.DeadlineExceeded) {
		t.Fatalf("try 1 error = %v, want DeadlineExceeded", timeoutErr)
	}

	assertBlockingForwardingImpact(t, timeoutErr)

	if restores := harness.snapshotStats().restores; restores != 0 {
		t.Fatalf("restores on timeout = %d, want 0", restores)
	}

	// Explicit OVS rejection removes a newly created bridge using the saved pre-timeout snapshot.
	harness.setErrors(nil, &openFlowRejectionError{xid: 1, kind: 2, code: 6}, nil)

	_ = mod.Reconcile(t.Context(), logger)
	waitForRequestReason(t, requests, "OVS configuration failed", "new bridge rejection")
	rejErr := mod.Reconcile(t.Context(), logger)
	if !errors.Is(rejErr, errOpenFlowRejected) {
		t.Fatalf("OVS rejection error = %v, want errOpenFlowRejected", rejErr)
	}

	assertBlockingForwardingImpact(t, rejErr)

	statsAfter := harness.snapshotStats()
	if statsAfter.restores != 1 || len(statsAfter.ports) != 0 {
		t.Fatalf(
			"after rejection: restores=%d livePorts=%d, want 1/0",
			statsAfter.restores,
			len(statsAfter.ports),
		)
	}
}

func TestReconcileRunsInBackgroundCoalescesReloadAndKeepsReadiness(t *testing.T) {
	f := newWorkerModuleFixture(t)

	firstEntered := make(chan struct{}, 1)
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	unlockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	t.Cleanup(unlockFirst)
	slowArmed := make(chan struct{}, 1)
	slowTick := make(chan time.Time, 1)
	slowFired := make(chan struct{}, 1)

	var seenMTUsMu sync.Mutex
	var seenMTUs []int

	f.mod.after = func(time.Duration) <-chan time.Time {
		select {
		case slowArmed <- struct{}{}:
		default:
		}

		return slowTick
	}

	f.harness.mu.Lock()
	f.harness.onReconcile = func(
		_ context.Context,
		settings ovsconfig.Config,
		alert slowAlert,
	) error {
		mtu := *settings.Ports[0].MTU
		seenMTUsMu.Lock()
		seenMTUs = append(seenMTUs, mtu)
		callNumber := len(seenMTUs)
		seenMTUsMu.Unlock()

		if callNumber == 1 {
			err := sendChannelErr(firstEntered, struct{}{}, "first apply entry")
			if err != nil {
				return err
			}

			slow := alert.start(time.Duration(settings.TimeoutMillis) * time.Millisecond)
			if _, err := receiveChannelErr(slow, "slow timer tick"); err != nil {
				return err
			}

			alert.onSlow()
			if err := sendChannelErr(slowFired, struct{}{}, "slow alert notification"); err != nil {
				return err
			}

			if _, err := receiveChannelErr(releaseFirst, "release first apply"); err != nil {
				return err
			}
		}

		return nil
	}
	f.harness.mu.Unlock()

	f.setPortMTU(1500)
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("background enqueue error = %v, want nil", err)
	}

	receiveChannel(t, firstEntered, "worker entered first apply")
	receiveChannel(t, slowArmed, "slow timer armed")

	// While worker is blocked, Reconcile must return immediately and coalesce newer reloads.
	f.setPortMTU(1450)
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("coalesced reload 1 error = %v, want nil", err)
	}

	f.setPortMTU(1400)
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("coalesced reload 2 error = %v, want nil", err)
	}

	f.clk.Advance(6 * time.Second)
	sendChannel(t, slowTick, f.clk.Now(), "slow timer trigger")
	receiveChannel(t, slowFired, "slow alert fired")

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false while worker runs, want true")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active(ovsSlowAlertKind, f.bridgeName()) {
		t.Fatal("ovs_slow alert inactive after startup timeout elapsed")
	}

	unlockFirst()

	// Worker finishes 1500 and immediately runs the coalesced 1400 update (skipping 1450).
	for range 2 {
		waitForRequestReason(t, f.requests, "OVS configuration applied", "coalesced apply")
	}

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("post-release reconcile error = %v", err)
	}

	if gotMTU := *f.harness.snapshotStats().ports[0].MTU; gotMTU != 1400 {
		t.Fatalf("live MTU after coalesced apply = %d, want 1400", gotMTU)
	}

	seenMTUsMu.Lock()
	gotMTUs := append([]int(nil), seenMTUs...)
	seenMTUsMu.Unlock()
	if len(gotMTUs) != 2 || gotMTUs[0] != 1500 || gotMTUs[1] != 1400 {
		t.Fatalf("worker applied MTUs %v, want [1500 1400]", gotMTUs)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if f.recorder.Active(ovsSlowAlertKind, f.bridgeName()) {
		t.Fatal("ovs_slow alert remained active after apply completed")
	}
}

func TestReconcileRollsBackOnOVSReportedInterfaceRejection(t *testing.T) {
	f := newWorkerModuleFixture(t)
	initialReconciles := f.harness.snapshotStats().reconciles

	f.setPortMTU(1500)
	rejectedErr := fmt.Errorf("interface %q: %w: invalid option", "p0", errInterfaceRejected)
	f.harness.setErrors(rejectedErr, nil, nil)

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("enqueue reconcile error = %v, want nil while applied", err)
	}

	err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "interface rejection rollback")
	if !errors.Is(err, errInterfaceRejected) {
		t.Fatalf("interface rejection reconcile error = %v, want errInterfaceRejected", err)
	}

	assertZeroForwardingImpact(t, err)

	stats := f.harness.snapshotStats()
	if stats.restores != 1 || *stats.ports[0].MTU != 1600 {
		t.Fatalf(
			"after interface rejection: restores=%d liveMTU=%d, want 1/1600",
			stats.restores,
			*stats.ports[0].MTU,
		)
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after live interface rejection rollback, want true")
	}

	f.clk.Advance(5 * time.Second)
	f.harness.setErrors(nil, nil, nil)
	cachedErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(cachedErr, errInterfaceRejected) {
		t.Fatalf("repeated rejected config error = %v, want errInterfaceRejected", cachedErr)
	}

	assertZeroForwardingImpact(t, cachedErr)

	reconcilesAfter := f.harness.snapshotStats().reconciles
	if reconcilesAfter != stats.reconciles || stats.reconciles != initialReconciles+1 {
		t.Fatal("OVS-reported interface rejection retried before backoff elapsed")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active("ovs_reconcile", f.bridgeName()) {
		t.Fatal("ovs_reconcile alert inactive after interface rejection")
	}
}

func TestShutdownWaitsForActiveWithoutCancelRollback(t *testing.T) {
	f := newWorkerModuleFixture(t)

	restoreStarted := make(chan struct{}, 1)
	releaseRestore := make(chan struct{})
	var releaseOnce sync.Once
	unlockRestore := func() { releaseOnce.Do(func() { close(releaseRestore) }) }
	t.Cleanup(unlockRestore)
	var restoreCtxCanceled bool

	f.harness.mu.Lock()
	f.harness.onRestore = func(ctx context.Context, _ slowAlert) error {
		rollbackCtx := context.WithoutCancel(ctx)
		if err := sendChannelErr(restoreStarted, struct{}{}, "restore started"); err != nil {
			return err
		}

		if _, err := receiveChannelErr(releaseRestore, "release restore"); err != nil {
			return err
		}

		restoreCtxCanceled = rollbackCtx.Err() != nil

		return nil
	}
	f.harness.mu.Unlock()

	f.setPortMTU(1500)
	f.harness.setErrors(nil, &openFlowRejectionError{xid: 1, kind: 2, code: 6}, nil)
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("enqueue rejection error = %v", err)
	}

	receiveChannel(t, restoreStarted, "active rollback started")

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- f.mod.Shutdown(context.Background(), f.logger)
	}()

	assertPending(t, shutdownDone, "Shutdown while rollback is active")
	unlockRestore()

	if err := receiveChannel(t, shutdownDone, "Shutdown completion"); err != nil {
		t.Fatalf("Shutdown returned %v, want nil", err)
	}

	if restoreCtxCanceled {
		t.Fatal("WithoutCancel rollback context was canceled during Shutdown")
	}
}

func TestMonitorDisconnectBlocksForwardingUntilReapplied(t *testing.T) {
	current := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-disc",
		DatapathType:       "netdev",
		Ports:              []ovsconfig.Port{{Name: "p0", Type: "internal", MTU: new(1600)}},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              "/run/openvswitch/br-disc.mgmt",
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		return cloneOVSConfig(current), nil
	})
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	dropFirst := make(chan struct{})
	allowReconnect := make(chan time.Time, 1)
	var listenCalls sync.Mutex
	attempt := 0
	mod.after = func(time.Duration) <-chan time.Time { return allowReconnect }
	mod.listen = func(
		_ monitorTarget,
		ctx context.Context,
		connected func(*tableWatch),
		_ func(string),
	) error {
		listenCalls.Lock()
		attempt++
		currentAttempt := attempt
		listenCalls.Unlock()

		connected(nil)
		if currentAttempt == 1 {
			select {
			case <-dropFirst:
				return net.ErrClosed
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		<-ctx.Done()

		return ctx.Err()
	}

	harness := new(simulatedOVSHarness)
	mod.setup = harness.setup

	requests := make(chan string, 16)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, wanstate.New(), 10*time.Second)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	_ = mod.Reconcile(t.Context(), logger)
	convergeOpenFlow(t, mod, harness, logger, requests, 1, 0, "initial apply before disconnect")
	callsBeforeDisconnect := harness.setupCallCount()

	// Simulate switch disconnect: forwarding must become not-ready immediately.
	close(dropFirst)
	waitForRequestReason(t, requests, "OpenFlow monitor disconnected", "monitor disconnect")
	disconnectErr := mod.Reconcile(t.Context(), logger)
	if disconnectErr == nil {
		t.Fatal("Reconcile after switch disconnect = nil, want non-nil error")
	}

	assertBlockingForwardingImpact(t, disconnectErr)

	if _, ready := mod.OpenFlowApplied(); ready {
		t.Fatal("OpenFlowApplied() = true after switch disconnect, want false")
	}

	// Reconnect and verify worker re-installs rules and restores readiness.
	sendChannel(t, allowReconnect, time.Now(), "allow monitor reconnect")
	convergeOpenFlow(
		t,
		mod,
		harness,
		logger,
		requests,
		1,
		callsBeforeDisconnect,
		"post-reconnect apply",
	)
}

func TestHealthChangeTriggersTable0Refresh(t *testing.T) {
	f := newWorkerModuleFixture(t)

	f.store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthUnhealthy},
	})
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("unhealthy reconcile error = %v, want nil", err)
	}

	if err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "unhealthy pass"); err != nil {
		t.Fatalf("unhealthy confirm error = %v, want nil", err)
	}

	if !f.harness.lastRefresh() {
		t.Fatal("lastRefreshTable0 = false after health change, want true")
	}

	f.store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthHealthy},
	})
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("recovery reconcile error = %v, want nil", err)
	}

	if err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "recovery pass"); err != nil {
		t.Fatalf("recovery confirm error = %v, want nil", err)
	}

	if !f.harness.lastRefresh() {
		t.Fatal("lastRefreshTable0 = false after health recovery, want true")
	}
}

func TestTable0RefreshFlowsTargetsFirstOwnedTable0Rule(t *testing.T) {
	t.Parallel()

	foreignTable0 := openflow15.NewFlowMod()
	foreignTable0.TableId = 0
	foreignTable0.Cookie = 0x1234
	foreignTable0.Priority = 100

	ownedTable1 := openflow15.NewFlowMod()
	ownedTable1.TableId = 1
	ownedTable1.Cookie = mwanFlowCookie | 1
	ownedTable1.Priority = 200

	ownedTable0 := newOwnedTable0Flow(t, mwanFlowCookie|2, 300, 1, 0x88b6, 2)
	ownedTable0.Flags = openflow15.FF_RESET_COUNTS | openflow15.FF_SEND_FLOW_REM

	secondOwnedTable0 := newOwnedTable0Flow(t, mwanFlowCookie|3, 400, 3, 0x88b5, 4)

	if got := table0RefreshFlows([]*openflow15.FlowMod{foreignTable0, ownedTable1}); got != nil {
		t.Fatalf("table0RefreshFlows without owned table-0 flow = %v, want nil", got)
	}

	refresh := table0RefreshFlows([]*openflow15.FlowMod{
		foreignTable0,
		ownedTable1,
		ownedTable0,
		secondOwnedTable0,
	})
	if len(refresh) != 2 {
		t.Fatalf("len(table0RefreshFlows) = %d, want 2", len(refresh))
	}

	assertTable0RefreshPair(t, ownedTable0, refresh[0], refresh[1])
}

func TestTable0RefreshBundleSubmitsStrictDeleteThenAdd(t *testing.T) {
	t.Parallel()

	for _, withGroup := range []bool{false, true} {
		name := "flows only"
		if withGroup {
			name = "strict delete before group update"
		}

		t.Run(
			name,
			func(t *testing.T) {
				t.Parallel()

				ctx := t.Context()
				ownedTable0 := newOwnedTable0Flow(t, mwanFlowCookie|2, 300, 1, 0x88b6, 2)
				refresh := table0RefreshFlows([]*openflow15.FlowMod{ownedTable0})
				if len(refresh) != 2 {
					t.Fatalf("len(table0RefreshFlows) = %d, want 2", len(refresh))
				}

				var groups []*openflow15.GroupMod
				xids := []uint32{refresh[0].Xid, refresh[1].Xid}
				if withGroup {
					group := openflow15.NewGroupMod()
					group.GroupId = groupNamespace | 7
					groups = []*openflow15.GroupMod{group}
					xids = []uint32{refresh[0].Xid, group.Xid, refresh[1].Xid}
				}

				stagedCh := make(chan []*openflow15.FlowMod, 1)
				conn := scriptedOpenFlow(
					t,
					func(peer net.Conn) error {
						stagedFlows, err := acceptRefreshBundle(ctx, peer, xids)
						if err != nil {
							return err
						}

						stagedCh <- stagedFlows

						return nil
					},
				)

				if err := replaceEntries(ctx, conn, refresh, groups, nil); err != nil {
					t.Fatalf("replaceEntries error = %v", err)
				}

				stagedFlows := <-stagedCh
				if len(stagedFlows) != 2 {
					t.Fatalf("staged FlowMod count = %d, want 2", len(stagedFlows))
				}

				assertTable0RefreshPair(t, ownedTable0, stagedFlows[0], stagedFlows[1])
			},
		)
	}
}

func newOwnedTable0Flow(
	t *testing.T,
	cookie uint64,
	priority uint16,
	inPort uint32,
	ethType uint16,
	outPort uint32,
) *openflow15.FlowMod {
	t.Helper()

	flow := openflow15.NewFlowMod()
	flow.TableId = 0
	flow.Cookie = cookie
	flow.Priority = priority
	flow.Match.AddField(*openflow15.NewInPortField(inPort))
	flow.Match.AddField(*openflow15.NewEthTypeField(ethType))

	apply := openflow15.NewInstrApplyActions()
	if err := apply.AddAction(openflow15.NewActionOutput(outPort), false); err != nil {
		t.Fatalf("add output action: %v", err)
	}

	flow.AddInstruction(apply)

	return flow
}

func assertTable0RefreshPair(
	t *testing.T,
	want *openflow15.FlowMod,
	remove *openflow15.FlowMod,
	add *openflow15.FlowMod,
) {
	t.Helper()

	if remove.Xid == add.Xid {
		t.Fatalf("refresh FlowMods shared Xid %d, want distinct Xids", remove.Xid)
	}

	if remove.TableId != 0 || remove.Command != openflow15.FC_DELETE_STRICT ||
		remove.Cookie != want.Cookie || remove.CookieMask != ^uint64(0) ||
		remove.Priority != want.Priority ||
		remove.OutPort != openflow15.P_ANY || remove.OutGroup != openflow15.OFPG_ANY ||
		len(remove.Instructions) != 0 {
		t.Fatalf("unexpected delete FlowMod: %+v", remove)
	}

	if add.TableId != 0 || add.Command != openflow15.FC_ADD ||
		add.Cookie != want.Cookie || add.CookieMask != 0 ||
		add.Priority != want.Priority || add.Flags != want.Flags {
		t.Fatalf("unexpected add FlowMod: %+v", add)
	}

	assertMatchBytesEqual(t, "delete", want.Match, remove.Match)
	assertMatchBytesEqual(t, "add", want.Match, add.Match)
	assertInstructionsEqual(t, want.Instructions, add.Instructions)
}

func assertMatchBytesEqual(t *testing.T, label string, want, got openflow15.Match) {
	t.Helper()

	wantWire, err := want.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal expected match: %v", err)
	}

	gotWire, err := got.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal %s match: %v", label, err)
	}

	if !bytes.Equal(gotWire, wantWire) {
		t.Fatalf("%s match bytes = %x, want %x", label, gotWire, wantWire)
	}
}

func assertInstructionsEqual(t *testing.T, want, got []openflow15.Instruction) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("instruction count = %d, want %d", len(got), len(want))
	}

	for index := range want {
		wantWire, err := want[index].MarshalBinary()
		if err != nil {
			t.Fatalf("marshal expected instruction %d: %v", index, err)
		}

		gotWire, err := got[index].MarshalBinary()
		if err != nil {
			t.Fatalf("marshal actual instruction %d: %v", index, err)
		}

		if !bytes.Equal(gotWire, wantWire) {
			t.Fatalf("instruction %d bytes = %x, want %x", index, gotWire, wantWire)
		}
	}
}

func acceptRefreshBundle(
	ctx context.Context,
	peer net.Conn,
	xids []uint32,
) ([]*openflow15.FlowMod, error) {
	openRequest, err := readBundleControl(ctx, peer, openflow15.BCT_OPEN_REQUEST)
	if err != nil {
		return nil, err
	}

	if err := replyBundleControl(ctx, peer, openRequest, openflow15.BCT_OPEN_REPLY); err != nil {
		return nil, err
	}

	stagedFlows, err := readRefreshBundleEntries(ctx, peer, xids)
	if err != nil {
		return nil, err
	}

	if err := finishAcceptedBundle(ctx, peer); err != nil {
		return nil, err
	}

	return stagedFlows, nil
}

func readRefreshBundleEntries(
	ctx context.Context,
	peer net.Conn,
	xids []uint32,
) ([]*openflow15.FlowMod, error) {
	var stagedFlows []*openflow15.FlowMod

	for _, xid := range xids {
		header, frame, err := readOpenFlow(ctx, peer)
		if err != nil {
			return nil, err
		}

		if header.Type != openflow15.Type_BundleAddMessage || header.Xid != xid ||
			len(frame) < bundleOverhead+flowHeaderLength ||
			binary.BigEndian.Uint32(frame[flowHeaderLength:]) != bundleID ||
			binary.BigEndian.Uint16(frame[bundleOverhead-2:]) != bundleFlags ||
			binary.BigEndian.Uint32(frame[bundleOverhead+4:]) != xid {
			return nil, fmt.Errorf(
				"%w: staged entry for transaction %d, got %x",
				errTestOpenFlow,
				xid,
				frame,
			)
		}

		inner := frame[bundleOverhead:]
		if inner[1] != openflow15.Type_FlowMod {
			continue
		}

		flow := new(openflow15.FlowMod)
		if err := flow.UnmarshalBinary(inner); err != nil {
			return nil, err
		}

		stagedFlows = append(stagedFlows, flow)
	}

	return stagedFlows, nil
}

func finishAcceptedBundle(ctx context.Context, peer net.Conn) error {
	barrier, _, err := readOpenFlow(ctx, peer)
	if err != nil {
		return err
	}

	if barrier.Type != openflow15.Type_BarrierRequest {
		return fmt.Errorf("%w: expected barrier, got %d", errTestOpenFlow, barrier.Type)
	}

	barrierReply := openflow15.NewBarrierReply()
	barrierReply.Xid = barrier.Xid
	if err := sendOpenFlow(ctx, peer, barrierReply); err != nil {
		return err
	}

	closeRequest, err := readBundleControl(ctx, peer, openflow15.BCT_CLOSE_REQUEST)
	if err != nil {
		return err
	}

	if err := replyBundleControl(ctx, peer, closeRequest, openflow15.BCT_CLOSE_REPLY); err != nil {
		return err
	}

	commitRequest, err := readBundleControl(ctx, peer, openflow15.BCT_COMMIT_REQUEST)
	if err != nil {
		return err
	}

	return replyBundleControl(ctx, peer, commitRequest, openflow15.BCT_COMMIT_REPLY)
}
