package ovs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/notify"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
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

func testOVSEnv(logger *slog.Logger, store *wanstate.Store, interval time.Duration) *ifmgr.Env {
	return &ifmgr.Env{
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

func TestReconcileUsesCurrentLoaderResult(t *testing.T) {
	calls := 0
	loader := Loader(func() (ovsconfig.Config, error) {
		calls++
		bridge := "br-first"
		if calls > 1 {
			bridge = "br-second"
		}

		return ovsconfig.Config{
			Socket:             "",
			TimeoutMillis:      0,
			StatusPollMillis:   50,
			PortRetryMaxMillis: 300000,
			Bridge:             bridge,
			DatapathType:       "",
			Offload:            "",
			Ports:              nil,
			OpenFlow:           nil,
		}, nil
	})

	if !loader.EqualSettings(
		Loader(func() (ovsconfig.Config, error) {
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
		}),
	) {
		t.Fatal("EqualSettings returned false for another Loader")
	}

	if loader.EqualSettings(otherModuleConfig{}) {
		t.Fatal("EqualSettings returned true for another ModuleConfig type")
	}

	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	var received []ovsconfig.Config
	mod.setup = func(
		_ context.Context,
		settings ovsconfig.Config,
		_ map[string]wanstate.MemberHealth,
		_ bool,
		_ slowAlert,
	) error {
		received = append(received, settings)

		return nil
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.Init(t.Context(), testOVSEnv(logger, nil, time.Minute)); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatal(err)
	}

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

	if err := runSetupSteps(t.Context(), "br-new", true, false, driver); err != nil {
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

	err := runSetupSteps(t.Context(), "br-existing", true, false, driver)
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

	if _, isBackoff := errors.AsType[*portBackoffError](err); isBackoff {
		t.Fatal("preflight failure returned portBackoffError without changing ports")
	}
}

type simulatedOVSHarness struct {
	livePorts      []ovsconfig.Port
	reconcileErr   error
	installErr     error
	restoreErr     error
	onReconcile    func(slowAlert) error
	onRestore      func(slowAlert) error
	reconcileCalls int
	installCalls   int
	restoreCalls   int
	lastHealth     map[string]wanstate.MemberHealth
	lastSkipPorts  bool
	lastInstallCfg ovsconfig.Config
}

func (h *simulatedOVSHarness) setup(
	ctx context.Context,
	settings ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	skipPorts bool,
	alert slowAlert,
) error {
	h.lastSkipPorts = skipPorts
	driver := setupDriver{
		snapshot: func() (*portSnapshot, error) {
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
				ports:   prior,
				changed: portsDiffer(prior, settings.Ports),
			}, nil
		},
		preflight: func(*portSnapshot) error {
			return nil
		},
		reconcile: func() error {
			h.reconcileCalls++
			h.livePorts = cloneOVSPorts(settings.Ports)
			if h.onReconcile != nil {
				return h.onReconcile(alert)
			}

			return h.reconcileErr
		},
		install: func() error {
			h.installCalls++
			h.lastHealth = health
			h.lastInstallCfg = cloneOVSConfig(settings)

			return h.installErr
		},
		restore: func(snapshot *portSnapshot) error {
			h.restoreCalls++
			if h.onRestore != nil {
				if err := h.onRestore(alert); err != nil {
					return err
				}
			}

			if h.restoreErr != nil {
				return h.restoreErr
			}

			if snapshot.createdBridge {
				h.livePorts = nil

				return nil
			}

			h.livePorts = cloneOVSPorts(snapshot.ports)

			return nil
		},
	}

	return runSetupSteps(ctx, settings.Bridge, settings.OpenFlow != nil, skipPorts, driver)
}

func TestReconcilePortRollbackExponentialBackoffAndHealthRuleUpdates(t *testing.T) {
	initialMTU := 1600
	current := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-backoff",
		DatapathType:       "netdev",
		Offload:            "",
		Ports: []ovsconfig.Port{
			{
				Name:          "p0",
				Type:          "internal",
				OFPortRequest: nil,
				MTU:           &initialMTU,
				Options:       nil,
			},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Mappings:            nil,
			Socket:              "/run/openvswitch/br-backoff.mgmt",
			Flows:               nil,
			Groups:              nil,
		},
	}

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return current, nil }))
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk
	mod.listen = func(_ monitorTarget, ctx context.Context, connected func()) error {
		connected()
		<-ctx.Done()

		return ctx.Err()
	}

	harness := new(simulatedOVSHarness)
	mod.setup = harness.setup

	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthHealthy}})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.Init(t.Context(), testOVSEnv(logger, store, 10*time.Second)); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = mod.Shutdown(context.Background(), logger)
	})

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("initial reconcile error = %v", err)
	}

	if harness.reconcileCalls != 1 || *harness.livePorts[0].MTU != 1600 {
		t.Fatalf(
			"initial state = (reconciles=%d mtu=%d)",
			harness.reconcileCalls,
			*harness.livePorts[0].MTU,
		)
	}

	// Try #1 at t=0: pending MTU change times out in the rule step and rolls back.
	nextMTU := 1500
	current.Ports[0].MTU = &nextMTU
	harness.installErr = context.DeadlineExceeded
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 1 error = %v, want %v", err, context.DeadlineExceeded)
	}

	if harness.reconcileCalls != 2 || harness.restoreCalls != 1 ||
		*harness.livePorts[0].MTU != 1600 {
		t.Fatalf(
			"after try 1: reconciles=%d restores=%d liveMTU=%d, want 2/1/1600",
			harness.reconcileCalls,
			harness.restoreCalls,
			*harness.livePorts[0].MTU,
		)
	}

	// During the 10s wait, a health change still updates OpenFlow rules without touching ports.
	clk.Advance(5 * time.Second)
	store.SetHealth(map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthUnhealthy}})
	harness.installErr = nil
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reconcile during wait error = %v, want %v", err, context.DeadlineExceeded)
	}

	if harness.reconcileCalls != 2 || !harness.lastSkipPorts ||
		harness.lastHealth["wan-a"].Verdict != wanstate.HealthUnhealthy ||
		*harness.lastInstallCfg.Ports[0].MTU != 1600 {
		t.Fatalf(
			"during wait: reconciles=%d skipPorts=%t verdict=%s activeMTU=%d",
			harness.reconcileCalls,
			harness.lastSkipPorts,
			harness.lastHealth["wan-a"].Verdict,
			*harness.lastInstallCfg.Ports[0].MTU,
		)
	}

	// Try #2 happens only once the 10s wait has passed, then doubles wait to 20s.
	clk.Advance(4 * time.Second)
	harness.installErr = context.DeadlineExceeded
	_ = mod.Reconcile(t.Context(), logger)
	if harness.reconcileCalls != 2 {
		t.Fatalf("port change retried early at 9s: reconciles=%d, want 2", harness.reconcileCalls)
	}

	clk.Advance(1 * time.Second)
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 2 error = %v, want %v", err, context.DeadlineExceeded)
	}

	if harness.reconcileCalls != 3 || harness.restoreCalls != 2 {
		t.Fatalf(
			"after try 2: reconciles=%d restores=%d, want 3/2",
			harness.reconcileCalls,
			harness.restoreCalls,
		)
	}

	// Wait doubled to 20s: at +19s still waiting; at +20s try #3 runs and caps wait at 35s.
	clk.Advance(19 * time.Second)
	_ = mod.Reconcile(t.Context(), logger)
	if harness.reconcileCalls != 3 {
		t.Fatalf(
			"port change retried early during 20s wait: reconciles=%d, want 3",
			harness.reconcileCalls,
		)
	}

	clk.Advance(1 * time.Second)
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 3 error = %v, want %v", err, context.DeadlineExceeded)
	}

	if harness.reconcileCalls != 4 || harness.restoreCalls != 3 {
		t.Fatalf(
			"after try 3: reconciles=%d restores=%d, want 4/3",
			harness.reconcileCalls,
			harness.restoreCalls,
		)
	}

	// Wait capped at 35s: at +34s still waiting; at +35s try #4 succeeds and resets wait.
	clk.Advance(34 * time.Second)
	harness.installErr = nil
	_ = mod.Reconcile(t.Context(), logger)
	if harness.reconcileCalls != 4 {
		t.Fatalf(
			"port change retried early during 35s cap wait: reconciles=%d, want 4",
			harness.reconcileCalls,
		)
	}

	clk.Advance(1 * time.Second)
	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("try 4 recovery error = %v", err)
	}

	if harness.reconcileCalls != 5 || *harness.livePorts[0].MTU != 1500 {
		t.Fatalf(
			"after recovery: reconciles=%d liveMTU=%d, want 5/1500",
			harness.reconcileCalls,
			*harness.livePorts[0].MTU,
		)
	}

	// After reset, a new failure starts at 10s again, and a config change resets it immediately.
	resetMTU := 1600
	current.Ports[0].MTU = &resetMTU
	harness.installErr = context.DeadlineExceeded
	_ = mod.Reconcile(t.Context(), logger)
	clk.Advance(5 * time.Second)
	current.Ports[0].Options = []ovsconfig.Option{{Name: "n_rxq", Value: "2"}}
	harness.installErr = nil
	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("config change during backoff error = %v", err)
	}

	if harness.reconcileCalls != 7 || *harness.livePorts[0].MTU != 1600 {
		t.Fatalf(
			"after config change reset: reconciles=%d liveMTU=%d, want 7/1600",
			harness.reconcileCalls,
			*harness.livePorts[0].MTU,
		)
	}
}

func TestReconcileSkipsRepeatedPortChangeAfterRollback(t *testing.T) {
	initialMTU := 1600
	current := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		Bridge:             "br-rb",
		DatapathType:       "netdev",
		Offload:            "",
		Ports: []ovsconfig.Port{
			{
				Name:          "p0",
				Type:          "internal",
				OFPortRequest: nil,
				MTU:           &initialMTU,
				Options:       nil,
			},
		},
		OpenFlow: nil,
	}

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return current, nil }))
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk

	harness := new(simulatedOVSHarness)
	mod.setup = func(
		ctx context.Context,
		settings ovsconfig.Config,
		health map[string]wanstate.MemberHealth,
		skipPorts bool,
		alert slowAlert,
	) error {
		withRules := settings
		withRules.OpenFlow = &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Mappings:            nil,
			Socket:              "/run/openvswitch/br-rb.mgmt",
			Flows:               nil,
			Groups:              nil,
		}

		return harness.setup(ctx, withRules, health, skipPorts, alert)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.Init(t.Context(), testOVSEnv(logger, nil, 10*time.Second)); err != nil {
		t.Fatal(err)
	}

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("initial reconcile error = %v", err)
	}

	// An OVS rejection after a port change rolls ports back and stays suppressed even after time passes.
	rejectedMTU := 1500
	current.Ports[0].MTU = &rejectedMTU
	harness.installErr = &openFlowRejectionError{xid: 9, kind: 2, code: 6}
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("OVS rejection reconcile error = %v, want %v", err, errOpenFlowRejected)
	}

	if harness.reconcileCalls != 2 || harness.restoreCalls != 1 ||
		*harness.livePorts[0].MTU != 1600 {
		t.Fatalf(
			"after OVS rejection: reconciles=%d restores=%d liveMTU=%d, want 2/1/1600",
			harness.reconcileCalls,
			harness.restoreCalls,
			*harness.livePorts[0].MTU,
		)
	}

	clk.Advance(time.Hour)
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("repeated rejected reconcile error = %v, want %v", err, errOpenFlowRejected)
	}

	if harness.reconcileCalls != 2 {
		t.Fatalf("OVS rejection retried after 1h: reconciles=%d, want 2", harness.reconcileCalls)
	}

	// Changing the config clears the suppression and applies the update.
	current.Ports[0].Options = []ovsconfig.Option{{Name: "n_rxq", Value: "2"}}
	harness.installErr = nil
	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("recovery reconcile error = %v", err)
	}

	if harness.reconcileCalls != 3 || *harness.livePorts[0].MTU != 1500 {
		t.Fatalf(
			"after config fix: reconciles=%d liveMTU=%d, want 3/1500",
			harness.reconcileCalls,
			*harness.livePorts[0].MTU,
		)
	}

	// A failed rollback during an OVS rejection must not suppress retries.
	failedRollbackMTU := 1600
	current.Ports[0].MTU = &failedRollbackMTU
	harness.installErr = &openFlowRejectionError{xid: 10, kind: 2, code: 6}
	harness.restoreErr = errors.New("OVSDB rollback write failed")
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, harness.restoreErr) {
		t.Fatalf("failed rollback reconcile error = %v, want %v", err, harness.restoreErr)
	}

	harness.restoreErr = nil
	harness.installErr = nil
	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("retry after failed rollback error = %v", err)
	}

	if harness.reconcileCalls != 5 {
		t.Fatalf("reconcile calls after failed rollback retry = %d, want 5", harness.reconcileCalls)
	}
}

func TestNewBridgeRollbackRemovesBridgeAndAppliesBackoff(t *testing.T) {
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

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return current, nil }))
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk
	mod.listen = func(
		_ monitorTarget,
		ctx context.Context,
		connected func(),
	) error {
		connected()
		<-ctx.Done()

		return ctx.Err()
	}

	harness := new(simulatedOVSHarness)
	mod.setup = harness.setup

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := mod.Init(t.Context(), testOVSEnv(logger, nil, 10*time.Second)); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	// Timeout on initial bridge creation removes the created bridge and backs off.
	harness.installErr = context.DeadlineExceeded
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 1 error = %v, want DeadlineExceeded", err)
	}

	if harness.reconcileCalls != 1 || harness.restoreCalls != 1 || len(harness.livePorts) != 0 {
		t.Fatalf(
			"after try 1: reconciles=%d restores=%d livePorts=%d, want 1/1/0",
			harness.reconcileCalls,
			harness.restoreCalls,
			len(harness.livePorts),
		)
	}

	// During the 10s wait, do not call install against the absent bridge.
	clk.Advance(5 * time.Second)
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("during wait error = %v, want DeadlineExceeded", err)
	}

	if harness.reconcileCalls != 1 || harness.installCalls != 1 {
		t.Fatalf(
			"during wait: reconciles=%d installs=%d, want 1/1",
			harness.reconcileCalls,
			harness.installCalls,
		)
	}

	// At 10s, try 2 runs and doubles the wait to 20s.
	clk.Advance(5 * time.Second)
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 2 error = %v, want DeadlineExceeded", err)
	}

	if harness.reconcileCalls != 2 || harness.restoreCalls != 2 {
		t.Fatalf(
			"after try 2: reconciles=%d restores=%d, want 2/2",
			harness.reconcileCalls,
			harness.restoreCalls,
		)
	}

	clk.Advance(19 * time.Second)
	_ = mod.Reconcile(t.Context(), logger)
	if harness.reconcileCalls != 2 {
		t.Fatalf("retried before doubled wait: reconciles=%d, want 2", harness.reconcileCalls)
	}

	// An OVS rejection on new bridge creation removes the bridge and suppresses retries until config changes.
	clk.Advance(1 * time.Second)
	harness.installErr = &openFlowRejectionError{xid: 1, kind: 2, code: 6}
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("OVS rejection error = %v, want errOpenFlowRejected", err)
	}

	if harness.reconcileCalls != 3 || harness.restoreCalls != 3 || len(harness.livePorts) != 0 {
		t.Fatalf(
			"after OVS rejection: reconciles=%d restores=%d livePorts=%d, want 3/3/0",
			harness.reconcileCalls,
			harness.restoreCalls,
			len(harness.livePorts),
		)
	}

	clk.Advance(time.Hour)
	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("suppressed rejection error = %v, want errOpenFlowRejected", err)
	}

	if harness.reconcileCalls != 3 {
		t.Fatalf("retried suppressed OVS rejection: reconciles=%d, want 3", harness.reconcileCalls)
	}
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
	mod.listen = func(_ monitorTarget, ctx context.Context, connected func()) error {
		connected()
		<-ctx.Done()

		return ctx.Err()
	}
}

type backoffReadinessFixture struct {
	mod      *module
	harness  *simulatedOVSHarness
	clk      *fakeClock
	store    *wanstate.Store
	recorder *ovsAlertRecorder
	current  *ovsconfig.Config
	logger   *slog.Logger
}

func newBackoffReadinessFixture(t *testing.T) backoffReadinessFixture {
	t.Helper()

	current := &ovsconfig.Config{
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
	}

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return *current, nil }))
	if err != nil {
		t.Fatal(err)
	}

	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	mod.clock = clk
	stubConnectedMonitor(mod)

	harness := new(simulatedOVSHarness)
	mod.setup = harness.setup

	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthHealthy}})
	recorder := new(ovsAlertRecorder)
	requests := make(chan string, 8)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, store, 10*time.Second)
	env.Alerts = ifmgr.WrapNotifier(recorder)
	env.RequestReconcile = func(reason string) { requests <- reason }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("initial reconcile error = %v", err)
	}

	<-requests
	if err := mod.Reconcile(t.Context(), logger); err != nil {
		t.Fatalf("post-connect reconcile error = %v", err)
	}

	if _, ready := mod.OpenFlowApplied(); !ready {
		t.Fatal("initial OpenFlowApplied() = false, want true")
	}

	return backoffReadinessFixture{
		mod:      mod,
		harness:  harness,
		clk:      clk,
		store:    store,
		recorder: recorder,
		current:  current,
		logger:   logger,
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

	if err := runSetupSteps(t.Context(), "br-existing", true, false, driver); err != nil {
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

func TestBackoffWaitRuleUpdateSuccessReportsOpenFlowApplied(t *testing.T) {
	f := newBackoffReadinessFixture(t)

	f.current.Ports[0].MTU = new(1500)
	f.harness.installErr = context.DeadlineExceeded
	if err := f.mod.Reconcile(t.Context(), f.logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 1 error = %v, want DeadlineExceeded", err)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	savedBackoffErr := f.recorder.LastError("ovs_reconcile", f.current.Bridge)
	if !f.recorder.Active("ovs_reconcile", f.current.Bridge) ||
		!errors.Is(savedBackoffErr, context.DeadlineExceeded) {
		t.Fatalf(
			"try 1 alert active=%t err=%v",
			f.recorder.Active("ovs_reconcile", f.current.Bridge),
			savedBackoffErr,
		)
	}

	if _, ready := f.mod.OpenFlowApplied(); ready {
		t.Fatal("OpenFlowApplied() = true immediately after failed try 1, want false")
	}

	f.clk.Advance(5 * time.Second)
	f.store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthUnhealthy},
		"wan-b": {Verdict: wanstate.HealthHealthy},
	})
	f.harness.installErr = nil
	waitErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(waitErr, context.DeadlineExceeded) {
		t.Fatalf("wait reconcile error = %v, want DeadlineExceeded", waitErr)
	}

	var impact interface {
		ForwardingFailureImpact() forwardingready.State
	}
	if !errors.As(waitErr, &impact) ||
		impact.ForwardingFailureImpact() != (forwardingready.State{IPv4: false, IPv6: false}) {
		t.Fatalf("wait reconcile forwarding impact missing or non-zero: %v", waitErr)
	}

	appliedHealth, ready := f.mod.OpenFlowApplied()
	if !ready || appliedHealth["wan-a"].Verdict != wanstate.HealthUnhealthy ||
		appliedHealth["wan-b"].Verdict != wanstate.HealthHealthy {
		t.Fatalf(
			"OpenFlowApplied() = (%+v, %t), want updated health and true",
			appliedHealth,
			ready,
		)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active("ovs_reconcile", f.current.Bridge) ||
		!errors.Is(f.recorder.LastError("ovs_reconcile", f.current.Bridge), savedBackoffErr) {
		t.Fatalf(
			"alert during wait active=%t err=%v, want active with %v",
			f.recorder.Active("ovs_reconcile", f.current.Bridge),
			f.recorder.LastError("ovs_reconcile", f.current.Bridge),
			savedBackoffErr,
		)
	}
}

func TestBackoffWaitRuleUpdateFailureClearsOpenFlowApplied(t *testing.T) {
	f := newBackoffReadinessFixture(t)

	f.current.Ports[0].MTU = new(1500)
	f.harness.installErr = context.DeadlineExceeded
	if err := f.mod.Reconcile(t.Context(), f.logger); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("try 1 error = %v, want DeadlineExceeded", err)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	savedBackoffErr := f.recorder.LastError("ovs_reconcile", f.current.Bridge)

	f.clk.Advance(2 * time.Second)
	f.harness.installErr = nil
	_ = f.mod.Reconcile(t.Context(), f.logger)
	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after working wait update, want true")
	}

	f.clk.Advance(3 * time.Second)
	ruleFailure := errors.New("bundle write failed")
	f.harness.installErr = ruleFailure
	waitErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(waitErr, context.DeadlineExceeded) || !errors.Is(waitErr, ruleFailure) {
		t.Fatalf("failed wait reconcile error = %v, want backoff + rule failure", waitErr)
	}

	var impact interface {
		ForwardingFailureImpact() forwardingready.State
	}
	if errors.As(waitErr, &impact) &&
		impact.ForwardingFailureImpact() == (forwardingready.State{IPv4: false, IPv6: false}) {
		t.Fatalf("failed wait reconcile unexpectedly reported zero forwarding impact: %v", waitErr)
	}

	if _, ready := f.mod.OpenFlowApplied(); ready {
		t.Fatal("OpenFlowApplied() = true after failed wait rule update, want false")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active("ovs_reconcile", f.current.Bridge) ||
		f.recorder.LastError("ovs_reconcile", f.current.Bridge) != savedBackoffErr {
		t.Fatalf(
			"alert after failed wait update active=%t err=%v, want active with %v",
			f.recorder.Active("ovs_reconcile", f.current.Bridge),
			f.recorder.LastError("ovs_reconcile", f.current.Bridge),
			savedBackoffErr,
		)
	}
}

func TestRolledBackOVSRejectionStaysNotAppliedUntilConfigChanges(t *testing.T) {
	f := newBackoffReadinessFixture(t)

	f.current.Ports[0].MTU = new(1500)
	f.harness.installErr = &openFlowRejectionError{xid: 1, kind: 2, code: 6}
	if err := f.mod.Reconcile(t.Context(), f.logger); !errors.Is(err, errOpenFlowRejected) {
		t.Fatalf("rejection reconcile error = %v, want errOpenFlowRejected", err)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if _, ready := f.mod.OpenFlowApplied(); ready {
		t.Fatal("OpenFlowApplied() = true after OVS rejection, want false")
	}

	if !f.recorder.Active("ovs_reconcile", f.current.Bridge) {
		t.Fatal("ovs_reconcile alert inactive after OVS rejection")
	}

	f.clk.Advance(time.Hour)
	f.harness.installErr = nil
	cachedErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(cachedErr, errOpenFlowRejected) {
		t.Fatalf("cached rejection reconcile error = %v, want errOpenFlowRejected", cachedErr)
	}

	var impact interface {
		ForwardingFailureImpact() forwardingready.State
	}
	if errors.As(cachedErr, &impact) &&
		impact.ForwardingFailureImpact() == (forwardingready.State{IPv4: false, IPv6: false}) {
		t.Fatalf("rolledBack reconcile unexpectedly reported zero forwarding impact: %v", cachedErr)
	}

	if _, ready := f.mod.OpenFlowApplied(); ready {
		t.Fatal("OpenFlowApplied() = true while rolledBack config is unchanged, want false")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active("ovs_reconcile", f.current.Bridge) {
		t.Fatal("ovs_reconcile alert resolved while rolledBack config is unchanged")
	}

	f.current.Ports[0].MTU = new(1600)
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("recovery reconcile after config change error = %v", err)
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after config change recovery, want true")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if f.recorder.Active("ovs_reconcile", f.current.Bridge) {
		t.Fatal("ovs_reconcile alert remained active after recovery")
	}
}

func TestReconcileSlowPortApplyRaisesAlertOnlyAndSucceeds(t *testing.T) {
	f := newBackoffReadinessFixture(t)

	slowTick := make(chan time.Time, 1)
	slowArmed := make(chan struct{}, 1)
	slowFired := make(chan struct{}, 1)
	releaseReconcile := make(chan struct{})

	f.mod.after = func(time.Duration) <-chan time.Time {
		slowArmed <- struct{}{}

		return slowTick
	}
	f.harness.onReconcile = func(alert slowAlert) error {
		slow := alert.start(time.Duration(f.current.TimeoutMillis) * time.Millisecond)
		<-slow
		alert.onSlow()
		slowFired <- struct{}{}
		<-releaseReconcile

		return nil
	}

	f.current.Ports[0].MTU = new(1500)
	done := make(chan error, 1)
	go func() {
		done <- f.mod.Reconcile(t.Context(), f.logger)
	}()

	<-slowArmed
	f.clk.Advance(6 * time.Second)
	slowTick <- f.clk.Now()
	<-slowFired

	select {
	case err := <-done:
		t.Fatalf("slow port apply aborted with %v, want continued wait", err)
	default:
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false during slow port apply, want true")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active(ovsSlowAlertKind, f.current.Bridge) {
		t.Fatal("ovs_slow alert inactive after startup-timeout-millis elapsed")
	}

	if f.recorder.Active("ovs_reconcile", f.current.Bridge) {
		t.Fatal("ovs_reconcile alert became active during slow port apply")
	}

	close(releaseReconcile)
	if err := <-done; err != nil {
		t.Fatalf("slow port apply reconcile error = %v, want nil", err)
	}

	if f.harness.restoreCalls != 0 || *f.harness.livePorts[0].MTU != 1500 {
		t.Fatalf(
			"after slow port apply: restores=%d liveMTU=%d, want 0/1500",
			f.harness.restoreCalls,
			*f.harness.livePorts[0].MTU,
		)
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after slow port apply succeeded, want true")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if f.recorder.Active(ovsSlowAlertKind, f.current.Bridge) {
		t.Fatal("ovs_slow alert remained active after slow port apply completed")
	}

	if f.recorder.Active("ovs_reconcile", f.current.Bridge) {
		t.Fatal("ovs_reconcile alert active after slow port apply succeeded")
	}
}

func TestReconcileSlowRollbackKeepsReadinessAndStartsBackoffAfterCompletion(t *testing.T) {
	f := newBackoffReadinessFixture(t)

	slowTick := make(chan time.Time, 1)
	slowArmed := make(chan struct{}, 1)
	slowFired := make(chan struct{}, 1)
	releaseRestore := make(chan struct{})

	f.mod.after = func(time.Duration) <-chan time.Time {
		slowArmed <- struct{}{}

		return slowTick
	}
	f.harness.onRestore = func(alert slowAlert) error {
		slow := alert.start(time.Duration(f.current.TimeoutMillis) * time.Millisecond)
		<-slow
		alert.onSlow()
		slowFired <- struct{}{}
		<-releaseRestore

		return nil
	}

	f.current.Ports[0].MTU = new(1500)
	f.harness.installErr = context.DeadlineExceeded
	done := make(chan error, 1)
	go func() {
		done <- f.mod.Reconcile(t.Context(), f.logger)
	}()

	<-slowArmed
	f.clk.Advance(6 * time.Second)
	slowTick <- f.clk.Now()
	<-slowFired

	select {
	case err := <-done:
		t.Fatalf("slow rollback aborted with %v, want continued wait", err)
	default:
	}

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false during slow rollback, want true")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active(ovsSlowAlertKind, f.current.Bridge) {
		t.Fatal("ovs_slow alert inactive during slow rollback")
	}

	// Rollback finishes at t=8s, so the 10s port-retry backoff must run until t=18s.
	f.clk.Advance(2 * time.Second)
	close(releaseRestore)
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow rollback reconcile error = %v, want DeadlineExceeded", err)
	}

	if f.harness.restoreCalls != 1 || *f.harness.livePorts[0].MTU != 1600 {
		t.Fatalf(
			"after slow rollback: restores=%d liveMTU=%d, want 1/1600",
			f.harness.restoreCalls,
			*f.harness.livePorts[0].MTU,
		)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if f.recorder.Active(ovsSlowAlertKind, f.current.Bridge) {
		t.Fatal("ovs_slow alert remained active after rollback completed")
	}

	if !f.recorder.Active("ovs_reconcile", f.current.Bridge) {
		t.Fatal("ovs_reconcile alert inactive after rollback")
	}

	reconcilesAfterRollback := f.harness.reconcileCalls
	f.harness.onRestore = nil
	f.harness.installErr = nil

	// At t=17s (9s after rollback completion), port retry must still be in backoff.
	f.clk.Advance(9 * time.Second)
	_ = f.mod.Reconcile(t.Context(), f.logger)
	if f.harness.reconcileCalls != reconcilesAfterRollback {
		t.Fatalf(
			"port retried 9s after rollback completion: reconciles=%d, want %d",
			f.harness.reconcileCalls,
			reconcilesAfterRollback,
		)
	}

	// At t=18s (10s after rollback completion), port retry runs and succeeds.
	f.clk.Advance(1 * time.Second)
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("port retry 10s after rollback completion error = %v", err)
	}

	if f.harness.reconcileCalls != reconcilesAfterRollback+1 ||
		*f.harness.livePorts[0].MTU != 1500 {
		t.Fatalf(
			"after retry: reconciles=%d liveMTU=%d, want %d/1500",
			f.harness.reconcileCalls,
			*f.harness.livePorts[0].MTU,
			reconcilesAfterRollback+1,
		)
	}
}

func TestReconcileRollsBackOnOVSReportedInterfaceRejection(t *testing.T) {
	f := newBackoffReadinessFixture(t)

	f.current.Ports[0].MTU = new(1500)
	f.harness.reconcileErr = fmt.Errorf(
		"interface %q: %w: invalid option",
		"p0",
		errInterfaceRejected,
	)
	if err := f.mod.Reconcile(t.Context(), f.logger); !errors.Is(err, errInterfaceRejected) {
		t.Fatalf("interface rejection reconcile error = %v, want errInterfaceRejected", err)
	}

	if f.harness.restoreCalls != 1 || *f.harness.livePorts[0].MTU != 1600 {
		t.Fatalf(
			"after interface rejection: restores=%d liveMTU=%d, want 1/1600",
			f.harness.restoreCalls,
			*f.harness.livePorts[0].MTU,
		)
	}

	reconciles := f.harness.reconcileCalls
	f.clk.Advance(time.Hour)
	f.harness.reconcileErr = nil
	if err := f.mod.Reconcile(t.Context(), f.logger); !errors.Is(err, errInterfaceRejected) {
		t.Fatalf("repeated rejected config error = %v, want errInterfaceRejected", err)
	}

	if f.harness.reconcileCalls != reconciles {
		t.Fatalf("OVS-reported interface rejection retried without config change")
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if !f.recorder.Active("ovs_reconcile", f.current.Bridge) {
		t.Fatal("ovs_reconcile alert inactive after interface rejection")
	}
}
