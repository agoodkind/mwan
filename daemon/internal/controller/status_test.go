package controller

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/dataplane"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// captureHandler records every slog.Record so tests can assert what
// notify.Manager emitted via the journald path.
type captureHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *captureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Clone())

	return nil
}

func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureHandler) snapshot() []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]slog.Record, len(h.records))
	copy(out, h.records)

	return out
}

// TestNotifierSuppressionRepeatAndRecovery checks notification suppression,
// repeat intervals, recovery severity, and alert state through notify.Notifier.
func TestNotifierSuppressionRepeatAndRecovery(t *testing.T) {
	h := &captureHandler{}
	log := slog.New(h)
	notifier := notify.FromConfig(
		notify.Config{RepeatEvery: time.Minute},
		log,
		nil,
	)
	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	notifier.Notify(
		t.Context(),
		notify.Event{
			Now:     now,
			Level:   slog.LevelWarn,
			Kind:    "kind",
			Key:     "key",
			Message: "broken",
			Fields:  []slog.Attr{slog.String("extra", "ctx")},
		},
	)
	if !notifier.Active("kind", "key") {
		t.Fatal("expected Active=true after Notify")
	}

	// Duplicate alert before RepeatEvery elapses must be suppressed.
	notifier.Notify(
		t.Context(),
		notify.Event{
			Now:     now.Add(30 * time.Second),
			Level:   slog.LevelWarn,
			Kind:    "kind",
			Key:     "key",
			Message: "still broken",
		},
	)
	if got := len(h.snapshot()); got != 1 {
		t.Fatalf("got %d records before repeat interval, want 1", got)
	}

	// Alert after RepeatEvery elapses must emit again.
	notifier.Notify(
		t.Context(),
		notify.Event{
			Now:     now.Add(time.Minute),
			Level:   slog.LevelWarn,
			Kind:    "kind",
			Key:     "key",
			Message: "still broken after repeat",
		},
	)
	if got := len(h.snapshot()); got != 2 {
		t.Fatalf("got %d records after repeat interval, want 2", got)
	}

	notifier.Resolve(t.Context(), "kind", "key", "fixed")
	if notifier.Active("kind", "key") {
		t.Fatal("expected Active=false after Resolve")
	}

	records := h.snapshot()
	if len(records) != 3 {
		t.Fatalf("got %d records, want 3", len(records))
	}

	if records[0].Level != slog.LevelWarn {
		t.Errorf("notify level=%v, want WARN", records[0].Level)
	}

	if records[2].Level != slog.LevelWarn {
		t.Errorf("resolve level=%v, want WARN (matches notify level)", records[2].Level)
	}

	if got := records[2].Message; got != "RECOVERED: fixed" {
		t.Errorf("resolve message=%q, want %q", got, "RECOVERED: fixed")
	}

	var sawExtra bool
	records[0].Attrs(func(a slog.Attr) bool {
		if a.Key == "extra" && a.Value.String() == "ctx" {
			sawExtra = true
		}

		return true
	})
	if !sawExtra {
		t.Error("expected attr extra=ctx to survive emit")
	}
}

func TestNullNotifierIsInactive(t *testing.T) {
	notifier := notify.NullNotifier{}
	notifier.Notify(
		t.Context(),
		notify.Event{
			Now:     time.Now(),
			Level:   slog.LevelWarn,
			Kind:    "kind",
			Key:     "key",
			Message: "msg",
		},
	)
	if notifier.Active("kind", "key") {
		t.Error("NullNotifier.Active should always return false")
	}
}

type fakePendingOVSModule struct {
	BaseModule
	pending      bool
	applyPending bool
	applied      bool
	reconcileErr error
}

func (m *fakePendingOVSModule) Init(_ context.Context, env *Env) error {
	m.InitBase(env, "module", m.Name())

	return nil
}

func (m *fakePendingOVSModule) Reconcile(_ context.Context, _ *slog.Logger) error {
	return m.reconcileErr
}

func (m *fakePendingOVSModule) OpenFlowApplied() (map[string]wanstate.MemberHealth, bool) {
	return nil, m.applied
}

func (m *fakePendingOVSModule) InitialApplyPending() bool {
	return m.pending
}

func (m *fakePendingOVSModule) ApplyPending() bool {
	return m.applyPending
}

func discardTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type fakePendingDataplane struct {
	mod      *fakePendingOVSModule
	starting bool
}

func (fakePendingDataplane) Name() string {
	return dataplane.NameOVS
}

func (fakePendingDataplane) ModuleNames(base []string) []string {
	return base
}

func (d fakePendingDataplane) EvaluateReadiness(
	input dataplane.ReadinessInput,
) dataplane.ReadinessResult {
	ready := d.mod.applied && !input.ModuleFailed.IPv4 && !input.ModuleFailed.IPv6
	var providers []dataplane.ProviderConnectionReadiness
	if d.starting && !ready {
		verdict := wanstate.PathVerdict{
			State:      wanstate.PathStarting,
			Dependency: "forwarding-probe",
			Reason:     "probe pending",
		}
		providers = []dataplane.ProviderConnectionReadiness{
			{
				ConnectionID: "isp-a",
				HasIPv4:      true,
				IPv4:         dataplane.ProviderFamilyReadiness{Ready: false, Verdict: verdict},
				HasIPv6:      true,
				IPv6:         dataplane.ProviderFamilyReadiness{Ready: false, Verdict: verdict},
			},
		}
	}

	return dataplane.ReadinessResult{
		Providers: providers,
		Aggregate: forwarding.State{IPv4: ready, IPv6: ready},
	}
}

func (fakePendingDataplane) PreservedForwarding(context.Context) (forwarding.State, error) {
	return forwarding.State{}, nil
}

func TestControllerOVSInitialApplyPendingKeepsUnknown(t *testing.T) {
	connections := []interfaceintent.Connection{
		{
			ID:    "isp-a",
			Name:  "wan0",
			Roles: interfaceintent.RoleProvider,
			IPv4:  &interfaceintent.IPv4{},
			IPv6:  &interfaceintent.IPv6{},
		},
	}
	store := wanstate.New()
	store.SetConnections(connections)
	store.SetFirewallProtection("isp-a", "ipv4", dataplane.FirewallReady)
	store.SetFirewallProtection("isp-a", "ipv6", dataplane.FirewallReady)

	ovsMod := &fakePendingOVSModule{
		BaseModule:   NewBaseModule("ovs"),
		pending:      true,
		applied:      false,
		reconcileErr: errors.New("OVS configuration apply in progress"),
	}
	var observed []forwarding.FamilyStatus
	var ctrl *Controller
	ctrl = &Controller{
		cfg: Config{
			Role:        roleWAN,
			Connections: connections,
			LiveState:   store,
			Dataplane:   fakePendingDataplane{mod: ovsMod},
			OnForwardingStatus: func(status forwarding.FamilyStatus) {
				// Calling ForwardingStatus inside the callback proves the lock
				// is released before OnForwardingStatus runs.
				if stored := ctrl.ForwardingStatus(); stored != status {
					t.Errorf("stored status = %+v, callback status = %+v", stored, status)
				}

				observed = append(observed, status)
			},
		},
		log:     discardTestLogger(),
		role:    roleWAN,
		modules: []Module{ovsMod},
		env:     &Env{},
		forwardingStatus: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
	}

	ctx := context.Background()
	ctrl.reconcileAll(ctx, ctrl.log)
	got := ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUnknown || got.IPv6 != forwarding.StatusUnknown {
		t.Fatalf("status while initial OVS apply pending = %+v, want unknown", got)
	}

	ovsMod.pending = false
	ovsMod.applied = true
	ovsMod.reconcileErr = nil
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUp || got.IPv6 != forwarding.StatusUp {
		t.Fatalf("status after initial OVS apply succeeded = %+v, want up", got)
	}

	ovsMod.applied = false
	ovsMod.reconcileErr = errors.New("OVS bridge missing")
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusDown || got.IPv6 != forwarding.StatusDown {
		t.Fatalf("status after OVS apply error = %+v, want down", got)
	}

	wantObserved := []forwarding.FamilyStatus{
		{IPv4: forwarding.StatusUnknown, IPv6: forwarding.StatusUnknown},
		{IPv4: forwarding.StatusUp, IPv6: forwarding.StatusUp},
		{IPv4: forwarding.StatusDown, IPv6: forwarding.StatusDown},
	}
	if !slices.Equal(observed, wantObserved) {
		t.Fatalf("OnForwardingStatus sequence = %+v, want %+v", observed, wantObserved)
	}
}

func TestControllerOVSApplyPendingKeepsUnknownOnlyDuringStartup(t *testing.T) {
	t.Parallel()

	connections := []interfaceintent.Connection{
		{
			ID:    "isp-a",
			Name:  "wan0",
			Roles: interfaceintent.RoleProvider,
			IPv4:  &interfaceintent.IPv4{},
			IPv6:  &interfaceintent.IPv6{},
		},
	}
	store := wanstate.New()
	store.SetConnections(connections)
	store.SetFirewallProtection("isp-a", "ipv4", dataplane.FirewallReady)
	store.SetFirewallProtection("isp-a", "ipv6", dataplane.FirewallReady)

	ovsMod := &fakePendingOVSModule{
		BaseModule:   NewBaseModule("ovs"),
		pending:      false,
		applyPending: true,
		applied:      false,
		reconcileErr: nil,
	}
	var observed []forwarding.FamilyStatus
	ctrl := &Controller{
		cfg: Config{
			Role:        roleWAN,
			Connections: connections,
			LiveState:   store,
			Dataplane:   fakePendingDataplane{mod: ovsMod},
			OnForwardingStatus: func(status forwarding.FamilyStatus) {
				observed = append(observed, status)
			},
		},
		log:     discardTestLogger(),
		role:    roleWAN,
		modules: []Module{ovsMod},
		env:     &Env{},
		forwardingStatus: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
	}

	ctx := t.Context()

	// Startup: InitialApplyPending is false, ApplyPending is true, current status
	// is StatusUnknown, and readiness is still false -> keep StatusUnknown.
	ctrl.reconcileAll(ctx, ctrl.log)
	got := ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUnknown || got.IPv6 != forwarding.StatusUnknown {
		t.Fatalf("status while startup OVS apply pending = %+v, want unknown", got)
	}

	// Worker completes and readiness becomes true -> transition to StatusUp.
	ovsMod.applyPending = false
	ovsMod.applied = true
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUp || got.IPv6 != forwarding.StatusUp {
		t.Fatalf("status after startup OVS apply succeeded = %+v, want up", got)
	}

	// Runtime: all ISPs fail while a new OVS worker apply is in flight ->
	// transition immediately from StatusUp to StatusDown.
	ovsMod.applied = false
	ovsMod.applyPending = true
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusDown || got.IPv6 != forwarding.StatusDown {
		t.Fatalf("status during runtime failure with apply pending = %+v, want down", got)
	}

	wantObserved := []forwarding.FamilyStatus{
		{IPv4: forwarding.StatusUnknown, IPv6: forwarding.StatusUnknown},
		{IPv4: forwarding.StatusUp, IPv6: forwarding.StatusUp},
		{IPv4: forwarding.StatusDown, IPv6: forwarding.StatusDown},
	}
	if !slices.Equal(observed, wantObserved) {
		t.Fatalf("OnForwardingStatus sequence = %+v, want %+v", observed, wantObserved)
	}
}

func TestControllerProviderStartingKeepsUnknownDuringStartup(t *testing.T) {
	t.Parallel()

	connections := []interfaceintent.Connection{
		{
			ID:    "isp-a",
			Name:  "wan0",
			Roles: interfaceintent.RoleProvider,
			IPv4:  &interfaceintent.IPv4{},
			IPv6:  &interfaceintent.IPv6{},
		},
	}
	store := wanstate.New()
	store.SetConnections(connections)
	store.SetFirewallProtection("isp-a", "ipv4", dataplane.FirewallReady)
	store.SetFirewallProtection("isp-a", "ipv6", dataplane.FirewallReady)

	ovsMod := &fakePendingOVSModule{
		BaseModule:   NewBaseModule("ovs"),
		pending:      false,
		applyPending: false,
		applied:      false,
		reconcileErr: nil,
	}
	dp := &fakePendingDataplane{mod: ovsMod, starting: true}
	ctrl := &Controller{
		cfg: Config{
			Role:        roleWAN,
			Connections: connections,
			LiveState:   store,
			Dataplane:   dp,
		},
		log:     discardTestLogger(),
		role:    roleWAN,
		modules: []Module{ovsMod},
		env:     &Env{},
		forwardingStatus: forwarding.FamilyStatus{
			IPv4: forwarding.StatusUnknown,
			IPv6: forwarding.StatusUnknown,
		},
	}

	ctx := t.Context()

	// Startup: initial guards are false while provider verdict is PathStarting.
	ctrl.reconcileAll(ctx, ctrl.log)
	got := ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUnknown || got.IPv6 != forwarding.StatusUnknown {
		t.Fatalf("status while provider PathStarting = %+v, want unknown", got)
	}

	// Probe finishes and provider becomes ready -> transition to StatusUp.
	dp.starting = false
	ovsMod.applied = true
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusUp || got.IPv6 != forwarding.StatusUp {
		t.Fatalf("status after provider ready = %+v, want up", got)
	}

	// Runtime: provider fails -> transition immediately to StatusDown even if starting were set.
	ovsMod.applied = false
	dp.starting = true
	ctrl.reconcileAll(ctx, ctrl.log)
	got = ctrl.ForwardingStatus()
	if got.IPv4 != forwarding.StatusDown || got.IPv6 != forwarding.StatusDown {
		t.Fatalf("status after runtime failure = %+v, want down", got)
	}
}

type readinessRoutes struct {
	fakeModule
	store   *wanstate.Store
	publish bool
}

func (routes *readinessRoutes) Reconcile(context.Context, *slog.Logger) error {
	if routes.publish {
		routes.store.SetRouting(
			1,
			map[string]wanstate.MemberRouting{"wan": {SelectionEnabled: true, V6Ready: true}},
		)
	}

	return nil
}

func TestLinuxReadinessRequiresCurrentRoutingGeneration(t *testing.T) {
	store := wanstate.New()
	connections := []interfaceintent.Connection{
		{ID: "wan", Roles: interfaceintent.RoleProvider, IPv6: new(interfaceintent.IPv6)},
	}

	store.SetConnections(connections)
	store.SetFirewallProtection("wan", "ipv6", "ready")
	routes := &readinessRoutes{fakeModule: fakeModule{name: wanRoutesModule}, store: store}
	ctrl := &Controller{
		role:    roleWAN,
		modules: []Module{routes},
		cfg: Config{
			LiveState:   store,
			Connections: connections,
			Dataplane:   kerneldp.New(),
		},
	}

	for _, publish := range []bool{true, false, true} {
		routes.publish = publish
		ctrl.reconcileAll(t.Context(), slog.New(slog.DiscardHandler))
		if got := ctrl.ForwardingStatus().State(); got.IPv6 != publish || got.IPv4 {
			t.Fatalf("routing published %t, forwarding state %+v", publish, got)
		}

		if got := store.Snapshot().Connections["wan"].IPv6.Readiness; got != readinessVerdict(
			publish,
		) {
			t.Fatalf("routing published %t, provider readiness %s", publish, got)
		}
	}
}

func TestModulesForRoleWAN(t *testing.T) {
	t.Parallel()

	got, err := modulesForRole("wan")
	if err != nil {
		t.Fatalf("modulesForRole(\"wan\") returned err: %v", err)
	}

	want := []string{
		"links",
		"autoconfiguration",
		"addresses",
		"resolver",
		"firewall",
		"bgp_sessions",
	}
	if len(got) != len(want) {
		t.Fatalf("wan role module count = %d, want %d (got=%v)", len(got), len(want), got)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("wan[%d] = %q, want %q (got=%v)", i, got[i], want[i], got)
		}
	}

	known := KnownRoles()
	if !reflect.DeepEqual(known, []string{"wan"}) {
		t.Fatalf("KnownRoles = %v, want [wan]", known)
	}
}

func TestModulesForRoleExported(t *testing.T) {
	t.Parallel()

	got, err := ModulesForRole("wan")
	if err != nil {
		t.Fatalf("ModulesForRole(\"wan\") returned err: %v", err)
	}

	want := []string{
		"links",
		"autoconfiguration",
		"addresses",
		"resolver",
		"firewall",
		"bgp_sessions",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ModulesForRole(\"wan\") = %v, want %v", got, want)
	}

	if _, err := ModulesForRole("bogus"); err == nil {
		t.Error("ModulesForRole(\"bogus\") returned nil err; unknown role should error")
	}
}

func TestKernelDataplaneModuleOrder(t *testing.T) {
	t.Parallel()

	base, err := ModulesForRole("wan")
	if err != nil {
		t.Fatal(err)
	}

	got := kerneldp.New().ModuleNames(base)
	want := []string{
		"links",
		"autoconfiguration",
		"addresses",
		"resolver",
		"firewall",
		"npt",
		"wan.routes",
		"bgp_sessions",
		"steering",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("kernel ModuleNames(\"wan\") = %v, want %v", got, want)
	}
}
