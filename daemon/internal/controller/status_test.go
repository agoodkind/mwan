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
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// captureHandler records every slog.Record so adapter tests can assert
// what the wrapped notify.Manager emitted via the journald path. The
// notify package owns the broader state-change tests under
// internal/notify/manager_test.go; this file covers only the
// AlertManager → notify.Notifier adapter surface (attr passthrough and
// signature preservation for module callers).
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

// TestAlertManager_NotifyResolveAdapter checks that the adapter forwards
// a Notify and a Resolve through to the wrapped Notifier and that both
// the alert_kind and alert_key attributes survive the attr passthrough
// conversion. The notify package separately tests the state machine, so
// this test only confirms the bridge.
func TestAlertManager_NotifyResolveAdapter(t *testing.T) {
	h := &captureHandler{}
	log := slog.New(h)
	a := NewAlertManager(log, AlertConfig{})
	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	a.Notify(now, slog.LevelWarn, "kind", "key", "broken", slog.String("extra", "ctx"))
	if !a.Active("kind", "key") {
		t.Fatal("expected Active=true after Notify")
	}

	a.Resolve(now.Add(time.Minute), "kind", "key", "fixed")
	if a.Active("kind", "key") {
		t.Fatal("expected Active=false after Resolve")
	}

	records := h.snapshot()
	if len(records) != 2 {
		t.Fatalf("got %d records, want 2", len(records))
	}

	if records[0].Level != slog.LevelWarn {
		t.Errorf("notify level=%v, want WARN", records[0].Level)
	}

	if records[1].Level != slog.LevelWarn {
		t.Errorf("resolve level=%v, want WARN (matches notify level)", records[1].Level)
	}

	if got := records[1].Message; got != "RECOVERED: fixed" {
		t.Errorf("resolve message=%q, want %q", got, "RECOVERED: fixed")
	}

	// Confirm the attr tail produced an extra=ctx attr on the notify record.
	var sawExtra bool
	records[0].Attrs(func(a slog.Attr) bool {
		if a.Key == "extra" && a.Value.String() == "ctx" {
			sawExtra = true
		}

		return true
	})
	if !sawExtra {
		t.Error("expected attr extra=ctx to survive translation")
	}
}

// TestAlertManager_AttrTailPassesThrough confirms the adapter preserves
// the provided slog attrs unchanged.
func TestAlertManager_AttrTailPassesThrough(t *testing.T) {
	h := &captureHandler{}
	log := slog.New(h)
	a := NewAlertManager(log, AlertConfig{})
	now := time.Date(2026, 5, 7, 12, 0, 0, 0, time.UTC)

	a.Notify(
		now,
		slog.LevelError,
		"kind",
		"key",
		"msg",
		slog.String("complete_pair_key", "complete_pair_val"),
		slog.Int("count", 7),
	)

	records := h.snapshot()
	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}

	var sawComplete, sawCount bool
	records[0].Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "complete_pair_key":
			sawComplete = true
		case "count":
			sawCount = true
		}

		return true
	})
	if !sawComplete {
		t.Error("expected complete attr to survive translation")
	}

	if !sawCount {
		t.Error("expected numeric attr to survive translation")
	}
}

// TestWrapNotifier_NilDegradesToNull confirms WrapNotifier(nil) returns
// an AlertManager that does not panic and reports Active=false.
func TestWrapNotifier_NilDegradesToNull(t *testing.T) {
	a := WrapNotifier(nil)
	a.Notify(time.Now(), slog.LevelWarn, "kind", "key", "msg")
	if a.Active("kind", "key") {
		t.Error("nil-wrapped AlertManager.Active should always return false")
	}
}

type fakePendingOVSModule struct {
	BaseModule
	pending      bool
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

func discardTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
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
	store.SetFirewallProtection("isp-a", "ipv4", firewallReady)
	store.SetFirewallProtection("isp-a", "ipv6", firewallReady)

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

type readinessSwitch struct {
	fakeModule
	store    *wanstate.Store
	changed  map[string]wanstate.MemberHealth
	applied  map[string]wanstate.MemberHealth
	success  bool
	observed string
}

func (s *readinessSwitch) Reconcile(context.Context, *slog.Logger) error {
	s.applied = s.store.Snapshot().Health
	if s.changed != nil {
		s.store.SetHealth(s.changed)
	}

	return nil
}

func (s *readinessSwitch) OpenFlowApplied() (map[string]wanstate.MemberHealth, bool) {
	return s.applied, s.success
}

func (s *readinessSwitch) OnFamilyReadiness(context.Context, *slog.Logger) {
	s.observed = s.store.Snapshot().Connections["dual"].IPv6.Readiness
}

func TestOpenFlowProviderReadiness(t *testing.T) {
	store := wanstate.New()
	connections := []interfaceintent.Connection{
		{
			ID:    "dual",
			Name:  "dual",
			Roles: interfaceintent.RoleProvider,
			IPv4:  new(interfaceintent.IPv4),
			IPv6:  new(interfaceintent.IPv6),
		},
		{
			ID:    "v4",
			Name:  "v4",
			Roles: interfaceintent.RoleProvider,
			IPv4:  new(interfaceintent.IPv4),
		},
	}

	store.SetConnections(connections)

	for _, id := range []string{"dual", "v4"} {
		store.SetFirewallProtection(id, "ipv4", "ready")
	}

	store.SetFirewallProtection("dual", "ipv6", "ready")
	module := &readinessSwitch{fakeModule: fakeModule{name: "ovs"}, store: store, success: true}
	ctrl := &Controller{
		role:    "wan",
		cfg:     Config{LiveState: store, Connections: connections},
		modules: []Module{module},
	}

	logger := slog.New(slog.DiscardHandler)
	check := func(v4, v6 bool) {
		t.Helper()
		ctrl.reconcileAll(t.Context(), logger)
		state := store.Snapshot().Connections["dual"]
		if state.IPv4.Readiness != readinessVerdict(v4) ||
			state.IPv6.Readiness != readinessVerdict(v6) ||
			module.observed != readinessVerdict(v6) {
			t.Fatalf(
				"provider IPv4=%s IPv6=%s observer=%s, want %t/%t",
				state.IPv4.Readiness,
				state.IPv6.Readiness,
				module.observed,
				v4,
				v6,
			)
		}
	}

	check(true, true)
	health := wanstate.MemberHealth{
		Verdict:   wanstate.HealthHealthy,
		V4:        wanstate.ProbePass,
		V4Verdict: wanstate.HealthHealthy,
		V6:        wanstate.ProbeFail,
		V6Verdict: wanstate.HealthUnhealthy,
	}

	store.SetHealth(map[string]wanstate.MemberHealth{"dual": {Verdict: wanstate.HealthUnknown}})
	check(false, false)
	module.changed = map[string]wanstate.MemberHealth{"dual": health}
	check(false, false)
	module.changed = nil
	check(true, false)
	health.V6, health.V6Verdict = wanstate.ProbePass, wanstate.HealthHealthy
	store.SetHealth(map[string]wanstate.MemberHealth{"dual": health})
	check(true, true)
	module.changed = map[string]wanstate.MemberHealth{"dual": {Verdict: wanstate.HealthUnhealthy}}
	check(false, false)
	check(false, false)
	if got := ctrl.ForwardingStatus().State(); got != (forwarding.State{IPv4: true, IPv6: false}) {
		t.Fatalf("IPv4-only provider gave aggregate state %+v", got)
	}

	module.success = false
	check(false, false)
	if got := ctrl.ForwardingStatus().State(); got.IPv4 || got.IPv6 {
		t.Fatalf("unconfirmed OpenFlow update reported %+v", got)
	}

	module.success = true
	module.changed = nil
	store.SetHealth(nil)
	store.SetFirewallProtection("dual", "ipv6", "not-ready")
	check(true, false)
	store.SetFirewallProtection("dual", "ipv6", "ready")
	ctrl.modules = append(
		ctrl.modules,
		&failedRoutingCheck{fakeModule: fakeModule{name: "addresses"}},
	)
	check(false, false)
	ctrl.modules = ctrl.modules[:1]
	ctrl.cfg.Connections = append(
		ctrl.cfg.Connections,
		interfaceintent.Connection{
			ID:    "lan",
			Owner: interfaceintent.OwnerMWAN,
			Roles: interfaceintent.RoleInternal,
			IPv6:  new(interfaceintent.IPv6),
		},
	)
	ctrl.env = &Env{OwnedLinks: new(OwnedLinkResults), OwnedAddresses: new(OwnedAddressResults)}
	ctrl.env.OwnedAddresses.Replace()
	check(true, false)
	ctrl.env.OwnedLinks.Replace([]netif.OwnedLinkResult{
		{ConnectionID: "lan", Status: netif.OwnedLinkReady},
	})
	check(true, false)
	ctrl.env.OwnedAddresses.SetFamilyReady("lan", "ipv6")
	check(true, true)
	enabled := false
	ctrl.cfg.Connections[0].IPv6.Enabled = &enabled
	check(true, false)
	ctrl.cfg.Connections[0].Enabled = &enabled
	check(false, false)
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
		"health",
		"firewall",
		"npt",
		"wan.routes",
		"bgp_sessions",
		"steering",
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
		"health",
		"firewall",
		"npt",
		"wan.routes",
		"bgp_sessions",
		"steering",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ModulesForRole(\"wan\") = %v, want %v", got, want)
	}

	if _, err := ModulesForRole("bogus"); err == nil {
		t.Error("ModulesForRole(\"bogus\") returned nil err; unknown role should error")
	}
}

func TestOVSReconcilesAfterHealth(t *testing.T) {
	t.Parallel()

	modules, err := ModulesForOVS("wan")
	if err != nil {
		t.Fatal(err)
	}

	health := slices.Index(modules, "health")
	ovs := slices.Index(modules, "ovs")
	if health < 0 || ovs <= health {
		t.Fatalf("OVS must reconcile after health, got %v", modules)
	}
}
