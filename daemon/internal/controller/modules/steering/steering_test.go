package steering

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// fakeApplier records the rule set the module hands it, so a test can assert on
// the computed rules without a kernel.
type fakeApplier struct {
	calls int
	last  []steerRule
	err   error
}

func (f *fakeApplier) Apply(_ context.Context, _ *slog.Logger, desired []steerRule) error {
	f.calls++
	f.last = desired

	return f.err
}

func testConfig() Config {
	return Config{
		InternalInterfaces: []string{"enmwanbr0"},
		InternalNetworksV4: []string{"10.250.250.0/29"},
		HashMode:           "random",
		HealthStateFile:    "/run/mwan-health.state",
		Members:            membersForTest(),
	}
}

func TestReconfigureKeepsDefaultHealthStateFile(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.HealthStateFile = ""
	module, _ := newTestModule(t, cfg, nil)
	if err := module.Reconfigure(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}

	module.readHealth = func(path string) (netif.HealthStates, error) {
		if path != netif.DefaultHealthStatePath {
			t.Fatalf("read health from %q, want %q", path, netif.DefaultHealthStatePath)
		}

		return nil, nil
	}

	if err := module.Reconcile(t.Context(), slog.Default()); err != nil {
		t.Fatal(err)
	}
}

func newTestModule(t *testing.T, cfg Config, health netif.HealthStates) (*Module, *fakeApplier) {
	t.Helper()

	module, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	typed, isModule := module.(*Module)
	if !isModule {
		t.Fatalf("New returned %T, want *Module", module)
	}

	if err := typed.parse(); err != nil {
		t.Fatalf("parse: %v", err)
	}

	store := wanstate.New()
	routing := make(map[string]wanstate.MemberRouting)
	translation := make(map[string]wanstate.MemberTranslation)

	for _, member := range cfg.Members {
		routing[member.Name] = wanstate.MemberRouting{V4Ready: true, V6Ready: true}
		translation[member.Name] = wanstate.MemberTranslation{
			V4: wanstate.FamilyTranslation{Ready: true},
			V6: wanstate.FamilyTranslation{Ready: true},
		}
	}

	store.SetRouting(0, routing)
	store.SetTranslation(translation)
	typed.Env = &controller.Env{
		Log:       slog.Default(),
		Alerts:    controller.WrapNotifier(notify.NullNotifier{}),
		LiveState: store,
	}
	typed.Log = slog.Default()
	typed.readHealth = func(string) (netif.HealthStates, error) { return health, nil }
	typed.readInternalRoutes = func(
		_ context.Context,
		_ *slog.Logger,
		iface string,
	) (map[netip.Prefix]netif.CurrentRoute, error) {
		return map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: iface},
		}, nil
	}
	applier := &fakeApplier{calls: 0, last: nil, err: nil}
	typed.apply = applier

	return typed, applier
}

// TestReconcileProgramsTheActiveTierSplit is the happy path: both first-tier
// providers are healthy, so one reconcile hands the applier two rules whose
// map spreads across both marks.
func TestReconcileProgramsTheActiveTierSplit(t *testing.T) {
	t.Parallel()

	module, applier := newTestModule(
		t,
		testConfig(),
		netif.HealthStates{
			"att":          netif.HealthStateHealthy,
			"webpass":      netif.HealthStateHealthy,
			"monkeybrains": netif.HealthStateHealthy,
		},
	)
	if err := module.Reconcile(context.Background(), slog.Default()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	if applier.calls != 1 {
		t.Fatalf("applier called %d times, want 1", applier.calls)
	}

	assignments := 0

	for index, rule := range applier.last {
		if rule.DropIface != "" {
			continue
		}

		assignments++
		want := balancer{Mark: 0, Modulus: 2, Slots: []uint32{1, 2}}
		if !reflect.DeepEqual(rule.Assign, want) {
			t.Fatalf("rule %d balancer = %#v, want %#v", index, rule.Assign, want)
		}
	}

	if assignments != 2 {
		t.Fatalf("assignment count = %d, want 2", assignments)
	}
}

func TestReconcileUpdatesConnectedIPv6Assignments(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	internalIface := cfg.InternalInterfaces[0]
	module, applier := newTestModule(t, cfg, netif.HealthStates{})
	prefix := netip.MustParsePrefix("2001:db8:42::/64")
	connected := map[netip.Prefix]netif.CurrentRoute{prefix: {Dev: internalIface}}
	module.readInternalRoutes = func(
		_ context.Context,
		_ *slog.Logger,
		iface string,
	) (map[netip.Prefix]netif.CurrentRoute, error) {
		if iface != internalIface {
			t.Fatalf("read connected routes on %q, want %q", iface, internalIface)
		}

		return connected, nil
	}

	ctx := t.Context()
	log := slog.Default()
	event := netif.Event{
		Kind:    netif.EvRouteAdded,
		Family:  "inet6",
		Iface:   internalIface,
		Dest:    prefix.String(),
		TableID: unix.RT_TABLE_MAIN,
	}
	module.onMonitorEvent(ctx, log, event)

	assignmentIndex := slices.IndexFunc(
		applier.last,
		func(rule steerRule) bool {
			return rule.Source == prefix && rule.DropIface == ""
		},
	)
	if assignmentIndex == -1 {
		t.Fatalf("missing IPv6 assignment for %s", prefix)
	}

	assignment := applier.last[assignmentIndex]
	if assignment.IifName != internalIface {
		t.Fatalf(
			"assignment for %s matches ingress %q, want %q",
			prefix,
			assignment.IifName,
			internalIface,
		)
	}

	delete(connected, prefix)
	event.Kind = netif.EvRouteDeleted
	module.onMonitorEvent(ctx, log, event)

	if slices.ContainsFunc(
		applier.last,
		func(rule steerRule) bool { return rule.Source == prefix },
	) {
		t.Fatalf("IPv6 assignment for %s remained after route deletion", prefix)
	}
}

func TestReconcileUpdatesIPv4WhenIPv6RouteReadFails(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.InternalInterfaces = []string{"lan0", "lan1"}
	module, applier := newTestModule(
		t,
		cfg,
		netif.HealthStates{
			"att":     netif.HealthStateHealthy,
			"webpass": netif.HealthStateUnhealthy,
		},
	)
	readErr := errors.New("cannot read IPv6 routes")
	ipv6Network := netip.MustParsePrefix("2001:db8:1::/64")
	module.readInternalRoutes = func(
		_ context.Context,
		_ *slog.Logger,
		iface string,
	) (map[netip.Prefix]netif.CurrentRoute, error) {
		if iface == "lan1" {
			return nil, readErr
		}

		return map[netip.Prefix]netif.CurrentRoute{ipv6Network: {Dev: iface}}, nil
	}

	err := module.Reconcile(t.Context(), slog.Default())
	if !errors.Is(err, readErr) || !strings.Contains(err.Error(), "lan1") {
		t.Fatalf("reconcile error = %v, want an IPv6 route read error for lan1", err)
	}

	var impact interface{ ForwardingFailureImpact() forwarding.State }
	wantImpact := forwarding.State{IPv4: false, IPv6: true}
	if !errors.As(err, &impact) || impact.ForwardingFailureImpact() != wantImpact {
		t.Fatalf("reconcile error %v must report an IPv6 forwarding failure", err)
	}

	if !slices.ContainsFunc(
		applier.last,
		func(rule steerRule) bool {
			return rule.DropIface == "" && rule.Source.Addr().Is4() && rule.Assign.Mark == 1
		},
	) {
		t.Fatal("missing IPv4 assignment for healthy provider")
	}

	if !slices.ContainsFunc(
		applier.last,
		func(rule steerRule) bool {
			return rule.IifName == "lan0" && rule.Source == ipv6Network && rule.Assign.Mark == 1
		},
	) {
		t.Fatalf("missing IPv6 assignment for %s on lan0", ipv6Network)
	}

	applier.err = errors.New("apply rejected")
	err = module.Reconcile(t.Context(), slog.Default())
	if !errors.Is(err, applier.err) || errors.As(err, &impact) {
		t.Fatalf("reconcile error = %v, want an apply failure that affects both families", err)
	}
}

// TestReconcileWithNoHealthyProviderProgramsNothing pins the empty case: the
// applier is still called, so the previous split is cleared, but it is handed
// no rules.
func TestReconcileWithNoHealthyProviderProgramsNothing(t *testing.T) {
	t.Parallel()

	module, applier := newTestModule(
		t,
		testConfig(),
		netif.HealthStates{
			"att":          netif.HealthStateUnhealthy,
			"webpass":      netif.HealthStateUnhealthy,
			"monkeybrains": netif.HealthStateUnhealthy,
		},
	)
	if err := module.Reconcile(context.Background(), slog.Default()); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	if applier.calls != 1 {
		t.Fatalf("applier called %d times, want 1", applier.calls)
	}

	for _, rule := range applier.last {
		if rule.DropIface == "" || len(rule.AllowedMarks) != 0 {
			t.Fatalf("ineligible family kept a steering rule: %v", rule)
		}
	}
}

// TestReconcileWrapsApplyError asserts a failing applier surfaces through
// Reconcile, so a rejected chain program reaches the daemon's reconcile loop
// as an error rather than being mistaken for a completed pass.
func TestReconcileWrapsApplyError(t *testing.T) {
	t.Parallel()

	module, applier := newTestModule(
		t,
		testConfig(),
		netif.HealthStates{
			"att":          netif.HealthStateHealthy,
			"webpass":      netif.HealthStateHealthy,
			"monkeybrains": netif.HealthStateHealthy,
		},
	)
	applier.err = errors.New("apply rejected")
	err := module.Reconcile(context.Background(), slog.Default())
	if err == nil {
		t.Fatal("Reconcile returned nil error, want the wrapped apply error")
	}

	if !errors.Is(err, applier.err) {
		t.Fatalf("Reconcile error = %v, want it to wrap %v", err, applier.err)
	}
}

// TestModuleDisablesWithoutMembers checks Init self-disables when the provider
// list is empty, so the wan role can list the module unconditionally.
func TestModuleDisablesWithoutMembers(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.Members = nil
	module, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	env := &controller.Env{Log: slog.Default(), Alerts: controller.WrapNotifier(notify.NullNotifier{})}
	initErr := module.Init(context.Background(), env)
	if initErr == nil {
		t.Fatal("Init should disable when no providers are configured")
	}

	if !strings.Contains(initErr.Error(), "disabled") {
		t.Fatalf("Init error = %v, want the disabled sentinel", initErr)
	}
}

// TestParseRejectsAnUnknownHashMode pins the loud failure: a hash mode the
// module cannot program stops the daemon rather than silently balancing some
// other way.
func TestParseRejectsAnUnknownHashMode(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.HashMode = "round-robin"
	module, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	typed, isModule := module.(*Module)
	if !isModule {
		t.Fatalf("New returned %T, want *Module", module)
	}

	if parseErr := typed.parse(); parseErr == nil {
		t.Fatal("parse accepted an unknown hash mode")
	}
}

// TestParseRejectsAWeightSumThatCannotBeProgrammed pins the bound on the map: a
// weight the kernel would turn into a runaway element list is a configuration
// error, not something to attempt.
func TestParseRejectsAWeightSumThatCannotBeProgrammed(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.Members[0].Weight = maxSlots
	module, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	typed, isModule := module.(*Module)
	if !isModule {
		t.Fatalf("New returned %T, want *Module", module)
	}

	if parseErr := typed.parse(); parseErr == nil {
		t.Fatal("parse accepted a weight sum above the bound")
	}
}

// TestNoTeardownMethod is the traffic-continuity guard: the module must not
// expose a stop or teardown that would empty the chain on exit. The kernel keeps
// marking on the last programmed rules across a binary swap.
func TestNoTeardownMethod(t *testing.T) {
	t.Parallel()

	module := &Module{}
	typ := reflect.TypeOf(module)

	for _, name := range []string{"Stop", "Close", "Teardown", "Shutdown", "Remove"} {
		if _, found := typ.MethodByName(name); found {
			t.Fatalf("Module exposes %q; steering must not clear its chain on stop", name)
		}
	}
}

func TestFamilyRulesUseIndependentReadyTiers(t *testing.T) {
	t.Parallel()

	module, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}

	m := module.(*Module)
	if err := m.parse(); err != nil {
		t.Fatal(err)
	}

	store := wanstate.New()
	m.Env = &controller.Env{LiveState: store}
	store.SetRouting(
		0,
		map[string]wanstate.MemberRouting{
			"att":          {V4Ready: true, V6Ready: true},
			"webpass":      {V4Ready: true, V6Ready: false},
			"monkeybrains": {V4Ready: true, V6Ready: true},
		},
	)

	translations := map[string]wanstate.MemberTranslation{
		"att": {
			V4: wanstate.FamilyTranslation{Ready: true},
			V6: wanstate.FamilyTranslation{Ready: false},
		},
		"webpass": {V4: wanstate.FamilyTranslation{Ready: true}},
		"monkeybrains": {
			V4: wanstate.FamilyTranslation{Ready: true},
			V6: wanstate.FamilyTranslation{Ready: true},
		},
	}
	store.SetTranslation(translations)

	rules := m.desiredRules(
		netif.HealthStates{},
		map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: "enmwanbr0"},
		},
	)
	v6Assignments := 0

	for _, rule := range rules {
		if rule.DropIface != "" {
			continue
		}

		if rule.Source.Addr().Is4() {
			if !reflect.DeepEqual(rule.Assign.Slots, []uint32{1, 2}) {
				t.Fatalf("IPv4 changed tier: %+v", rule.Assign)
			}
		} else {
			v6Assignments++

			if rule.Assign.Mark != 3 {
				t.Fatalf("IPv6 selected an unready or absent family: %+v", rule.Assign)
			}
		}
	}

	if v6Assignments == 0 {
		t.Fatal("no IPv6 assignment")
	}

	translations["monkeybrains"] = wanstate.MemberTranslation{
		V4: wanstate.FamilyTranslation{Ready: true},
	}
	store.SetTranslation(translations)

	rules = m.desiredRules(
		netif.HealthStates{},
		map[netip.Prefix]netif.CurrentRoute{
			netip.MustParsePrefix("3d06:bad:b01::/60"): {Dev: "enmwanbr0"},
		},
	)
	for _, rule := range rules {
		if rule.DropIface == "" && rule.Source.Addr().Is6() {
			t.Fatalf("IPv6 readiness loss kept assignment: %v", rule)
		}
	}
}
