package ifmgr

// Daemon.reconcileAll computes IPv4 and IPv6 provider readiness from both the
// current LiveState health snapshot and the health snapshot last applied by the
// OVS module, publishes that readiness to LiveState, and then calls each
// FamilyReadinessObserver. Both snapshots must report a family healthy before
// publishFamilyReadiness marks that family "ready" for observers such as BGP
// advertisement.

import (
	"context"
	"log/slog"
	"testing"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/netif"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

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
	daemon := &Daemon{
		role:    "wan",
		cfg:     DaemonConfig{LiveState: store, Connections: connections},
		modules: []Module{module},
	}

	logger := slog.New(slog.DiscardHandler)
	check := func(v4, v6 bool) {
		t.Helper()
		daemon.reconcileAll(t.Context(), logger)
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
	daemon.cfg.ForwardingReadySocket = "readiness.sock"
	check(false, false)
	if got := daemon.ForwardingReadiness(); got != (forwardingready.State{IPv4: true, IPv6: false}) {
		t.Fatalf("IPv4-only provider gave aggregate readiness %+v", got)
	}

	module.success = false
	check(false, false)
	if got := daemon.ForwardingReadiness(); got.IPv4 || got.IPv6 {
		t.Fatalf("unconfirmed OpenFlow update reported %+v", got)
	}

	module.success = true
	module.changed = nil
	store.SetHealth(nil)
	store.SetFirewallProtection("dual", "ipv6", "not-ready")
	check(true, false)
	store.SetFirewallProtection("dual", "ipv6", "ready")
	daemon.modules = append(
		daemon.modules,
		&failedRoutingCheck{fakeModule: fakeModule{name: "addresses"}},
	)
	check(false, false)
	daemon.modules = daemon.modules[:1]
	daemon.cfg.Connections = append(
		daemon.cfg.Connections,
		interfaceintent.Connection{
			ID:    "lan",
			Owner: interfaceintent.OwnerMWAN,
			Roles: interfaceintent.RoleInternal,
			IPv6:  new(interfaceintent.IPv6),
		},
	)
	daemon.env = &Env{OwnedLinks: new(OwnedLinkResults), OwnedAddresses: new(OwnedAddressResults)}
	daemon.env.OwnedAddresses.Replace()
	check(true, false)
	daemon.env.OwnedLinks.Replace([]netif.OwnedLinkResult{
		{ConnectionID: "lan", Status: netif.OwnedLinkReady},
	})
	check(true, false)
	daemon.env.OwnedAddresses.SetFamilyReady("lan", "ipv6")
	check(true, true)
	enabled := false
	daemon.cfg.Connections[0].IPv6.Enabled = &enabled
	check(true, false)
	daemon.cfg.Connections[0].Enabled = &enabled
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
	daemon := &Daemon{
		role:    roleWAN,
		modules: []Module{routes},
		cfg: DaemonConfig{
			LiveState:             store,
			Connections:           connections,
			ForwardingReadySocket: "ready.sock",
		},
	}

	for _, publish := range []bool{true, false, true} {
		routes.publish = publish
		daemon.reconcileAll(t.Context(), slog.New(slog.DiscardHandler))
		if got := daemon.ForwardingReadiness(); got.IPv6 != publish || got.IPv4 {
			t.Fatalf("routing published %t, socket readiness %+v", publish, got)
		}

		if got := store.Snapshot().Connections["wan"].IPv6.Readiness; got != readinessVerdict(
			publish,
		) {
			t.Fatalf("routing published %t, provider readiness %s", publish, got)
		}
	}
}
