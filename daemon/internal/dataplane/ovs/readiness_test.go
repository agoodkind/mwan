package ovs

import (
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

type fakeOpenFlowModule struct {
	applied map[string]wanstate.MemberHealth
	success bool
}

func (fakeOpenFlowModule) Name() string {
	return "ovs"
}

func (m *fakeOpenFlowModule) OpenFlowApplied() (map[string]wanstate.MemberHealth, bool) {
	return m.applied, m.success
}

func TestOpenFlowProviderReadiness(t *testing.T) {
	t.Parallel()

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
		store.SetFirewallProtection(id, "ipv4", dataplane.FirewallReady)
	}

	store.SetFirewallProtection("dual", "ipv6", dataplane.FirewallReady)
	mod := &fakeOpenFlowModule{success: true}
	dp := New(nil)
	internalReady := forwarding.State{IPv4: true, IPv6: true}
	moduleFailed := forwarding.State{}

	evaluate := func(changed map[string]wanstate.MemberHealth) dataplane.ReadinessResult {
		mod.applied = store.Snapshot().Health
		if changed != nil {
			store.SetHealth(changed)
		}

		return dp.EvaluateReadiness(dataplane.ReadinessInput{
			Connections:   connections,
			Snapshot:      store.Snapshot(),
			InternalReady: internalReady,
			ModuleFailed:  moduleFailed,
			Modules:       []dataplane.ModuleHandle{mod},
		})
	}

	check := func(changed map[string]wanstate.MemberHealth, wantV4, wantV6 bool) dataplane.ReadinessResult {
		t.Helper()
		res := evaluate(changed)

		for _, provider := range res.Providers {
			if provider.ConnectionID != "dual" {
				continue
			}

			if provider.IPv4.Ready != wantV4 || provider.IPv6.Ready != wantV6 {
				t.Fatalf(
					"provider dual IPv4=%t IPv6=%t, want %t/%t",
					provider.IPv4.Ready,
					provider.IPv6.Ready,
					wantV4,
					wantV6,
				)
			}

			return res
		}

		t.Fatal("provider dual missing from readiness result")

		return res
	}

	check(nil, true, true)
	health := wanstate.MemberHealth{
		Verdict:   wanstate.HealthHealthy,
		V4:        wanstate.ProbePass,
		V4Verdict: wanstate.HealthHealthy,
		V6:        wanstate.ProbeFail,
		V6Verdict: wanstate.HealthUnhealthy,
	}

	store.SetHealth(map[string]wanstate.MemberHealth{"dual": {Verdict: wanstate.HealthUnknown}})
	check(nil, false, false)
	check(map[string]wanstate.MemberHealth{"dual": health}, false, false)
	check(nil, true, false)

	health.V6, health.V6Verdict = wanstate.ProbePass, wanstate.HealthHealthy
	store.SetHealth(map[string]wanstate.MemberHealth{"dual": health})
	check(nil, true, true)

	check(
		map[string]wanstate.MemberHealth{"dual": {Verdict: wanstate.HealthUnhealthy}},
		false,
		false,
	)
	res := check(nil, false, false)
	if res.Aggregate != (forwarding.State{IPv4: true, IPv6: false}) {
		t.Fatalf("IPv4-only provider gave aggregate state %+v", res.Aggregate)
	}

	mod.success = false
	res = check(nil, false, false)
	if res.Aggregate.IPv4 || res.Aggregate.IPv6 {
		t.Fatalf("unconfirmed OpenFlow update reported %+v", res.Aggregate)
	}

	mod.success = true
	store.SetHealth(nil)
	store.SetFirewallProtection("dual", "ipv6", "not-ready")
	check(nil, true, false)
	store.SetFirewallProtection("dual", "ipv6", dataplane.FirewallReady)

	moduleFailed = forwarding.State{IPv4: true, IPv6: true}
	check(nil, false, false)
	moduleFailed = forwarding.State{}

	internalReady = forwarding.State{IPv4: true, IPv6: false}
	check(nil, true, false)
	internalReady = forwarding.State{IPv4: true, IPv6: true}
	check(nil, true, true)

	enabled := false
	connections[0].IPv6.Enabled = &enabled
	check(nil, true, false)
	connections[0].Enabled = &enabled
	check(nil, false, false)
}
