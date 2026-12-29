package ovs

import (
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	ovsmodule "goodkind.io/mwan/daemon/internal/controller/modules/ovs"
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

type fakeOutcomeOpenFlowModule struct {
	applied map[string]wanstate.MemberHealth
	outcome ovsmodule.ApplyOutcome
}

func (fakeOutcomeOpenFlowModule) Name() string {
	return "ovs"
}

func (m *fakeOutcomeOpenFlowModule) OpenFlowOutcome() (
	map[string]wanstate.MemberHealth,
	ovsmodule.ApplyOutcome,
) {
	return m.applied, m.outcome
}

func TestOpenFlowReadinessFromApplyOutcome(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	connections := []interfaceintent.Connection{
		{
			ID:    "wan-a",
			Name:  "wan-a",
			Roles: interfaceintent.RoleProvider,
			IPv4:  new(interfaceintent.IPv4),
		},
	}
	store.SetConnections(connections)
	store.SetFirewallProtection("wan-a", "ipv4", dataplane.FirewallReady)
	store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {
			Verdict:   wanstate.HealthHealthy,
			V4:        wanstate.ProbePass,
			V4Verdict: wanstate.HealthHealthy,
		},
	})

	dp := New(nil)

	for _, testCase := range []struct {
		name      string
		outcome   ovsmodule.ApplyOutcome
		wantReady bool
	}{
		{
			name:      "applied keeps route",
			outcome:   ovsmodule.ApplyOutcomeApplied,
			wantReady: true,
		},
		{
			name:      "rejected restored keeps route",
			outcome:   ovsmodule.ApplyOutcomeRejectedRestored,
			wantReady: true,
		},
		{
			name:      "restore pending keeps route while old rules forward",
			outcome:   ovsmodule.ApplyOutcomeRestorePending,
			wantReady: true,
		},
		{
			name:      "unknown withdraws route",
			outcome:   ovsmodule.ApplyOutcomeUnknown,
			wantReady: false,
		},
	} {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				mod := &fakeOutcomeOpenFlowModule{
					applied: store.Snapshot().Health,
					outcome: testCase.outcome,
				}
				res := dp.EvaluateReadiness(dataplane.ReadinessInput{
					Connections:   connections,
					Snapshot:      store.Snapshot(),
					InternalReady: forwarding.State{IPv4: true, IPv6: true},
					ModuleFailed:  forwarding.State{},
					Modules:       []dataplane.ModuleHandle{mod},
				})
				if res.Aggregate.IPv4 != testCase.wantReady {
					t.Fatalf(
						"outcome %v: Aggregate.IPv4 = %t, want %t",
						testCase.outcome,
						res.Aggregate.IPv4,
						testCase.wantReady,
					)
				}
			},
		)
	}
}

type fakeOmittedOpenFlowModule struct {
	applied map[string]wanstate.MemberHealth
	outcome ovsmodule.ApplyOutcome
	omitted []ovsmodule.OmittedRule
}

func (fakeOmittedOpenFlowModule) Name() string {
	return "ovs"
}

func (m *fakeOmittedOpenFlowModule) OpenFlowOutcome() (
	map[string]wanstate.MemberHealth,
	ovsmodule.ApplyOutcome,
) {
	return m.applied, m.outcome
}

func (m *fakeOmittedOpenFlowModule) OmittedRules() []ovsmodule.OmittedRule {
	return m.omitted
}

func TestOpenFlowPerFamilyReadinessColdBootAndStaticISP(t *testing.T) {
	t.Parallel()

	store := wanstate.New()
	connections := []interfaceintent.Connection{
		{
			ID:    "dhcp-isp",
			Name:  "dhcp-isp",
			Roles: interfaceintent.RoleProvider,
			IPv4:  new(interfaceintent.IPv4),
			IPv6:  new(interfaceintent.IPv6),
		},
		{
			ID:    "static-bgp-isp",
			Name:  "static-bgp-isp",
			Roles: interfaceintent.RoleProvider,
			IPv4:  new(interfaceintent.IPv4),
			IPv6:  new(interfaceintent.IPv6),
		},
	}

	store.SetConnections(connections)

	for _, id := range []string{"dhcp-isp", "static-bgp-isp"} {
		store.SetFirewallProtection(id, "ipv4", dataplane.FirewallReady)
		store.SetFirewallProtection(id, "ipv6", dataplane.FirewallReady)
	}

	store.SetHealth(map[string]wanstate.MemberHealth{
		"dhcp-isp": {
			Verdict:   wanstate.HealthHealthy,
			V4:        wanstate.ProbePass,
			V4Verdict: wanstate.HealthHealthy,
			V6:        wanstate.ProbePass,
			V6Verdict: wanstate.HealthHealthy,
		},
		"static-bgp-isp": {
			Verdict:   wanstate.HealthUnhealthy,
			V4:        wanstate.ProbeFail,
			V4Verdict: wanstate.HealthUnhealthy,
			V6:        wanstate.ProbeFail,
			V6Verdict: wanstate.HealthUnhealthy,
		},
	})

	mod := &fakeOmittedOpenFlowModule{
		applied: store.Snapshot().Health,
		outcome: ovsmodule.ApplyOutcomeApplied,
		omitted: []ovsmodule.OmittedRule{
			{
				Rule:       "ipv6-out",
				Connection: "dhcp-isp",
				Family:     "ipv6",
				Reason:     ovsmodule.OmitReasonNoPrefix,
				State:      ovsmodule.LiveValuePending,
			},
		},
	}

	dp := New(nil)
	res := dp.EvaluateReadiness(dataplane.ReadinessInput{
		Connections:   connections,
		Snapshot:      store.Snapshot(),
		InternalReady: forwarding.State{IPv4: true, IPv6: true},
		ModuleFailed:  forwarding.State{},
		Modules:       []dataplane.ModuleHandle{mod},
	})

	if !res.Aggregate.IPv4 || res.Aggregate.IPv6 {
		t.Fatalf("Aggregate = %+v, want IPv4=true IPv6=false", res.Aggregate)
	}

	var dhcpProvider, staticProvider *dataplane.ProviderConnectionReadiness

	for index := range res.Providers {
		switch res.Providers[index].ConnectionID {
		case "dhcp-isp":
			dhcpProvider = &res.Providers[index]
		case "static-bgp-isp":
			staticProvider = &res.Providers[index]
		}
	}

	if dhcpProvider == nil || staticProvider == nil {
		t.Fatalf("missing providers in readiness result: %+v", res.Providers)
	}

	if !dhcpProvider.IPv4.Ready {
		t.Fatalf("dhcp-isp IPv4 = %+v, want ready", dhcpProvider.IPv4)
	}

	if dhcpProvider.IPv6.Ready ||
		dhcpProvider.IPv6.Verdict.State != wanstate.PathStarting ||
		dhcpProvider.IPv6.Verdict.Reason != ovsmodule.OmitReasonNoPrefix {
		t.Fatalf(
			"dhcp-isp IPv6 = %+v, want starting with %q",
			dhcpProvider.IPv6,
			ovsmodule.OmitReasonNoPrefix,
		)
	}

	// Static/BGP ISP down reports probe failed, distinct from missing lease.
	if staticProvider.IPv4.Ready ||
		staticProvider.IPv4.Verdict.Reason != "probe failed" {
		t.Fatalf("static-bgp-isp IPv4 = %+v, want probe failed", staticProvider.IPv4)
	}

	// Static/BGP ISP healthy without any lease reports both families ready.
	store.SetHealth(map[string]wanstate.MemberHealth{
		"dhcp-isp": store.Snapshot().Health["dhcp-isp"],
		"static-bgp-isp": {
			Verdict:   wanstate.HealthHealthy,
			V4:        wanstate.ProbePass,
			V4Verdict: wanstate.HealthHealthy,
			V6:        wanstate.ProbePass,
			V6Verdict: wanstate.HealthHealthy,
		},
	})
	mod.applied = store.Snapshot().Health

	res = dp.EvaluateReadiness(dataplane.ReadinessInput{
		Connections:   connections,
		Snapshot:      store.Snapshot(),
		InternalReady: forwarding.State{IPv4: true, IPv6: true},
		ModuleFailed:  forwarding.State{},
		Modules:       []dataplane.ModuleHandle{mod},
	})
	if !res.Aggregate.IPv4 || !res.Aggregate.IPv6 {
		t.Fatalf("Aggregate with healthy static ISP = %+v, want both true", res.Aggregate)
	}
}

func TestUntestedFamilyProbeStateDoesNotInheritOtherFamily(t *testing.T) {
	t.Parallel()

	v4PassedOnly := wanstate.MemberHealth{
		Verdict:   wanstate.HealthHealthy,
		V4:        wanstate.ProbePass,
		V4Verdict: wanstate.HealthHealthy,
		V6:        wanstate.ProbeNone,
		V6Verdict: wanstate.HealthUnknown,
	}
	probeV4, probeV6 := dataplane.MemberProbeStates(v4PassedOnly, true)
	if probeV4 != dataplane.ProbePassed || probeV6 != dataplane.ProbeNotConfigured {
		t.Fatalf(
			"v4-only pass: got (%v, %v), want (ProbePassed, ProbeNotConfigured)",
			probeV4,
			probeV6,
		)
	}

	v4FailedOnly := wanstate.MemberHealth{
		Verdict:   wanstate.HealthUnhealthy,
		V4:        wanstate.ProbeFail,
		V4Verdict: wanstate.HealthUnhealthy,
		V6:        wanstate.ProbeNone,
		V6Verdict: wanstate.HealthUnknown,
	}
	probeV4, probeV6 = dataplane.MemberProbeStates(v4FailedOnly, true)
	if probeV4 != dataplane.ProbeFailed || probeV6 != dataplane.ProbeNotConfigured {
		t.Fatalf(
			"v4-only fail: got (%v, %v), want (ProbeFailed, ProbeNotConfigured)",
			probeV4,
			probeV6,
		)
	}

	v4DownV6Up := wanstate.MemberHealth{
		Verdict:   wanstate.HealthHealthy,
		V4:        wanstate.ProbeFail,
		V4Verdict: wanstate.HealthUnhealthy,
		V6:        wanstate.ProbePass,
		V6Verdict: wanstate.HealthHealthy,
	}
	probeV4, probeV6 = dataplane.MemberProbeStates(v4DownV6Up, true)
	if probeV4 != dataplane.ProbeFailed || probeV6 != dataplane.ProbePassed {
		t.Fatalf("v4 down v6 up: got (%v, %v), want (ProbeFailed, ProbePassed)", probeV4, probeV6)
	}
}

func TestMemberProbeStatesRespectsExplicitFamilyConfiguration(t *testing.T) {
	t.Parallel()

	delayedV4 := wanstate.MemberHealth{
		Verdict:      wanstate.HealthHealthy,
		V4:           wanstate.ProbeNone,
		V4Verdict:    wanstate.HealthUnknown,
		V6:           wanstate.ProbePass,
		V6Verdict:    wanstate.HealthHealthy,
		V4Configured: true,
		V6Configured: true,
	}
	probeV4, probeV6 := dataplane.MemberProbeStates(delayedV4, true)
	if probeV4 != dataplane.ProbePending || probeV6 != dataplane.ProbePassed {
		t.Fatalf(
			"delayed IPv4 with explicit config: got (%v, %v), want (ProbePending, ProbePassed)",
			probeV4,
			probeV6,
		)
	}

	v6OnlyConfigured := wanstate.MemberHealth{
		Verdict:      wanstate.HealthHealthy,
		V4:           wanstate.ProbeNone,
		V4Verdict:    wanstate.HealthUnknown,
		V6:           wanstate.ProbePass,
		V6Verdict:    wanstate.HealthHealthy,
		V4Configured: false,
		V6Configured: true,
	}
	probeV4, probeV6 = dataplane.MemberProbeStates(v6OnlyConfigured, true)
	if probeV4 != dataplane.ProbeNotConfigured || probeV6 != dataplane.ProbePassed {
		t.Fatalf(
			"v6-only explicit config: got (%v, %v), want (ProbeNotConfigured, ProbePassed)",
			probeV4,
			probeV6,
		)
	}
}
