package ovs

// Route template tests verify expansion of OpenFlow for-each-route rules by
// address family and BGP communities, host-prefix enforcement for
// ${route-addr}, next-hop MAC resolution and probing, route withdrawal,
// startup rebind non-blocking behavior, and duplicate-claim conflict omission
// with ovs_route_conflict alerting.
//
// Example:
//
//	two host routes carrying community 65000:101 expand into the same DNAT
//	match -> both expanded rules are omitted and ovs_route_conflict alerts fire

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

func testRouteSnapshot(
	routes []bgpsession.LearnedRoute,
	connections map[string]wanstate.ConnectionState,
) wanstate.Snapshot {
	return wanstate.Snapshot{
		Connections:   connections,
		LearnedRoutes: routes,
	}
}

func TestExpandForEachRouteFiltersAndSubstitutesPlaceholders(t *testing.T) {
	t.Parallel()

	connections := map[string]wanstate.ConnectionState{
		"ibgp0": {
			ID:         "ibgp0",
			ActualName: "ibgp0",
			IfIndex:    11,
			LinkState:  "up",
			IPv4: wanstate.FamilyState{
				Addresses: []netstate.CurrentAddr{{CIDR: "10.0.0.1/24"}},
				Neighbors: []netstate.CurrentNeighbor{
					{
						IP:           "10.0.0.2",
						HardwareAddr: "02:00:00:00:00:02",
						State:        netlink.NUD_REACHABLE,
					},
				},
			},
			IPv6: wanstate.FamilyState{
				Addresses: []netstate.CurrentAddr{{CIDR: "fd00:1::1/64"}},
				Neighbors: []netstate.CurrentNeighbor{
					{
						IP:           "fd00:1::2",
						HardwareAddr: "02:00:00:00:00:62",
						State:        netlink.NUD_STALE,
					},
				},
			},
		},
	}

	routes := []bgpsession.LearnedRoute{
		{
			Family:      bgpsession.LearnedRouteFamilyIPv4,
			Prefix:      netip.MustParsePrefix("10.20.0.0/24"),
			NextHop:     netip.MustParseAddr("10.0.0.2"),
			Communities: []bgpsession.Community{{ASN: 65000, Value: 10}},
		},
		{
			Family:      bgpsession.LearnedRouteFamilyIPv4,
			Prefix:      netip.MustParsePrefix("10.20.1.5/32"),
			NextHop:     netip.MustParseAddr("10.0.0.2"),
			Communities: []bgpsession.Community{{ASN: 65000, Value: 10}},
		},
		{
			Family:      bgpsession.LearnedRouteFamilyIPv4,
			Prefix:      netip.MustParsePrefix("10.30.0.1/32"),
			NextHop:     netip.MustParseAddr("10.0.0.9"),
			Communities: []bgpsession.Community{{ASN: 65000, Value: 10}},
		},
		{
			Family:  bgpsession.LearnedRouteFamilyIPv6,
			Prefix:  netip.MustParsePrefix("2001:db8:20::/48"),
			NextHop: netip.MustParseAddr("fd00:1::2"),
			LargeCommunities: []bgpsession.LargeCommunity{
				{GlobalAdmin: 4200000001, LocalData1: 100, LocalData2: 200},
			},
		},
	}

	openFlow := &ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:     "v4-prefix",
				Table:    0,
				Priority: 100,
				ForEachRoute: &ovsconfig.ForEachRoute{
					Family:    ovsconfig.RouteFamilyIPv4,
					Community: "65000:10",
				},
				Match: &ovsconfig.Match{
					Protocol: ovsconfig.ProtocolIP,
					IPv4Dst:  ovsconfig.PlaceholderRoutePrefix,
				},
				Actions: []ovsconfig.Action{
					{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
					{ID: 2, Output: "lan0"},
				},
			},
			{
				Name:     "v4-host-only",
				Table:    1,
				Priority: 100,
				ForEachRoute: &ovsconfig.ForEachRoute{
					Family:    ovsconfig.RouteFamilyIPv4,
					Community: "65000:10",
				},
				Match: &ovsconfig.Match{
					Protocol: ovsconfig.ProtocolIP,
					IPv4Dst:  ovsconfig.PlaceholderRouteAddr,
				},
				Actions: []ovsconfig.Action{
					{ID: 1, Output: "lan0"},
				},
			},
			{
				Name:     "v6-large",
				Table:    0,
				Priority: 100,
				ForEachRoute: &ovsconfig.ForEachRoute{
					Family:         ovsconfig.RouteFamilyIPv6,
					LargeCommunity: "4200000001:100:200",
				},
				Match: &ovsconfig.Match{
					Protocol: ovsconfig.ProtocolIPv6,
					IPv6Dst:  ovsconfig.PlaceholderRoutePrefix,
				},
				Actions: []ovsconfig.Action{
					{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
					{ID: 2, Output: "lan0"},
				},
			},
		},
	}

	expanded, conflicts := expandForEachRouteFlows(
		t.Context(),
		openFlow,
		testRouteSnapshot(routes, connections),
	)
	if len(conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %+v", conflicts)
	}

	// v4-prefix: 10.20.0.0/24 and 10.20.1.5/32 expand; 10.30.0.1/32 omitted (unresolved MAC).
	// v4-host-only: 10.20.1.5/32 and 10.30.0.1/32 expand (no MAC needed); 10.20.0.0/24 skipped (non-host).
	// v6-large: 2001:db8:20::/48 expands.
	wantNames := []string{
		"v4-prefix:10.20.0.0/24",
		"v4-prefix:10.20.1.5/32",
		"v4-host-only:10.20.1.5/32",
		"v4-host-only:10.30.0.1/32",
		"v6-large:2001:db8:20::/48",
	}

	gotNames := make([]string, 0, len(expanded.Flows))
	for _, flow := range expanded.Flows {
		if flow.ForEachRoute != nil {
			t.Fatalf("expanded flow %q retained ForEachRoute", flow.Name)
		}

		gotNames = append(gotNames, flow.Name)
	}

	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("expanded flow names = %v, want %v", gotNames, wantNames)
	}

	if expanded.Flows[0].Match.IPv4Dst != "10.20.0.0/24" ||
		expanded.Flows[0].Actions[0].SetEthDst != "02:00:00:00:00:02" {
		t.Fatalf("unexpected first expanded flow: %+v", expanded.Flows[0])
	}

	if expanded.Flows[2].Match.IPv4Dst != "10.20.1.5" {
		t.Fatalf("host-only route-addr = %q, want 10.20.1.5", expanded.Flows[2].Match.IPv4Dst)
	}

	if expanded.Flows[4].Match.IPv6Dst != "2001:db8:20::/48" ||
		expanded.Flows[4].Actions[0].SetEthDst != "02:00:00:00:00:62" {
		t.Fatalf("unexpected v6 expanded flow: %+v", expanded.Flows[4])
	}
}

func TestExpandForEachRouteBeforeDHCPBindingAndWithdrawal(t *testing.T) {
	t.Parallel()

	mod, err := newModule(
		Loader(func() (ovsconfig.Config, error) {
			return ovsconfig.Config{}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	connections := map[string]wanstate.ConnectionState{
		"wan-a": {
			ID: "wan-a",
			IPv4: wanstate.FamilyState{
				Assignments: []interfaceintent.Assignment{
					{
						Kind:  interfaceintent.AssignmentDHCPv4,
						Valid: true,
						Value: netip.MustParsePrefix("203.0.113.9/24"),
					},
				},
			},
		},
		"ibgp0": {
			ID: "ibgp0",
			IPv4: wanstate.FamilyState{
				Neighbors: []netstate.CurrentNeighbor{
					{
						IP:           "10.0.0.2",
						HardwareAddr: "02:00:00:00:00:02",
						State:        netlink.NUD_REACHABLE,
					},
				},
			},
		},
	}

	settings := ovsconfig.Config{
		Bridge: "br-test",
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{
				{
					Name:     "dnat-host",
					Table:    0,
					Priority: 200,
					ForEachRoute: &ovsconfig.ForEachRoute{
						Family:    ovsconfig.RouteFamilyIPv4,
						Community: "65000:201",
					},
					Match: &ovsconfig.Match{
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  "${dhcpv4:wan-a}",
					},
					Actions: []ovsconfig.Action{
						{
							ID: 1,
							CT: &ovsconfig.CTAction{
								Commit: true,
								NAT: &ovsconfig.CTNAT{
									Direction: "dst",
									Address:   ovsconfig.PlaceholderRouteAddr,
								},
							},
						},
						{ID: 2, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
						{ID: 3, Output: "lan0"},
					},
				},
			},
		},
	}

	route := bgpsession.LearnedRoute{
		Family:      bgpsession.LearnedRouteFamilyIPv4,
		Prefix:      netip.MustParsePrefix("10.50.0.10/32"),
		NextHop:     netip.MustParseAddr("10.0.0.2"),
		Communities: []bgpsession.Community{{ASN: 65000, Value: 201}},
	}

	reqWithRoute := reconcileRequest{
		settings:         settings,
		snapshot:         testRouteSnapshot([]bgpsession.LearnedRoute{route}, connections),
		leaseEvaluatedAt: now,
		leases:           resolveLeaseSnapshot(connections, now),
		routeNextHopMACs: resolveRouteNextHopMACs(
			settings.OpenFlow,
			testRouteSnapshot([]bgpsession.LearnedRoute{route}, connections),
		),
	}

	prepared, _, err := mod.prepareRequestSettings(t.Context(), reqWithRoute)
	if err != nil {
		t.Fatalf("prepareRequestSettings failed: %v", err)
	}

	if len(prepared.OpenFlow.Flows) != 1 {
		t.Fatalf("prepared flows = %d, want 1", len(prepared.OpenFlow.Flows))
	}

	flow := prepared.OpenFlow.Flows[0]
	if flow.Match.IPv4Dst != "203.0.113.9" ||
		flow.Actions[0].CT.NAT.Address != "10.50.0.10" ||
		flow.Actions[1].SetEthDst != "02:00:00:00:00:02" {
		t.Fatalf("unexpected combined route+DHCP expanded flow: %+v", flow)
	}

	// Withdrawing the route changes reconcileRequest.matches and removes the expanded flow.
	reqWithoutRoute := reqWithRoute
	reqWithoutRoute.snapshot = testRouteSnapshot(nil, connections)
	reqWithoutRoute.routeNextHopMACs = nil

	if reqWithRoute.matches(reqWithoutRoute) {
		t.Fatal("reconcileRequest.matches returned true after route withdrawal")
	}

	preparedAfterWithdraw, _, err := mod.prepareRequestSettings(t.Context(), reqWithoutRoute)
	if err != nil {
		t.Fatalf("prepareRequestSettings after withdraw failed: %v", err)
	}

	if len(preparedAfterWithdraw.OpenFlow.Flows) != 0 {
		t.Fatalf(
			"prepared flows after withdraw = %d, want 0",
			len(preparedAfterWithdraw.OpenFlow.Flows),
		)
	}
}

func TestRouteNextHopNeighborProbeRateLimited(t *testing.T) {
	t.Parallel()

	mod, err := newModule(
		Loader(func() (ovsconfig.Config, error) {
			return ovsconfig.Config{}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	mod.Env = testOVSEnv(nil, nil, 10*time.Second)

	var probed []netip.Addr
	var probedIfaces []string
	mod.probeNeighbor = func(_ context.Context, iface string, _ int, target netip.Addr) error {
		probedIfaces = append(probedIfaces, iface)
		probed = append(probed, target)

		return nil
	}

	connections := map[string]wanstate.ConnectionState{
		"ibgp0": {
			ID:         "ibgp0",
			ActualName: "ibgp0",
			IfIndex:    7,
			LinkState:  "up",
			IPv4: wanstate.FamilyState{
				Addresses: []netstate.CurrentAddr{{CIDR: "10.0.0.1/24"}},
			},
		},
	}

	settings := ovsconfig.Config{
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{
				{
					Name:     "v4-fwd",
					Table:    0,
					Priority: 100,
					ForEachRoute: &ovsconfig.ForEachRoute{
						Family: ovsconfig.RouteFamilyIPv4,
					},
					Match: &ovsconfig.Match{
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  ovsconfig.PlaceholderRoutePrefix,
					},
					Actions: []ovsconfig.Action{
						{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
						{ID: 2, Output: "lan0"},
					},
				},
			},
		},
	}

	snap := testRouteSnapshot(
		[]bgpsession.LearnedRoute{
			{
				Family:  bgpsession.LearnedRouteFamilyIPv4,
				Prefix:  netip.MustParsePrefix("10.20.0.0/24"),
				NextHop: netip.MustParseAddr("10.0.0.2"),
			},
		},
		connections,
	)

	now := time.Now()
	mod.triggerMissingRouteNeighborProbes(t.Context(), settings, snap, nil, now)
	mod.triggerMissingRouteNeighborProbes(t.Context(), settings, snap, nil, now.Add(2*time.Second))
	mod.triggerMissingRouteNeighborProbes(t.Context(), settings, snap, nil, now.Add(11*time.Second))

	if len(probed) != 2 || probed[0] != netip.MustParseAddr("10.0.0.2") ||
		probedIfaces[0] != "ibgp0" {
		t.Fatalf("probed = %v on %v, want 2 probes for 10.0.0.2 on ibgp0", probed, probedIfaces)
	}
}

func TestDuplicateClaimConflictOmitsFlowsAndAlertsNotifyResolve(t *testing.T) {
	t.Parallel()

	recorder := new(ovsAlertRecorder)
	mod, err := newModule(
		Loader(func() (ovsconfig.Config, error) {
			return ovsconfig.Config{}, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	mod.bridge = "br-conflict"
	mod.Env = testOVSEnv(nil, nil, 10*time.Second)
	mod.Env.Alerts = recorder

	settings := ovsconfig.Config{
		Bridge: "br-conflict",
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{
				{
					Name:     "static-keep",
					Table:    0,
					Priority: 50,
					Match:    &ovsconfig.Match{InPort: "lan0"},
					Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
				},
				{
					Name:     "inbound-dnat",
					Table:    0,
					Priority: 200,
					ForEachRoute: &ovsconfig.ForEachRoute{
						Family:    ovsconfig.RouteFamilyIPv4,
						Community: "65000:101",
					},
					Match: &ovsconfig.Match{
						InPort:   "wan0",
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  "203.0.113.10",
					},
					Actions: []ovsconfig.Action{
						{
							ID: 1,
							CT: &ovsconfig.CTAction{
								Commit: true,
								NAT: &ovsconfig.CTNAT{
									Direction: "dst",
									Address:   ovsconfig.PlaceholderRouteAddr,
								},
							},
						},
						{ID: 2, Output: "lan0"},
					},
				},
			},
		},
	}

	routeA := bgpsession.LearnedRoute{
		Family:      bgpsession.LearnedRouteFamilyIPv4,
		Prefix:      netip.MustParsePrefix("10.1.0.10/32"),
		NextHop:     netip.MustParseAddr("10.0.0.2"),
		Communities: []bgpsession.Community{{ASN: 65000, Value: 101}},
	}
	routeB := bgpsession.LearnedRoute{
		Family:      bgpsession.LearnedRouteFamilyIPv4,
		Prefix:      netip.MustParsePrefix("10.2.0.20/32"),
		NextHop:     netip.MustParseAddr("10.0.0.3"),
		Communities: []bgpsession.Community{{ASN: 65000, Value: 101}},
	}

	// Two routers claim the same DNAT community -> both expanded rules omitted, alert active.
	conflictReq := reconcileRequest{
		settings: settings,
		snapshot: testRouteSnapshot([]bgpsession.LearnedRoute{routeA, routeB}, nil),
	}
	prepared, _, err := mod.prepareRequestSettings(t.Context(), conflictReq)
	if err != nil {
		t.Fatalf("prepareRequestSettings with conflict failed: %v", err)
	}

	if len(prepared.OpenFlow.Flows) != 1 || prepared.OpenFlow.Flows[0].Name != "static-keep" {
		t.Fatalf(
			"prepared flows during conflict = %+v, want only static-keep",
			prepared.OpenFlow.Flows,
		)
	}

	mod.EvaluateAlerts(t.Context(), nil, time.Now())
	if !recorder.Active(ovsRouteConflictAlertKind, "br-conflict") {
		t.Fatal("ovs_route_conflict alert was not activated on duplicate-claim conflict")
	}

	// Second router withdraws -> single expanded flow installs and alert resolves.
	resolvedReq := reconcileRequest{
		settings: settings,
		snapshot: testRouteSnapshot([]bgpsession.LearnedRoute{routeA}, nil),
	}
	preparedResolved, _, err := mod.prepareRequestSettings(t.Context(), resolvedReq)
	if err != nil {
		t.Fatalf("prepareRequestSettings after conflict cleared failed: %v", err)
	}

	if len(preparedResolved.OpenFlow.Flows) != 2 ||
		preparedResolved.OpenFlow.Flows[1].Name != "inbound-dnat:10.1.0.10/32" {
		t.Fatalf("prepared flows after resolution = %+v", preparedResolved.OpenFlow.Flows)
	}

	mod.EvaluateAlerts(t.Context(), nil, time.Now())
	if recorder.Active(ovsRouteConflictAlertKind, "br-conflict") {
		t.Fatal("ovs_route_conflict alert remained active after conflict resolved")
	}
}

func TestStartupRebindDoesNotBlockOnEmptyForEachRoute(t *testing.T) {
	t.Parallel()

	rules := &ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:     "dnat-host",
				Table:    0,
				Priority: 200,
				ForEachRoute: &ovsconfig.ForEachRoute{
					Family:    ovsconfig.RouteFamilyIPv4,
					Community: "65000:101",
				},
				Match: &ovsconfig.Match{
					Protocol: ovsconfig.ProtocolIP,
					IPv4Dst:  "${dhcpv4:wan-a}",
				},
				Actions: []ovsconfig.Action{
					{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
					{ID: 2, Output: "lan0"},
				},
			},
		},
	}

	snap := wanstate.Snapshot{
		Connections: map[string]wanstate.ConnectionState{
			"wan-a": {
				IPv4: wanstate.FamilyState{Acquisition: startupStateAcquiring},
			},
		},
	}

	if hasPendingStartupPlaceholders(rules, snap, nil, time.Now()) {
		t.Fatal(
			"hasPendingStartupPlaceholders returned true for for-each-route with no learned routes",
		)
	}
}
