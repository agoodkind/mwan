//go:build netns

package wanroutes

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
)

func addForeignTableRoute(t *testing.T, destination string, protocol int) {
	t.Helper()
	underlay, err := netlink.LinkByName(tunnelRouteUnderlay)
	if err != nil {
		t.Fatal(err)
	}
	_, network, err := net.ParseCIDR(destination)
	if err != nil {
		t.Fatal(err)
	}
	route := &netlink.Route{
		LinkIndex: underlay.Attrs().Index,
		Dst:       network,
		Gw:        net.ParseIP(tunnelRouteGateway),
		Table:     tunnelRouteUnderTbl,
		Protocol:  netlink.RouteProtocol(protocol),
	}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("add the foreign route %s protocol %d: %v", destination, protocol, err)
	}
}

func requireForeignTableRoute(t *testing.T, destination string, protocol int) {
	t.Helper()
	routes, err := netlink.RouteListFiltered(
		unix.AF_INET,
		&netlink.Route{Table: tunnelRouteUnderTbl},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if route.Dst != nil && route.Dst.String() == destination &&
			int(route.Protocol) == protocol {
			return
		}
	}
	t.Fatalf(
		"reconciliation deleted the foreign route %s protocol %d: %+v",
		destination,
		protocol,
		routes,
	)
}

func restartTunnelRouteModule(
	t *testing.T,
	fixture *tunnelRouteFixture,
	withTunnel bool,
	journal controller.TunnelEndpointRoutes,
) *Module {
	t.Helper()
	created, err := New(tunnelRouteConfig(fixture.healthPath, withTunnel))
	if err != nil {
		t.Fatal(err)
	}
	module := created
	env := testEnvWithStore(fixture.store)
	env.OwnedLinks = fixture.links
	env.TunnelEndpointRoutes = journal
	module.InitBase(env, "module", moduleName)
	return module
}

func TestTunnelEndpointRouteRemovedWithTheTunnel(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	foreign := map[string]int{
		"198.51.100.77/32": unix.RTPROT_STATIC,
		"198.51.100.78/32": unix.RTPROT_ISIS,
		"198.51.100.79/32": netif.TunnelEndpointRouteProtocol,
	}
	for destination, protocol := range foreign {
		addForeignTableRoute(t, destination, protocol)
	}
	for range 2 {
		fixture.reconcile(ctx, t)
		requireTunnelEndpointRoute(t, tunnelRouteGateway)
		for destination, protocol := range foreign {
			requireForeignTableRoute(t, destination, protocol)
		}
	}

	module := restartTunnelRouteModule(
		t,
		fixture,
		false,
		openTunnelRouteJournal(t, fixture.journalPath),
	)
	for range 2 {
		if err := module.Reconcile(ctx, module.Log); err != nil {
			t.Fatalf("Reconcile without the tunnel: %v", err)
		}
		if endpoints := tunnelEndpointRoutes(t, tunnelRouteUnderTbl); len(endpoints) != 0 {
			t.Fatalf("endpoint routes after tunnel removal = %+v", endpoints)
		}
		for destination, protocol := range foreign {
			requireForeignTableRoute(t, destination, protocol)
		}
	}
}

func TestRoutesAtTheEndpointDestinationOfAnotherWriterSurvive(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	addForeignTableRoute(t, tunnelRouteEndpoint, unix.RTPROT_ISIS)

	withoutJournal := restartTunnelRouteModule(t, fixture, false, nil)
	recorded := restartTunnelRouteModule(
		t,
		fixture,
		false,
		openTunnelRouteJournal(t, fixture.journalPath),
	)
	for _, module := range []*Module{withoutJournal, recorded, withoutJournal, recorded} {
		if err := module.Reconcile(ctx, module.Log); err != nil {
			t.Fatalf("Reconcile without a tunnel: %v", err)
		}
		requireForeignTableRoute(t, tunnelRouteEndpoint, unix.RTPROT_ISIS)
	}

	err := fixture.module.Reconcile(ctx, fixture.module.Log)
	if err == nil || !strings.Contains(err.Error(), "conflicts with an unowned route") {
		t.Fatalf(
			"Reconcile with a foreign route at the endpoint destination = %v, want a conflict error",
			err,
		)
	}
	requireForeignTableRoute(t, tunnelRouteEndpoint, unix.RTPROT_ISIS)
	requireTunnelRouting(t, fixture.store.Snapshot(), false, reasonEndpointRouteAbsent)
}

const (
	repairEndpointRouteDeleted = "owned tunnel endpoint route deleted"
	repairPolicyRuleDeleted    = "owned policy rule deleted"
	repairMainDefaultChanged   = "provider main default route changed"
	tunnelRouteTunnelMarkPrio  = 200
	tunnelRouteTunnelMark      = 2
)

func TestDefaultRouteNotificationsOnlyRequestRepairForMainTable(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	for _, kind := range []netif.EventKind{netif.EvRouteDeleted, netif.EvRouteAdded} {
		event := netif.Event{
			Kind:    kind,
			Iface:   tunnelRouteUnderlay,
			Family:  familyV4,
			Dest:    "default",
			Via:     tunnelRouteGateway,
			TableID: tunnelRouteUnderTbl,
		}
		fixture.module.onMonitorEvent(ctx, fixture.module.Log, event)
		select {
		case reason := <-fixture.repairs:
			t.Fatalf("policy-table %s requested another pass: %s", kind, reason)
		default:
		}
		event.TableID = unix.RT_TABLE_MAIN
		fixture.module.onMonitorEvent(ctx, fixture.module.Log, event)
		select {
		case reason := <-fixture.repairs:
			if reason != repairMainDefaultChanged {
				t.Fatalf(
					"main-table %s requested %q, want %q",
					kind,
					reason,
					repairMainDefaultChanged,
				)
			}
		default:
			t.Fatalf("main-table %s did not request a pass", kind)
		}
	}
}

func (fixture *tunnelRouteFixture) drainRepairs() {
	for {
		select {
		case <-fixture.repairs:
		default:
			return
		}
	}
}

// After Init, each interface monitor replays the main default route of its link, and the module
// requests one repair with the main default reason for each replayed route.
func (fixture *tunnelRouteFixture) repairsUntil(
	t *testing.T,
	boundary string,
	counted string,
	state string,
	settled func() bool,
) int {
	t.Helper()
	expired := time.After(20 * time.Second)
	count := 0
	for {
		select {
		case reason := <-fixture.repairs:
			if reason == boundary && settled() {
				return count
			}
			if reason == counted {
				count++
			}
		case <-expired:
			t.Fatalf("no repair request with reason %q and %s", boundary, state)
		}
	}
}

func endpointRouteUses(t *testing.T, gateway string) bool {
	t.Helper()
	endpoints := tunnelEndpointRoutes(t, tunnelRouteUnderTbl)
	return len(endpoints) == 1 && endpoints[0].Gw.Equal(net.ParseIP(gateway))
}

func TestTunnelEndpointRouteDeletionRequestsRepair(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	setTunnelRouteNeighbour(t, tunnelRouteUnderlay, tunnelRouteSecondGW, tunnelRouteSecondMAC)
	if err := fixture.module.Init(ctx, fixture.module.Env); err != nil {
		t.Fatalf("Init: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	requested := false
	for !requested {
		if time.Now().After(deadline) {
			t.Fatal("deletion of the endpoint route requested no reconcile pass")
		}
		fixture.reconcile(ctx, t)
		owned := requireTunnelEndpointRoute(t, tunnelRouteGateway)
		if err := netlink.RouteDel(&owned); err != nil {
			t.Fatalf("delete the endpoint route: %v", err)
		}
		requested = fixture.repairRequested(repairEndpointRouteDeleted, time.Second)
	}
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
	requireTunnelEndpointRoute(t, tunnelRouteGateway)

	fixture.drainRepairs()
	setTunnelRouteDefault(t, tunnelRouteUnderlay, tunnelRouteGateway, tunnelRouteUnderMetric, false)
	fixture.repairsUntil(
		t,
		repairMainDefaultChanged,
		repairEndpointRouteDeleted,
		"no endpoint route without an underlay gateway",
		func() bool {
			return len(tunnelEndpointRoutes(t, tunnelRouteUnderTbl)) == 0
		},
	)
	setTunnelRouteDefault(t, tunnelRouteUnderlay, tunnelRouteSecondGW, tunnelRouteUnderMetric, true)
	replacedRoute := "the endpoint route through " + tunnelRouteSecondGW
	own := fixture.repairsUntil(
		t,
		repairMainDefaultChanged,
		repairEndpointRouteDeleted,
		replacedRoute,
		func() bool {
			return endpointRouteUses(t, tunnelRouteSecondGW)
		},
	)
	if own != 0 {
		t.Fatalf(
			"the module's own deletion of the endpoint route requested %d repair passes, want none",
			own,
		)
	}

	replaced := requireTunnelEndpointRoute(t, tunnelRouteSecondGW)
	if err := netlink.RouteDel(&replaced); err != nil {
		t.Fatalf("delete the endpoint route: %v", err)
	}
	if !fixture.repairRequested(repairEndpointRouteDeleted, 20*time.Second) {
		t.Fatal("deletion of the endpoint route by another writer requested no reconcile pass")
	}
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
	requireTunnelEndpointRoute(t, tunnelRouteSecondGW)
}

func tunnelMarkRule(t *testing.T) (netlink.Rule, bool) {
	t.Helper()
	rules, err := netlink.RuleList(netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.Priority == tunnelRouteTunnelMarkPrio {
			return rule, true
		}
	}
	return netlink.Rule{}, false
}

func TestTunnelRuleRemovalByTheModuleRequestsNoRepair(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	if err := fixture.module.Init(ctx, fixture.module.Env); err != nil {
		t.Fatalf("Init: %v", err)
	}
	deleted := netif.RuleEvent{
		Family:   familyV6,
		TableID:  tunnelRouteTunnelTbl,
		Priority: tunnelRouteTunnelMarkPrio,
		Mark:     tunnelRouteTunnelMark,
		Protocol: netif.OwnedRuleProtocol,
	}
	deadline := time.Now().Add(20 * time.Second)
	requested := false
	for !requested {
		if time.Now().After(deadline) {
			t.Fatal(
				"deletion of the tunnel mark rule by another writer requested no reconcile pass",
			)
		}
		requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
		rule, found := tunnelMarkRule(t)
		if !found {
			t.Fatal("a ready tunnel has no IPv6 mark rule")
		}
		if !fixture.module.ownsDesiredRuleDeletion(ctx, fixture.module.Log, deleted) {
			t.Fatal(
				"the rule monitor does not classify the mark rule of a ready tunnel as an owned rule",
			)
		}
		if err := netlink.RuleDel(&rule); err != nil {
			t.Fatalf("delete the tunnel mark rule: %v", err)
		}
		requested = fixture.repairRequested(repairPolicyRuleDeleted, time.Second)
	}
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
	fixture.drainRepairs()

	fixture.writeHealth(
		t,
		map[string]string{
			"isp":         netif.HealthStateUnhealthy,
			"other":       netif.HealthStateHealthy,
			tunnelRouteID: netif.HealthStateHealthy,
		},
	)
	requireTunnelRouting(t, fixture.reconcile(ctx, t), false, reasonUnderlayNotReady)
	if rule, found := tunnelMarkRule(t); found {
		t.Fatalf("the tunnel mark rule remains with an unhealthy underlay: %+v", rule)
	}
	if fixture.module.ownsDesiredRuleDeletion(ctx, fixture.module.Log, deleted) {
		t.Fatal(
			"the rule monitor classifies the module's own rule removal as a deletion by another writer",
		)
	}
	if fixture.repairRequested(repairPolicyRuleDeleted, time.Second) {
		t.Fatal("the module's own rule removal requested a repair pass")
	}
}
