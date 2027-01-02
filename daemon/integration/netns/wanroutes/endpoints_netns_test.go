//go:build netns

package wanroutes

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	kernelwanroutes "goodkind.io/mwan/core/kernel/wanroutes"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

func TestReconcileKeepsCoveredIPv4RoutesAndWithdrawsReadiness(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	module := &namespaceModule{Module: fixture.module, cfg: fixture.cfg}
	const (
		covered = "198.18.0.0/29"
		missing = "198.19.0.0/16"
	)
	module.cfg.InternalNetworksV4 = []string{missing, covered}
	if err := module.Reconfigure(ctx, module.cfg); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(ctx, module.Log); err == nil ||
		!strings.Contains(err.Error(), uncoveredInternalIPv4Error) {
		t.Fatalf(
			"reconcile with uncovered prefix = %v, want %v",
			err,
			uncoveredInternalIPv4Error,
		)
	}
	checkInternalIPv4Routes(t, module, false, []string{covered})

	addFixtureAddress(t, tunnelRouteInternal, "198.19.0.1/16")
	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	checkInternalIPv4Routes(t, module, true, []string{covered, missing})
}

func checkInternalIPv4Routes(t *testing.T, module *namespaceModule, ready bool, prefixes []string) {
	t.Helper()
	snapshot := module.Env.LiveState.Snapshot()
	if tunnel := snapshot.Routing[tunnelRouteID]; !tunnel.V6Ready {
		t.Errorf("IPv6 tunnel routing = %+v, want ready", tunnel)
	}

	rules := providerRules(t.Context(), t, module)
	for _, wan := range module.cfg.WANs {
		if wan.TranslationV4 == nil {
			continue
		}

		routing := snapshot.Routing[wan.Key()]
		if routing.V4Ready != ready {
			t.Errorf("WAN %s IPv4 readiness = %t, want %t", wan.Key(), routing.V4Ready, ready)
		}
		if !ready && routing.V4Reason != reasonInternalRoutesUnavailable {
			t.Errorf("WAN %s IPv4 readiness reason = %q", wan.Key(), routing.V4Reason)
		}

		rule := installedRule{family: familyV4, priority: wan.FwMarkPrio, tableID: wan.TableID}
		if rules[rule] != ready {
			t.Errorf("WAN %s IPv4 mark rule present = %t, want %t", wan.Key(), rules[rule], ready)
		}

		routes, err := nlbackend.ListTableRoutes(t.Context(), module.Log, familyV4, wan.TableID)
		if err != nil {
			t.Fatal(err)
		}

		var installed []string
		for _, route := range routes {
			if route.Protocol == internalConnectedProtocol {
				installed = append(installed, route.Dest)
			}
		}
		slices.Sort(installed)
		if !slices.Equal(installed, prefixes) {
			t.Errorf("WAN table %d internal routes = %v, want %v", wan.TableID, installed, prefixes)
		}
	}
}

func TestReconcileCopiesConnectedIPv6Routes(t *testing.T) {
	enterPrivateNetworkNamespace(t)
	ctx := t.Context()
	module := newNamespaceModule(t, wanstate.New())
	module.cfg.WANs = module.cfg.WANs[:len(presentProviders)]
	if err := module.Reconfigure(ctx, module.cfg); err != nil {
		t.Fatal(err)
	}
	buildProviderLinks(ctx, t, module)

	connected := netstate.RouteSpec{
		Family:   familyV6,
		Dest:     "2001:db8:42::/64",
		Dev:      module.cfg.InternalInterfaces[0],
		TableID:  unix.RT_TABLE_MAIN,
		Metric:   100,
		Protocol: unix.RTPROT_STATIC,
	}
	foreign := connected
	foreign.TableID = module.cfg.WANs[0].TableID
	foreign.Dest = "2001:db8:43::/64"

	for _, route := range []netstate.RouteSpec{connected, foreign} {
		if err := nlbackend.ReconcileTableRoute(ctx, module.Log, route); err != nil {
			t.Fatalf("install route %+v: %v", route, err)
		}
	}

	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}

	checkProviderConnectedRoutes(t, module, connected.Dest, foreign.Dest, true)
	if err := nlbackend.DeleteTableRoute(ctx, module.Log, connected); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}

	checkProviderConnectedRoutes(t, module, connected.Dest, foreign.Dest, false)
}

func checkProviderConnectedRoutes(
	t *testing.T,
	module *namespaceModule,
	connected string,
	foreign string,
	wantConnected bool,
) {
	t.Helper()
	for index, wan := range module.cfg.WANs {
		routes, err := nlbackend.ListTableRoutes(t.Context(), module.Log, familyV6, wan.TableID)
		if err != nil {
			t.Fatal(err)
		}

		connectedPresent := slices.ContainsFunc(
			routes,
			func(route netstate.CurrentRoute) bool {
				return route.Dest == connected && route.Dev == module.cfg.InternalInterfaces[0] &&
					route.Via == "" && route.Protocol == internalConnectedProtocol
			},
		)
		if connectedPresent != wantConnected {
			t.Errorf(
				"table %d: connected route presence = %t, want %t",
				wan.TableID,
				connectedPresent,
				wantConnected,
			)
		}

		foreignPresent := slices.ContainsFunc(
			routes,
			func(route netstate.CurrentRoute) bool {
				return route.Dest == foreign && route.Protocol == unix.RTPROT_STATIC
			},
		)
		if index == 0 && !foreignPresent {
			t.Errorf("table %d lost the foreign route %s", wan.TableID, foreign)
		}
	}
}

const (
	tunnelRouteSecondGW  = "192.0.2.254"
	tunnelRouteSecondMAC = "02:00:5e:00:53:03"
)

func underlayTableMatch(t *testing.T) netlink.Route {
	t.Helper()
	matched, err := netlink.RouteGetWithOptions(
		net.ParseIP(tunnelRouteRemote),
		&netlink.RouteGetOptions{Mark: tunnelRouteUnderMark, FIBMatch: true},
	)
	if err != nil || len(matched) != 1 {
		t.Fatalf(
			"lookup of %s with mark %d = %+v, %v",
			tunnelRouteRemote,
			tunnelRouteUnderMark,
			matched,
			err,
		)
	}
	return matched[0]
}

func requireEndpointRouteSelected(t *testing.T, gateway string) {
	t.Helper()
	requireTunnelEndpointRoute(t, gateway)
	matched := underlayTableMatch(t)
	if matched.Dst == nil || matched.Dst.String() != tunnelRouteEndpoint ||
		matched.Table != tunnelRouteUnderTbl ||
		!matched.Gw.Equal(net.ParseIP(gateway)) {
		t.Fatalf(
			"lookup with the underlay mark matched %+v, want the endpoint route %s via %s in table %d",
			matched,
			tunnelRouteEndpoint,
			gateway,
			tunnelRouteUnderTbl,
		)
	}
}

func requireOuterFrameTo(t *testing.T, gatewayMAC string) {
	t.Helper()
	underlayCapture := openTunnelRouteCapture(t, tunnelRouteUnderlay)
	otherCapture := openTunnelRouteCapture(t, tunnelRouteOther)
	sendThroughTunnel(t)
	frames := readOuterFrames(t, underlayCapture, 5*time.Second, true)
	wantMAC, err := net.ParseMAC(gatewayMAC)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 || !bytes.Equal(frames[0].destinationMAC, wantMAC) ||
		frames[0].source != netip.MustParseAddr(
			tunnelRouteLocal,
		) || frames[0].destination != netip.MustParseAddr(tunnelRouteRemote) {
		t.Fatalf(
			"outer frames on %s = %+v, want one protocol 41 frame from %s to %s through gateway %s",
			tunnelRouteUnderlay,
			frames,
			tunnelRouteLocal,
			tunnelRouteRemote,
			gatewayMAC,
		)
	}
	if misrouted := readOuterFrames(t, otherCapture, 300*time.Millisecond, false); len(
		misrouted,
	) != 0 {
		t.Fatalf("outer frames on %s = %+v, want none", tunnelRouteOther, misrouted)
	}
}

func TestTunnelEndpointRouteFollowsTheUnderlayGateway(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	setTunnelRouteNeighbour(t, tunnelRouteUnderlay, tunnelRouteSecondGW, tunnelRouteSecondMAC)

	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
	requireEndpointRouteSelected(t, tunnelRouteGateway)
	if got := tableGateways(ctx, t, fixture.module, tunnelRouteTunnelTbl); len(got) != 1 ||
		got[0] != tunnelRouteInnerGW+" dev "+tunnelRouteIface {
		t.Fatalf("tunnel table gateways = %q, want the IPv6 default through the tunnel", got)
	}
	other, err := netlink.LinkByName(tunnelRouteOther)
	if err != nil {
		t.Fatal(err)
	}
	preferred, err := netlink.RouteGet(net.ParseIP(tunnelRouteRemote))
	if err != nil || len(preferred) != 1 || preferred[0].LinkIndex != other.Attrs().Index {
		t.Fatalf(
			"unbound lookup of the endpoint = %+v, %v; want the preferred default on %s",
			preferred,
			err,
			tunnelRouteOther,
		)
	}
	requireOuterFrameTo(t, tunnelRouteUnderMAC)

	replaceTunnelRouteDefault(t, tunnelRouteUnderlay, tunnelRouteSecondGW, tunnelRouteUnderMetric)
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
	requireEndpointRouteSelected(t, tunnelRouteSecondGW)
	requireOuterFrameTo(t, tunnelRouteSecondMAC)

	setTunnelRouteDefault(
		t,
		tunnelRouteUnderlay,
		tunnelRouteSecondGW,
		tunnelRouteUnderMetric,
		false,
	)
	withoutGateway := fixture.reconcile(ctx, t)
	requireTunnelRouting(t, withoutGateway, false, reasonUnderlayNotReady)
	if underlayRouting := withoutGateway.Routing["isp"]; underlayRouting.V4Ready ||
		underlayRouting.V4Reason != reasonGatewayUnavailable {
		t.Fatalf("underlay routing without a gateway = %+v", underlayRouting)
	}
	for _, tableID := range []int{
		tunnelRouteUnderTbl,
		tunnelRouteTunnelTbl,
		tunnelRouteOtherTbl,
		unix.RT_TABLE_MAIN,
	} {
		if endpoints := tunnelEndpointRoutes(t, tableID); len(endpoints) != 0 {
			t.Fatalf(
				"table %d endpoint routes without an underlay gateway = %+v",
				tableID,
				endpoints,
			)
		}
	}
	if matched := underlayTableMatch(t); matched.Dst != nil &&
		matched.Dst.String() == tunnelRouteEndpoint {
		t.Fatalf("lookup with the underlay mark matched %+v without an underlay gateway", matched)
	}

	setTunnelRouteDefault(t, tunnelRouteUnderlay, tunnelRouteGateway, tunnelRouteUnderMetric, true)
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
	requireEndpointRouteSelected(t, tunnelRouteGateway)
}

const journalEndpointRoutesKey = "endpoint_routes"

func readTunnelRouteJournal(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var journal map[string]json.RawMessage
	if err := json.Unmarshal(data, &journal); err != nil {
		t.Fatalf("decode the ownership journal: %v: %s", err, data)
	}
	return journal
}

func requireEndpointReceipts(t *testing.T, fixture *tunnelRouteFixture, want int) {
	t.Helper()
	absent := filepath.Join(filepath.Dir(fixture.journalPath), "absent.json")
	receipts, err := nlbackend.InspectOwnedRelease(
		connectionid.ID(tunnelRouteID),
		absent,
		fixture.journalPath,
		absent,
		os.ReadFile,
	)
	if err != nil {
		t.Fatal(err)
	}
	if receipts.OrdinaryObjects != want || receipts.Released() != (want == 0) {
		t.Fatalf(
			"release receipts of the tunnel connection = %+v, want %d endpoint routes",
			receipts,
			want,
		)
	}
}

func TestTunnelEndpointRouteAdoptedAfterAnOlderReleaseSavedTheJournal(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	fixture.reconcile(ctx, t)
	requireTunnelEndpointRoute(t, tunnelRouteGateway)
	requireEndpointReceipts(t, fixture, 1)

	journal := readTunnelRouteJournal(t, fixture.journalPath)
	if _, recorded := journal[journalEndpointRoutesKey]; !recorded {
		t.Fatalf("the journal has no endpoint route record: %v", journal)
	}
	delete(journal, journalEndpointRoutesKey)
	data, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.journalPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	requireEndpointReceipts(t, fixture, 0)

	upgraded := restartTunnelRouteModule(
		t,
		fixture,
		true,
		openTunnelRouteJournal(t, fixture.journalPath),
	)
	if err := upgraded.Reconcile(ctx, upgraded.Log); err != nil {
		t.Fatalf("Reconcile after the journal lost the record: %v", err)
	}
	requireTunnelRouting(t, fixture.store.Snapshot(), true, "")
	requireTunnelEndpointRoute(t, tunnelRouteGateway)
	requireEndpointReceipts(t, fixture, 1)

	removed := restartTunnelRouteModule(
		t,
		fixture,
		false,
		openTunnelRouteJournal(t, fixture.journalPath),
	)
	if err := removed.Reconcile(ctx, removed.Log); err != nil {
		t.Fatalf("Reconcile without the tunnel: %v", err)
	}
	if endpoints := tunnelEndpointRoutes(t, tunnelRouteUnderTbl); len(endpoints) != 0 {
		t.Fatalf("endpoint routes after tunnel removal = %+v", endpoints)
	}
	requireEndpointReceipts(t, fixture, 0)
}

func TestForeignRouteAfterARecordedFailedEndpointWriteSurvives(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	journal := openTunnelRouteJournal(t, fixture.journalPath)
	unreachable := netstate.RouteSpec{
		Family:   familyV4,
		Dest:     tunnelRouteEndpoint,
		Via:      "10.9.9.9",
		Dev:      tunnelRouteUnderlay,
		TableID:  tunnelRouteUnderTbl,
		Protocol: netstate.TunnelEndpointRouteProtocol,
	}
	if err := journal.EnsureTunnelEndpointRoute(
		ctx,
		fixture.module.Log,
		tunnelRouteID,
		unreachable,
	); err == nil {
		t.Fatal("the kernel accepted an endpoint route through an unreachable gateway")
	}
	requireEndpointReceipts(t, fixture, 1)
	addForeignTableRoute(t, tunnelRouteEndpoint, unix.RTPROT_STATIC)

	module := restartTunnelRouteModule(t, fixture, true, journal)
	err := module.Reconcile(ctx, module.Log)
	if err == nil || !strings.Contains(err.Error(), "conflicts with an unowned route") {
		t.Fatalf(
			"Reconcile with a foreign route at a recorded destination = %v, want a conflict error",
			err,
		)
	}
	requireForeignTableRoute(t, tunnelRouteEndpoint, unix.RTPROT_STATIC)
	requireTunnelRouting(t, fixture.store.Snapshot(), false, reasonEndpointRouteAbsent)
}

func TestEndpointRouteDeletionAfterAFailedWriteRequestsRepair(t *testing.T) {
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
	fixture.reconcile(ctx, t)
	installed := requireTunnelEndpointRoute(t, tunnelRouteGateway)

	if err := os.Remove(fixture.journalPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(fixture.journalPath, 0o700); err != nil {
		t.Fatal(err)
	}
	replaceTunnelRouteDefault(t, tunnelRouteUnderlay, tunnelRouteSecondGW, tunnelRouteUnderMetric)
	if err := fixture.module.Reconcile(ctx, fixture.module.Log); err == nil {
		t.Fatal("Reconcile succeeded without a writable journal")
	}
	requireTunnelEndpointRoute(t, tunnelRouteGateway)
	fixture.drainRepairs()
	if err := netlink.RouteDel(&installed); err != nil {
		t.Fatalf("delete the endpoint route: %v", err)
	}
	if !fixture.repairRequested(repairEndpointRouteDeleted, 10*time.Second) {
		t.Fatal("deletion of the endpoint route after a failed write requested no reconcile pass")
	}
}

const (
	tunnelRouteChildEnv    = "MWAN_WANROUTES_TUNNEL_CHILD"
	tunnelRouteID          = "tunnel-6in4"
	tunnelRouteIface       = "tun6in4"
	tunnelRouteInternal    = "lan0"
	tunnelRouteUnderlay    = "isp0"
	tunnelRouteOther       = "other0"
	tunnelRouteLocal       = "192.0.2.10"
	tunnelRouteGateway     = "192.0.2.1"
	tunnelRouteOtherGW     = "203.0.113.1"
	tunnelRouteRemote      = "198.51.100.1"
	tunnelRouteEndpoint    = tunnelRouteRemote + "/32"
	tunnelRouteInnerGW     = "2001:db8:6::1"
	tunnelRouteInnerPeer   = "2001:db8:6::9"
	tunnelRouteUnderMAC    = "02:00:5e:00:53:01"
	tunnelRouteOtherMAC    = "02:00:5e:00:53:02"
	tunnelRouteUnderTbl    = 100
	tunnelRouteTunnelTbl   = 200
	tunnelRouteOtherTbl    = 300
	tunnelRouteUnderMetric = 200
	tunnelRouteOtherMetric = 100
	tunnelRouteUnderMark   = 1
	ipProtocolIPv6InIPv4   = 41
)

func enterTunnelRouteNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(tunnelRouteChildEnv) == t.Name() {
		return true
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), tunnelRouteChildEnv+"="+t.Name())
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf(
			"isolated tunnel route test (needs CAP_SYS_ADMIN and CAP_NET_ADMIN): %v: %s",
			err,
			output,
		)
	}
	return false
}

func tunnelRouteConfig(withTunnel bool) kernelwanroutes.Config {
	cfg := kernelwanroutes.Config{
		InternalInterfaces: []string{tunnelRouteInternal},
		InternalNetworksV4: []string{"198.18.0.0/29"},
		WANs: []kernelwanroutes.WAN{
			{
				WANRef:     controller.WANRef{ID: "isp", Name: "isp", Iface: tunnelRouteUnderlay},
				TableID:    tunnelRouteUnderTbl,
				FwMark:     tunnelRouteUnderMark,
				FwMarkPrio: 100,
				FromPrio:   55,
				TranslationV4: &config.IPv4Translation{
					Mode: config.TranslationNAPT44,
				},
				Tier:   0,
				Weight: 1,
			},
			{
				WANRef: controller.WANRef{
					ID:    "other",
					Name:  "other",
					Iface: tunnelRouteOther,
				},
				TableID:    tunnelRouteOtherTbl,
				FwMark:     3,
				FwMarkPrio: 300,
				FromPrio:   57,
				TranslationV4: &config.IPv4Translation{
					Mode: config.TranslationNAPT44,
				},
				Tier:   0,
				Weight: 1,
			},
		},
	}
	if withTunnel {
		cfg.WANs = append(
			cfg.WANs,
			kernelwanroutes.WAN{
				WANRef: controller.WANRef{
					ID:    tunnelRouteID,
					Name:  "tunnel",
					Iface: tunnelRouteIface,
				},
				TableID:    tunnelRouteTunnelTbl,
				FwMark:     2,
				FwMarkPrio: 200,
				FromPrio:   56,
				TranslationV6: &config.IPv6Translation{
					Mode: config.TranslationNative,
				},
				Tier:   0,
				Weight: 1,
				Tunnel: tunnelRouteIntent(),
			},
		)
	}
	return cfg
}

func tunnelRouteIntent() *interfaceintent.Tunnel {
	return &interfaceintent.Tunnel{
		Protocol: interfaceintent.TunnelProtocol6in4,
		Underlay: tunnelRouteUnderlay,
		Remote:   netip.MustParseAddr(tunnelRouteRemote),
		Local:    netip.MustParseAddr(tunnelRouteLocal),
	}
}

func TestTunnelReadinessReportsTheFailedDependency(t *testing.T) {
	if !enterTunnelRouteNamespace(t) {
		return
	}
	ctx := t.Context()
	fixture := newTunnelRouteFixture(ctx, t)
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")

	healthy := map[string]string{
		"isp":   string(wanstate.HealthHealthy),
		"other": string(wanstate.HealthHealthy),
	}
	fixture.writeHealth(t, healthy)
	pending := fixture.reconcile(ctx, t)
	requireTunnelRouting(t, pending, false, reasonProbePending)
	if !pending.Routing["isp"].V4Ready {
		t.Fatalf("a pending tunnel probe changed the underlay: %+v", pending.Routing["isp"])
	}
	requireTunnelEndpointRoute(t, tunnelRouteGateway)
	if got := tableGateways(ctx, t, fixture.module, tunnelRouteTunnelTbl); len(got) != 0 {
		t.Fatalf("tunnel table gateways with a pending probe = %q, want none", got)
	}

	healthy[tunnelRouteID] = string(wanstate.HealthUnhealthy)
	fixture.writeHealth(t, healthy)
	failed := fixture.reconcile(ctx, t)
	requireTunnelRouting(t, failed, false, reasonProbeFailed)
	if !failed.Routing["isp"].V4Ready {
		t.Fatalf("a failed tunnel probe changed the underlay: %+v", failed.Routing["isp"])
	}

	healthy[tunnelRouteID] = string(wanstate.HealthHealthy)
	healthy["isp"] = string(wanstate.HealthUnhealthy)
	fixture.writeHealth(t, healthy)
	requireTunnelRouting(t, fixture.reconcile(ctx, t), false, reasonUnderlayNotReady)

	healthy["isp"] = string(wanstate.HealthHealthy)
	fixture.writeHealth(t, healthy)
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")

	fixture.links.Replace(nil)
	absent := fixture.reconcile(ctx, t)
	requireTunnelRouting(t, absent, false, reasonTunnelLinkAbsent)
	if !absent.Routing["isp"].V4Ready {
		t.Fatalf("an absent tunnel link changed the underlay: %+v", absent.Routing["isp"])
	}

	fixture.links.Replace(fixture.applied)
	requireTunnelRouting(t, fixture.reconcile(ctx, t), true, "")
}
