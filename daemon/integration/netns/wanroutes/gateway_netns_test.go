//go:build netns

package wanroutes

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	kernelwanroutes "goodkind.io/mwan/core/kernel/wanroutes"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

func (fixture *tunnelRouteFixture) writeHealth(t *testing.T, states map[string]string) {
	t.Helper()
	members := make(map[string]wanstate.MemberHealth, len(states))
	for connectionID, state := range states {
		members[connectionID] = wanstate.MemberHealth{Verdict: wanstate.Health(state)}
	}
	fixture.store.SetHealth(members)
}

func (fixture *tunnelRouteFixture) reconcile(ctx context.Context, t *testing.T) wanstate.Snapshot {
	t.Helper()
	if err := fixture.module.Reconcile(ctx, fixture.module.Log); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return fixture.store.Snapshot()
}

func (fixture *tunnelRouteFixture) repairRequested(want string, window time.Duration) bool {
	expired := time.After(window)
	for {
		select {
		case reason := <-fixture.repairs:
			if reason == want {
				return true
			}
		case <-expired:
			return false
		}
	}
}

func tunnelEndpointRoutes(t *testing.T, tableID int) []netlink.Route {
	t.Helper()
	routes, err := netlink.RouteListFiltered(
		unix.AF_INET,
		&netlink.Route{Table: tableID},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		t.Fatalf("list table %d: %v", tableID, err)
	}
	var endpoints []netlink.Route
	for _, route := range routes {
		if route.Dst != nil && route.Dst.String() == tunnelRouteEndpoint {
			endpoints = append(endpoints, route)
		}
	}
	return endpoints
}

func requireTunnelEndpointRoute(t *testing.T, gateway string) netlink.Route {
	t.Helper()
	underlay, err := netlink.LinkByName(tunnelRouteUnderlay)
	if err != nil {
		t.Fatal(err)
	}
	endpoints := tunnelEndpointRoutes(t, tunnelRouteUnderTbl)
	if len(endpoints) != 1 || !endpoints[0].Gw.Equal(net.ParseIP(gateway)) ||
		endpoints[0].LinkIndex != underlay.Attrs().Index ||
		int(endpoints[0].Protocol) != netstate.TunnelEndpointRouteProtocol {
		t.Fatalf(
			"table %d endpoint routes = %+v, want %s via %s dev %s protocol %d",
			tunnelRouteUnderTbl,
			endpoints,
			tunnelRouteEndpoint,
			gateway,
			tunnelRouteUnderlay,
			netstate.TunnelEndpointRouteProtocol,
		)
	}
	for _, tableID := range []int{tunnelRouteTunnelTbl, tunnelRouteOtherTbl, unix.RT_TABLE_MAIN} {
		if misplaced := tunnelEndpointRoutes(t, tableID); len(misplaced) != 0 {
			t.Fatalf("table %d has endpoint routes %+v", tableID, misplaced)
		}
	}
	return endpoints[0]
}

func requireTunnelRouting(t *testing.T, snapshot wanstate.Snapshot, ready bool, reason string) {
	t.Helper()
	routing := snapshot.Routing[tunnelRouteID]
	if routing.V6Ready != ready || routing.V6Reason != reason || routing.V4Ready ||
		routing.V4Reason != "" {
		t.Fatalf(
			"tunnel routing = %+v, want IPv6 ready=%t reason=%q and no IPv4 family",
			routing,
			ready,
			reason,
		)
	}
	if other := snapshot.Routing["other"]; !other.V4Ready || other.V6Ready {
		t.Fatalf("other provider routing = %+v, want IPv4 ready and no IPv6 family", other)
	}
	if underlay := snapshot.Routing["isp"]; underlay.V6Ready {
		t.Fatalf("IPv4-only underlay reported IPv6 ready: %+v", underlay)
	}
}

type outerFrame struct {
	destinationMAC net.HardwareAddr
	source         netip.Addr
	destination    netip.Addr
}

func openTunnelRouteCapture(t *testing.T, iface string) int {
	t.Helper()
	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	protocol := uint16(unix.ETH_P_ALL<<8 | unix.ETH_P_ALL>>8)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(protocol))
	if err != nil {
		t.Fatalf("open capture on %s: %v", iface, err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(
		fd,
		&unix.SockaddrLinklayer{Protocol: protocol, Ifindex: link.Attrs().Index},
	); err != nil {
		t.Fatalf("bind capture to %s: %v", iface, err)
	}
	if err := unix.SetsockoptTimeval(
		fd,
		unix.SOL_SOCKET,
		unix.SO_RCVTIMEO,
		&unix.Timeval{Usec: 50000},
	); err != nil {
		t.Fatal(err)
	}
	return fd
}

func readOuterFrames(t *testing.T, fd int, window time.Duration, first bool) []outerFrame {
	t.Helper()
	const ethernetHeader, ipv4Header = 14, 20
	var frames []outerFrame
	buffer := make([]byte, 2048)
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		count, _, err := unix.Recvfrom(fd, buffer, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("capture read: %v", err)
		}
		if count < ethernetHeader+ipv4Header || buffer[12] != 0x08 || buffer[13] != 0x00 ||
			buffer[ethernetHeader+9] != ipProtocolIPv6InIPv4 {
			continue
		}
		source, _ := netip.AddrFromSlice(buffer[ethernetHeader+12 : ethernetHeader+16])
		destination, _ := netip.AddrFromSlice(buffer[ethernetHeader+16 : ethernetHeader+20])
		frames = append(
			frames,
			outerFrame{
				destinationMAC: bytes.Clone(buffer[:6]),
				source:         source,
				destination:    destination,
			},
		)
		if first {
			return frames
		}
	}
	return frames
}

func sendThroughTunnel(t *testing.T) {
	t.Helper()
	connection, err := net.DialTimeout(
		"udp6",
		net.JoinHostPort(tunnelRouteInnerPeer, "9"),
		time.Second,
	)
	if err != nil {
		t.Fatalf("dial through the tunnel: %v", err)
	}
	defer func() { _ = connection.Close() }()
	if _, err := connection.Write([]byte("tunnel-endpoint-route")); err != nil {
		t.Fatalf("send through the tunnel: %v", err)
	}
}

type tunnelRouteFixture struct {
	module      *kernelwanroutes.Module
	cfg         kernelwanroutes.Config
	store       *wanstate.Store
	links       *controller.OwnedLinkResults
	applied     []netstate.OwnedLinkResult
	repairs     chan string
	journalPath string
}

func openTunnelRouteJournal(t *testing.T, path string) *nlbackend.OwnedStaticReconciler {
	t.Helper()
	journal, err := nlbackend.NewOwnedStaticReconciler(
		path,
		nlbackend.JournalIO{Read: fsbackend.NewOS().ReadFile, Write: fsbackend.Write},
	)
	if err != nil {
		t.Fatalf("open the ownership journal: %v", err)
	}
	return journal
}

func addFixtureAddress(t *testing.T, iface string, address string) {
	t.Helper()
	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatalf("find interface %s: %v", iface, err)
	}
	parsedAddress, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatalf("parse address %s: %v", address, err)
	}
	if err := netlink.AddrReplace(link, parsedAddress); err != nil {
		t.Fatalf("assign address %s to %s: %v", address, iface, err)
	}
}

func addTunnelRouteProvider(
	t *testing.T,
	iface string,
	address string,
	gateway string,
	gatewayMAC string,
	metric int,
) {
	t.Helper()
	addDummyLink(t, iface)
	addFixtureAddress(t, iface, address)
	setTunnelRouteDefault(t, iface, gateway, metric, true)
	setTunnelRouteNeighbour(t, iface, gateway, gatewayMAC)
}

func setTunnelRouteNeighbour(t *testing.T, iface, gateway, gatewayMAC string) {
	t.Helper()
	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	hardware, err := net.ParseMAC(gatewayMAC)
	if err != nil {
		t.Fatal(err)
	}
	neighbour := &netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		State:        netlink.NUD_PERMANENT,
		IP:           net.ParseIP(gateway),
		HardwareAddr: hardware,
	}
	if err := netlink.NeighSet(neighbour); err != nil {
		t.Fatalf("neighbour %s on %s: %v", gateway, iface, err)
	}
}

func replaceTunnelRouteDefault(t *testing.T, iface, gateway string, metric int) {
	t.Helper()
	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Gw:        net.ParseIP(gateway),
		Priority:  metric,
		Table:     unix.RT_TABLE_MAIN,
	}
	if err := netlink.RouteReplace(route); err != nil {
		t.Fatalf("replace the main default on %s with %s: %v", iface, gateway, err)
	}
}

func setTunnelRouteDefault(t *testing.T, iface, gateway string, metric int, present bool) {
	t.Helper()
	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Gw:        net.ParseIP(gateway),
		Priority:  metric,
		Table:     unix.RT_TABLE_MAIN,
	}
	if present {
		err = netlink.RouteAdd(route)
	} else {
		route.Dst = &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
		err = netlink.RouteDel(route)
	}
	if err != nil {
		t.Fatalf("main default via %s on %s present=%t: %v", gateway, iface, present, err)
	}
}

func newTunnelRouteFixture(ctx context.Context, t *testing.T) *tunnelRouteFixture {
	t.Helper()
	fixture := &tunnelRouteFixture{
		store:       wanstate.New(),
		links:       &controller.OwnedLinkResults{},
		repairs:     make(chan string, 256),
		journalPath: filepath.Join(t.TempDir(), "owned-addresses.json"),
	}
	cfg := tunnelRouteConfig(true)
	created, err := kernelwanroutes.New(cfg, nlbackend.NewRoutingBackend())
	if err != nil {
		t.Fatal(err)
	}
	fixture.module = created
	fixture.cfg = cfg
	env := testEnvWithStore(fixture.store)
	env.OwnedLinks = fixture.links
	env.TunnelEndpointRoutes = openTunnelRouteJournal(t, fixture.journalPath)
	env.StartMonitor = nlbackend.MonitorFactory()
	env.RequestReconcile = func(reason string) { fixture.repairs <- reason }
	fixture.module.InitBase(env, "module", moduleName)

	addDummyLink(t, tunnelRouteInternal)
	addFixtureAddress(t, tunnelRouteInternal, "198.18.0.1/29")
	addTunnelRouteProvider(
		t,
		tunnelRouteUnderlay,
		tunnelRouteLocal+"/24",
		tunnelRouteGateway,
		tunnelRouteUnderMAC,
		tunnelRouteUnderMetric,
	)
	addTunnelRouteProvider(
		t,
		tunnelRouteOther,
		"203.0.113.2/29",
		tunnelRouteOtherGW,
		tunnelRouteOtherMAC,
		tunnelRouteOtherMetric,
	)

	reconciler, err := nlbackend.NewOwnedLinkReconciler(
		filepath.Join(t.TempDir(), "links.json"),
		nlbackend.JournalIO{Read: fsbackend.NewOS().ReadFile, Write: fsbackend.Write},
	)
	if err != nil {
		t.Fatal(err)
	}
	fixture.applied, err = reconciler.Reconcile(
		ctx,
		fixture.module.Log,
		[]interfaceintent.Connection{
			{ID: "isp", Name: tunnelRouteUnderlay, Owner: interfaceintent.OwnerExternal},
			{
				ID:    tunnelRouteID,
				Name:  tunnelRouteIface,
				Owner: interfaceintent.OwnerMWAN,
				Link: &interfaceintent.Link{
					Kind:   interfaceintent.KindTunnel,
					Tunnel: tunnelRouteIntent(),
				},
			},
		},
		nil,
	)
	if err != nil {
		t.Fatalf("create the tunnel: %v", err)
	}
	fixture.links.Replace(fixture.applied)
	if result, found := fixture.links.Get(tunnelRouteID); !found ||
		result.Status != netstate.OwnedLinkReady {
		t.Fatalf("tunnel link result = %+v (found=%t)", result, found)
	}
	addFixtureAddress(t, tunnelRouteIface, "2001:db8:6::2/64")
	innerDefault := netstate.RouteSpec{
		Family:  familyV6,
		Dest:    "default",
		Via:     tunnelRouteInnerGW,
		Dev:     tunnelRouteIface,
		TableID: unix.RT_TABLE_MAIN,
	}
	if err := nlbackend.ReconcileTableDefault(ctx, fixture.module.Log, innerDefault); err != nil {
		t.Fatalf("tunnel default route: %v", err)
	}
	translations := make(map[string]wanstate.MemberTranslation, len(cfg.WANs))
	for _, wan := range cfg.WANs {
		translations[wan.Key()] = wanstate.MemberTranslation{
			V4: wanstate.FamilyTranslation{Ready: wan.TranslationV4 != nil},
			V6: wanstate.FamilyTranslation{Ready: wan.TranslationV6 != nil},
		}
	}
	fixture.store.SetTranslation(translations)
	fixture.writeHealth(
		t,
		map[string]string{
			"isp":         string(wanstate.HealthHealthy),
			"other":       string(wanstate.HealthHealthy),
			tunnelRouteID: string(wanstate.HealthHealthy),
		},
	)
	return fixture
}

// enterPrivateNetworkNamespace locks the test goroutine to its OS thread and
// moves that thread into a new, empty network namespace, so the links, routes
// and rules the test creates never reach the host. The thread is never unlocked
// because a goroutine that exits while locked takes its thread with it, so no
// other test ever runs in the namespace. A missing privilege fails the test
// rather than skipping it.
func enterPrivateNetworkNamespace(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatalf(
			"unshare a network namespace (needs CAP_SYS_ADMIN, and CAP_NET_ADMIN for the links): %v",
			err,
		)
	}
}

// providerLink is one dummy provider link with its addresses and the default
// gateways the main table routes through it. Each provider's main-table
// defaults carry their own metric, because two defaults with the same metric
// share one route slot and the second write replaces the first.
type providerLink struct {
	iface     string
	addresses []string
	gatewayV4 string
	gatewayV6 string
	metric    int
}

// presentProviders are ISP 1's and Webpass's links from testConfig. Monkeybrains'
// link, mbrains0, is never created.
var presentProviders = []providerLink{
	{
		iface:     "isp0",
		addresses: []string{"192.0.2.10/24", "2001:db8:1::10/64"},
		gatewayV4: "192.0.2.1",
		gatewayV6: "2001:db8:1::1",
		metric:    100,
	},
	{
		iface:     "webpass0",
		addresses: []string{"203.0.113.2/29", "2001:db8:2::10/64"},
		gatewayV4: "203.0.113.1",
		gatewayV6: "2001:db8:2::1",
		metric:    200,
	},
}

func addDummyLink(t *testing.T, iface string) {
	t.Helper()
	attributes := netlink.NewLinkAttrs()
	attributes.Name = iface
	link := &netlink.Dummy{LinkAttrs: attributes}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatalf("add dummy link %s: %v", iface, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("set %s up: %v", iface, err)
	}
}

// buildProviderLinks creates the links, addresses, and default routes that the
// provider configurations require.
func buildProviderLinks(ctx context.Context, t *testing.T, module *namespaceModule) {
	t.Helper()
	addDummyLink(t, module.cfg.InternalInterfaces[0])
	addFixtureAddress(t, module.cfg.InternalInterfaces[0], "10.250.250.1/29")
	for _, provider := range presentProviders {
		addDummyLink(t, provider.iface)
		for _, address := range provider.addresses {
			addFixtureAddress(t, provider.iface, address)
		}
		gateways := []struct{ family, via string }{
			{familyV4, provider.gatewayV4},
			{familyV6, provider.gatewayV6},
		}
		for _, gateway := range gateways {
			mainDefault := netstate.RouteSpec{
				Family:   gateway.family,
				Dest:     "default",
				Via:      gateway.via,
				Dev:      provider.iface,
				TableID:  unix.RT_TABLE_MAIN,
				Metric:   provider.metric,
				Protocol: 0,
			}
			if err := nlbackend.ReconcileTableDefault(ctx, module.Log, mainDefault); err != nil {
				t.Fatalf("main default %s via %s: %v", provider.iface, gateway.via, err)
			}
		}
	}
}

// newNamespaceModule wires a module whose every kernel read and write is the
// real netif implementation. No health verdicts are recorded in the store, so
// every provider reads healthy.
func newNamespaceModule(t *testing.T, store *wanstate.Store) *namespaceModule {
	t.Helper()
	cfg := testConfig()
	store.SetTranslation(readyTranslations(cfg))
	module, err := kernelwanroutes.New(cfg, nlbackend.NewRoutingBackend())
	if err != nil {
		t.Fatal(err)
	}
	module.InitBase(testEnvWithStore(store), "module", moduleName)
	return &namespaceModule{Module: module, cfg: cfg}
}

type installedRule struct {
	family   string
	priority int
	tableID  int
}

// providerRules reads the kernel's rules that point at a provider table.
func providerRules(ctx context.Context, t *testing.T, module *namespaceModule) map[installedRule]bool {
	t.Helper()
	providerTables := map[int]bool{}
	for _, wan := range module.cfg.WANs {
		providerTables[wan.TableID] = true
	}
	installed := map[installedRule]bool{}
	for _, family := range []string{familyV4, familyV6} {
		rules, err := nlbackend.ListRules(ctx, module.Log, family)
		if err != nil {
			t.Fatalf("list %s rules: %v", family, err)
		}
		for _, rule := range rules {
			if providerTables[rule.TableID] {
				installed[installedRule{
					family:   family,
					priority: rule.Priority,
					tableID:  rule.TableID,
				}] = true
			}
		}
	}
	return installed
}

func expectedRules(rules []netstate.DesiredRule, tableIDs ...int) map[installedRule]bool {
	expected := map[installedRule]bool{}
	for _, rule := range rules {
		for _, tableID := range tableIDs {
			if rule.TableID == tableID {
				expected[installedRule{
					family:   rule.Family,
					priority: rule.Priority,
					tableID:  tableID,
				}] = true
			}
		}
	}
	return expected
}

// tableGateways reads the gateway of every routed entry in one provider table.
func tableGateways(ctx context.Context, t *testing.T, module *kernelwanroutes.Module, tableID int) []string {
	t.Helper()
	var gateways []string
	for _, family := range []string{familyV4, familyV6} {
		routes, err := nlbackend.ListTableRoutes(ctx, module.Log, family, tableID)
		if err != nil {
			t.Fatalf("list table %d %s routes: %v", tableID, family, err)
		}
		for _, route := range routes {
			if route.Via != "" {
				gateways = append(gateways, route.Via+" dev "+route.Dev)
			}
		}
	}
	return gateways
}

// reconcileWithMonkeybrainsMissing runs one pass and checks everything a pass
// with the Monkeybrains link absent must leave in the kernel: ISP 1's and
// Webpass's rules and table defaults, no Monkeybrains rule or default, and an
// error that names only Monkeybrains.
func reconcileWithMonkeybrainsMissing(
	ctx context.Context,
	t *testing.T,
	module *namespaceModule,
	store *wanstate.Store,
) {
	t.Helper()
	err := module.Reconcile(ctx, module.Log)
	if err == nil {
		t.Fatal("Reconcile returned nil, want an error naming the missing monkeybrains link")
	}
	errorLines := strings.Split(err.Error(), "\n")
	wantLines := []string{
		`monkeybrains inet default gateway: gateway for inet on mbrains0: link "mbrains0": Link not found`,
		`monkeybrains inet6 default gateway: gateway for inet6 on mbrains0: link "mbrains0": Link not found`,
	}
	if !reflect.DeepEqual(errorLines, wantLines) {
		t.Fatalf("Reconcile error lines\ngot:  %q\nwant: %q", errorLines, wantLines)
	}

	wantRules := expectedRules(allHealthyRules(module.cfg), 100, 200)
	if got := providerRules(ctx, t, module); !reflect.DeepEqual(got, wantRules) {
		t.Fatalf("kernel provider rules\ngot:  %v\nwant: %v", got, wantRules)
	}
	wantGateways := map[int][]string{
		100: {"192.0.2.1 dev isp0", "2001:db8:1::1 dev isp0"},
		200: {"203.0.113.1 dev webpass0", "2001:db8:2::1 dev webpass0"},
		300: nil,
	}
	for tableID, want := range wantGateways {
		if got := tableGateways(ctx, t, module.Module, tableID); !reflect.DeepEqual(got, want) {
			t.Fatalf("table %d gateways = %q, want %q", tableID, got, want)
		}
	}

	routing := store.Snapshot().Routing
	wantCarrying := map[string]bool{"isp1": true, "webpass": true, "monkeybrains": false}
	for name, carrying := range wantCarrying {
		if routing[name].Carrying != carrying {
			t.Fatalf("%s carrying = %v, want %v", name, routing[name].Carrying, carrying)
		}
	}
}

// TestReconcileSteersPastAMissingLink runs a pass in a private network
// namespace where ISP 1's and Webpass's links exist with default routes and
// Monkeybrains' link does not.
func TestReconcileSteersPastAMissingLink(t *testing.T) {
	t.Parallel()
	enterPrivateNetworkNamespace(t)

	ctx := context.Background()
	store := wanstate.New()
	module := newNamespaceModule(t, store)
	buildProviderLinks(ctx, t, module)

	reconcileWithMonkeybrainsMissing(ctx, t, module, store)
}

// TestReconcileRemovesAMissingProvidersRules installs Monkeybrains' rules from
// an earlier pass before its link disappears. The next pass must remove them
// while installing the present providers' rules.
func TestReconcileRemovesAMissingProvidersRules(t *testing.T) {
	t.Parallel()
	enterPrivateNetworkNamespace(t)

	ctx := context.Background()
	store := wanstate.New()
	module := newNamespaceModule(t, store)
	buildProviderLinks(ctx, t, module)
	var earlierRules []netstate.DesiredRule
	for _, rule := range allHealthyRules(module.cfg) {
		if rule.TableID == 300 {
			earlierRules = append(earlierRules, rule)
		}
	}
	if err := nlbackend.ReconcileRules(ctx, module.Log, earlierRules); err != nil {
		t.Fatalf("install monkeybrains rules: %v", err)
	}
	if got, want := providerRules(ctx, t, module), expectedRules(
		earlierRules,
		300,
	); !reflect.DeepEqual(got, want) {
		t.Fatalf("kernel rules before the pass = %v, want the monkeybrains rules %v", got, want)
	}

	reconcileWithMonkeybrainsMissing(ctx, t, module, store)
}

func TestReconcileRemovesOnlyTheUnreadyFamilyDefault(t *testing.T) {
	t.Parallel()
	enterPrivateNetworkNamespace(t)
	ctx := context.Background()
	store := wanstate.New()
	module := newNamespaceModule(t, store)
	module.cfg.WANs = module.cfg.WANs[:2]
	if err := module.Reconfigure(ctx, module.cfg); err != nil {
		t.Fatal(err)
	}
	buildProviderLinks(ctx, t, module)
	assertFamilyDefault := func(family string, wantGateway string) {
		t.Helper()
		routes, err := nlbackend.ListTableRoutes(ctx, module.Log, family, 100)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, route := range routes {
			if route.Dest == "default" {
				got = route.Via
			}
		}
		if got != wantGateway {
			t.Fatalf("%s table 100 default = %q, want %q", family, got, wantGateway)
		}
	}
	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	assertFamilyDefault(familyV4, "192.0.2.1")
	assertFamilyDefault(familyV6, "2001:db8:1::1")
	translations := readyTranslations(module.cfg)
	isp1 := translations["isp1"]
	isp1.V6.Ready = false
	translations["isp1"] = isp1
	store.SetTranslation(translations)
	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	assertFamilyDefault(familyV4, "192.0.2.1")
	assertFamilyDefault(familyV6, "")
	rules := providerRules(ctx, t, module)
	if !rules[installedRule{family: familyV4, priority: 100, tableID: 100}] {
		t.Fatal("IPv4 routing rule disappeared during IPv6 readiness loss")
	}
	if rules[installedRule{family: familyV6, priority: 100, tableID: 100}] {
		t.Fatal("IPv6 routing rule survived readiness loss")
	}
	isp1.V6.Ready = true
	translations["isp1"] = isp1
	store.SetTranslation(translations)
	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	assertFamilyDefault(familyV6, "2001:db8:1::1")
	module.cfg.WANs[0].TranslationV6 = nil
	if err := module.Reconfigure(ctx, module.cfg); err != nil {
		t.Fatal(err)
	}
	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	assertFamilyDefault(familyV4, "192.0.2.1")
	assertFamilyDefault(familyV6, "")
}

func TestReconcileExcludesFamilyWithConflictingDefault(t *testing.T) {
	t.Parallel()
	enterPrivateNetworkNamespace(t)
	ctx := context.Background()
	store := wanstate.New()
	module := newNamespaceModule(t, store)
	module.cfg.WANs = module.cfg.WANs[:2]
	module.cfg.WANs[1].Tier = 1

	const secondInternal = "vmbr251"
	firstInternal := module.cfg.InternalInterfaces[0]
	module.cfg.InternalInterfaces = append(module.cfg.InternalInterfaces, secondInternal)
	if err := module.Reconfigure(ctx, module.cfg); err != nil {
		t.Fatal(err)
	}
	buildProviderLinks(ctx, t, module)
	addDummyLink(t, secondInternal)

	assertFallbackInterfaces := func(want ...string) {
		t.Helper()
		rules, err := nlbackend.ListRules(ctx, module.Log, familyV6)
		if err != nil {
			t.Fatalf("list IPv6 rules: %v", err)
		}

		var got []string
		for _, rule := range rules {
			if rule.Priority != catchAllPriority {
				continue
			}
			if rule.TableID != 200 {
				t.Errorf(
					"IPv6 fallback rule for %s selects table %d, want 200",
					rule.IifName,
					rule.TableID,
				)
			}
			got = append(got, rule.IifName)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("IPv6 fallback rule interfaces = %q, want %q", got, want)
		}
	}

	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName("webpass0")
	if err != nil {
		t.Fatal(err)
	}
	conflict := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Table:     100,
		Family:    netlink.FAMILY_V6,
		Gw:        net.ParseIP("2001:db8:2::1"),
		Priority:  77,
	}
	if err := netlink.RouteAdd(conflict); err != nil {
		t.Fatal(err)
	}
	if err := module.Reconcile(ctx, module.Log); err == nil ||
		!strings.Contains(err.Error(), "default route differs") {
		t.Fatalf("Reconcile = %v, want conflicting default verification error", err)
	}
	routing := store.Snapshot().Routing
	if routing["isp1"].V6Ready || !routing["isp1"].V4Ready || !routing["webpass"].V6Ready ||
		!routing["webpass"].Carrying {
		t.Fatalf("failed IPv6 route did not select the healthy fallback: %+v", routing)
	}
	rules := providerRules(ctx, t, module)
	if rules[installedRule{family: familyV6, priority: 100, tableID: 100}] {
		t.Fatalf("failed IPv6 route still selected by policy rules: %+v", rules)
	}
	assertFallbackInterfaces(firstInternal, secondInternal)

	module.cfg.InternalInterfaces = module.cfg.InternalInterfaces[:1]
	if err := module.Reconfigure(ctx, module.cfg); err != nil {
		t.Fatal(err)
	}
	if err := module.Reconcile(ctx, module.Log); err == nil ||
		!strings.Contains(err.Error(), "default route differs") {
		t.Fatalf(
			"Reconcile after removing an internal interface = %v, want conflicting default verification error",
			err,
		)
	}
	assertFallbackInterfaces(firstInternal)

	if err := netlink.RouteDel(conflict); err != nil {
		t.Fatal(err)
	}
	if err := module.Reconcile(ctx, module.Log); err != nil {
		t.Fatal(err)
	}
	if !store.Snapshot().Routing["isp1"].V6Ready {
		t.Fatal("IPv6 readiness did not recover after the conflict was removed")
	}
	assertFallbackInterfaces()
}
