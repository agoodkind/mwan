//go:build linux && netns

package bgp_test

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/internal/bgp"
	"goodkind.io/mwan/gateway/internal/netif"
)

const nextHopChildEnv = "MWAN_BGP_NEXT_HOP_CHILD"

func nextHopNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(nextHopChildEnv) == "1" {
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("network namespace requires root")
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), nextHopChildEnv+"=1")
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated next hop test: %v: %s", err, output)
	}
	return false
}

func addNextHopRoute(
	t *testing.T,
	link netlink.Link,
	table int,
	destination netip.Prefix,
	gateway netip.Addr,
) {
	t.Helper()
	network := &net.IPNet{
		IP:   net.IP(destination.Addr().AsSlice()),
		Mask: net.CIDRMask(destination.Bits(), destination.Addr().BitLen()),
	}
	route := &netlink.Route{Table: table, Dst: network, LinkIndex: link.Attrs().Index}
	if gateway.IsValid() {
		route.Gw = net.IP(gateway.AsSlice())
	}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("add the route %v: %v", route, err)
	}
}

func TestFIBResolvesNextHopOnlyWithOption(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}
	link := addDummyLink(t, "bgpint0", "2001:db8:ffff::1/64")
	nextHop := netip.MustParseAddr("2001:db8:ffff::2")
	neighbor := netip.MustParseAddr("2001:db8:ffff::3")
	speakerPrefix := netip.MustParsePrefix("2001:db8:5::/48")
	sessionPrefix := netip.MustParsePrefix("2001:db8:6::/48")
	host := netip.PrefixFrom(nextHop, nextHop.BitLen())
	addNextHopRoute(t, link, sessionRouteTable, host, netip.Addr{})
	addNextHopRoute(t, link, unix.RT_TABLE_MAIN, host, neighbor)

	speakerFIB := bgp.NewFIB(
		bgp.FIBConfig{Tables: []int{sessionRouteTable}, InternalIface: link.Attrs().Name},
		sessionLogger(),
	)
	applyFIB(
		t,
		speakerFIB,
		bgp.PathEvent{Peer: "internal", Prefix: speakerPrefix, NextHop: nextHop},
	)
	assertKernelRoute(t, speakerPrefix, link, nextHop, kernelDefaultIPv6Metric)

	sessionFIB := bgp.NewFIB(
		bgp.FIBConfig{
			Tables: []int{
				sessionRouteTable,
			},
			InternalIface:  link.Attrs().Name,
			Metric:         sessionRouteMetric,
			ResolveNextHop: true,
		},
		sessionLogger(),
	)
	applyFIB(
		t,
		sessionFIB,
		bgp.PathEvent{Peer: "external", Prefix: sessionPrefix, NextHop: nextHop},
	)
	assertKernelRoute(t, sessionPrefix, link, neighbor, sessionRouteMetric)
}

func TestFIBResolvesLinkLocalNextHopOnInternalInterface(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}

	wan := addDummyLink(t, "bgpwan0", "fe80::1/64")
	internal := addDummyLink(t, "bgpint0", "fe80::1/64")
	nextHop := netip.MustParseAddr("fe80::2")
	learned := netip.MustParsePrefix("fd00:10:1::/64")
	addNextHopRoute(
		t,
		wan,
		unix.RT_TABLE_MAIN,
		netip.PrefixFrom(nextHop, nextHop.BitLen()),
		netip.Addr{},
	)
	fib := bgp.NewFIB(
		bgp.FIBConfig{
			Tables:           []int{unix.RT_TABLE_MAIN, sessionRouteTable, sessionRouteTable + 1},
			InternalIface:    internal.Attrs().Name,
			ProviderNextHops: true,
		},
		sessionLogger(),
	)
	applyFIB(t, fib, bgp.PathEvent{Peer: "internal", Prefix: learned, NextHop: nextHop})
	assertProviderRoute(t, learned, nextHop, true)
	assertNextHopDependency(t, nextHop, true)
}

func TestFIBKeepsDistinctRouterNextHops(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}
	recursive := netip.MustParseAddr("2001:db8:edd::3")
	host := netip.PrefixFrom(recursive, recursive.BitLen())
	link, fib, first, second := providerFIBFixture(t, netif.OwnedRoute{Destination: host})
	assertProviderRoute(t, first.Prefix, first.NextHop, true)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)

	static := &netlink.Route{
		Table:     unix.RT_TABLE_MAIN,
		Dst:       &net.IPNet{IP: recursive.AsSlice(), Mask: net.CIDRMask(128, 128)},
		Gw:        second.NextHop.AsSlice(),
		LinkIndex: link.Attrs().Index,
		Protocol:  netif.OwnedStaticRouteProtocol,
	}
	if err := netlink.RouteAdd(static); err != nil {
		t.Fatalf("install the configured route to BGP next hop %s: %v", recursive, err)
	}
	applyFIB(t, fib, bgp.PathEvent{Peer: second.Peer, Prefix: first.Prefix, NextHop: recursive})
	assertProviderRoute(t, first.Prefix, second.NextHop, true)
	if err := fib.Apply(
		t.Context(),
		bgp.PathEvent{
			Peer:      first.Peer,
			Prefix:    first.Prefix,
			Withdrawn: true,
		},
	); err != nil {
		t.Fatalf("withdraw the old peer route: %v", err)
	}
	assertProviderRoute(t, first.Prefix, second.NextHop, true)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)

	fib.ArmSweep()
	if err := fib.SweepStale(t.Context()); err != nil {
		t.Fatalf("sweep with configured next-hop route: %v", err)
	}
	if err := netlink.RouteDel(static); err != nil {
		t.Fatalf("remove the route to BGP next hop %s: %v", recursive, err)
	}
	if _, err := fib.Refresh(t.Context()); err == nil {
		t.Fatal("refresh did not report the unresolved BGP next hop")
	}
	assertProviderRoute(t, first.Prefix, second.NextHop, false)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)
}

func TestFIBResolvesNextHopViaLearnedPrefix(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}

	_, fib, first, second := providerFIBFixture(t)
	dependent := first
	dependent.NextHop = netip.MustParseAddr("2001:db8:50::2")
	covering := bgp.PathEvent{
		Peer:    "router-c",
		Prefix:  netip.MustParsePrefix("2001:db8:50::/64"),
		NextHop: second.NextHop,
	}
	if err := fib.Apply(t.Context(), dependent); err == nil {
		t.Fatal("installed a next hop before its covering route")
	}
	assertProviderRoute(t, dependent.Prefix, first.NextHop, false)
	applyFIB(t, fib, covering)
	assertProviderRoute(t, dependent.Prefix, second.NextHop, true)

	covering.NextHop = first.NextHop
	applyFIB(t, fib, covering)
	assertProviderRoute(t, dependent.Prefix, first.NextHop, true)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)

	cycle := covering
	cycle.NextHop = first.Prefix.Addr().Next()
	if err := fib.Apply(t.Context(), cycle); err == nil {
		t.Fatal("accepted a cycle between two BGP next hops")
	}
	assertProviderRoute(t, dependent.Prefix, first.NextHop, false)
	assertProviderRoute(t, covering.Prefix, first.NextHop, false)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)

	applyFIB(t, fib, covering)
	assertProviderRoute(t, dependent.Prefix, first.NextHop, true)
	if err := fib.WithdrawPeer(t.Context(), covering.Peer); err != nil {
		t.Fatalf("withdraw covering path: %v", err)
	}
	assertProviderRoute(t, dependent.Prefix, first.NextHop, false)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)
	assertNextHopDependency(t, first.NextHop, false)
	assertNextHopDependency(t, second.NextHop, true)
}

func TestFIBWithdrawsOneRouterWithoutRemovingAnother(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}
	link, fib, first, second := providerFIBFixture(t)
	foreign := &netlink.Route{
		Table:     sessionRouteTable,
		Dst:       &net.IPNet{IP: first.Prefix.Addr().AsSlice(), Mask: net.CIDRMask(64, 128)},
		LinkIndex: link.Attrs().Index,
		Protocol:  unix.RTPROT_STATIC,
		Priority:  4096,
	}
	if err := netlink.RouteAdd(foreign); err != nil {
		t.Fatalf("install unrelated route: %v", err)
	}
	if err := fib.WithdrawPeer(t.Context(), first.Peer); err != nil {
		t.Fatalf("withdraw peer %s: %v", first.Peer, err)
	}
	assertProviderRoute(t, first.Prefix, first.NextHop, false)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)
	assertNextHopDependency(t, first.NextHop, false)
	assertNextHopDependency(t, second.NextHop, true)
	routes, err := netlink.RouteListFiltered(
		unix.AF_INET6,
		foreign,
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST|netlink.RT_FILTER_PROTOCOL,
	)
	if err != nil || len(routes) != 1 || routes[0].Priority != foreign.Priority {
		t.Fatalf("foreign route after withdrawal = %v, error = %v", routes, err)
	}
}

func TestFIBRetainsSharedNextHopDependencies(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}
	_, fib, first, second := providerFIBFixture(t)
	second.NextHop = first.NextHop
	applyFIB(t, fib, second)
	assertNextHopDependency(t, first.NextHop, true)
	assertNextHopDependency(t, netip.MustParseAddr("2001:db8:ffff::3"), false)

	if err := fib.WithdrawPeer(t.Context(), first.Peer); err != nil {
		t.Fatalf("withdraw the first peer: %v", err)
	}
	fib.ArmSweep()
	if err := fib.SweepStale(t.Context()); err != nil {
		t.Fatalf("sweep after withdrawing the first peer: %v", err)
	}
	assertNextHopDependency(t, first.NextHop, true)
	assertProviderRoute(t, second.Prefix, first.NextHop, true)

	if err := fib.WithdrawPeer(t.Context(), second.Peer); err != nil {
		t.Fatalf("withdraw the second peer: %v", err)
	}
	assertNextHopDependency(t, first.NextHop, false)
}

func providerFIBFixture(
	t *testing.T,
	configuredRoutes ...netif.OwnedRoute,
) (netlink.Link, *bgp.FIB, bgp.PathEvent, bgp.PathEvent) {
	t.Helper()
	link := addDummyLink(t, "bgpint0", "2001:db8:ffff::1/64")
	fib := bgp.NewFIB(
		bgp.FIBConfig{
			Tables: []int{
				unix.RT_TABLE_MAIN,
				sessionRouteTable,
				sessionRouteTable + 1,
			},
			InternalIface:       link.Attrs().Name,
			ProviderNextHops:    true,
			ProtectedMainRoutes: configuredRoutes,
		},
		sessionLogger(),
	)
	first := bgp.PathEvent{
		Peer:    "router-a",
		Prefix:  netip.MustParsePrefix("fd00:10:1::/64"),
		NextHop: netip.MustParseAddr("2001:db8:ffff::2"),
	}
	second := bgp.PathEvent{
		Peer:    "router-b",
		Prefix:  netip.MustParsePrefix("fd00:10:2::/64"),
		NextHop: netip.MustParseAddr("2001:db8:ffff::3"),
	}
	applyFIB(t, fib, first)
	applyFIB(t, fib, second)

	return link, fib, first, second
}

func assertProviderRoute(t *testing.T, prefix netip.Prefix, gateway netip.Addr, want bool) {
	t.Helper()
	for _, table := range []int{unix.RT_TABLE_MAIN, sessionRouteTable, sessionRouteTable + 1} {
		routes := listProviderRoutes(t, prefix, table)
		found := false
		for _, route := range routes {
			if route.Protocol != unix.RTPROT_BGP {
				continue
			}
			if !want || !route.Gw.Equal(gateway.AsSlice()) {
				t.Fatalf("table %d: unexpected BGP route %v", table, route)
			}
			found = true
		}
		if found != want {
			t.Fatalf(
				"table %d: BGP route %s via %s present=%t, want %t",
				table,
				prefix,
				gateway,
				found,
				want,
			)
		}
	}
}

func assertNextHopDependency(t *testing.T, hop netip.Addr, want bool) {
	t.Helper()
	prefix := netip.PrefixFrom(hop, hop.BitLen())
	for _, table := range []int{sessionRouteTable, sessionRouteTable + 1} {
		routes := listProviderRoutes(t, prefix, table)
		if got := len(routes) > 0; got != want {
			t.Fatalf("table %d: next-hop route %s present=%t, want %t", table, prefix, got, want)
		}
		for _, route := range routes {
			if route.Gw != nil {
				t.Fatalf("table %d: next-hop route is not on link: %v", table, route)
			}
		}
	}
}

func listProviderRoutes(t *testing.T, prefix netip.Prefix, table int) []netlink.Route {
	t.Helper()
	filter := &netlink.Route{
		Table: table,
		Dst: &net.IPNet{
			IP:   prefix.Addr().AsSlice(),
			Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
		},
	}
	routes, err := netlink.RouteListFiltered(
		unix.AF_INET6,
		filter,
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST,
	)
	if err != nil {
		t.Fatalf("list table %d routes for %s: %v", table, prefix, err)
	}

	return routes
}

func TestFIBRefreshKeepsCoveringRouteAndRestoresMissingRoute(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}
	link := addDummyLink(t, "bgpint0", "2001:db8:ffff::1/64")
	neighbor := netip.MustParseAddr("2001:db8:ffff::3")
	covering := netip.MustParsePrefix("2001:db8:50::/64")
	nextHop := netip.MustParseAddr("2001:db8:50::1")
	addNextHopRoute(t, link, unix.RT_TABLE_MAIN, covering, neighbor)
	learnedFilter := &netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_BGP}
	fib := bgp.NewFIB(
		bgp.FIBConfig{
			Tables: []int{
				unix.RT_TABLE_MAIN,
			},
			InternalIface:  link.Attrs().Name,
			Metric:         sessionRouteMetric,
			ResolveNextHop: true,
		},
		sessionLogger(),
	)
	applyFIB(t, fib, bgp.PathEvent{Peer: "external", Prefix: covering, NextHop: nextHop})
	refresh := func() {
		t.Helper()
		rejected, err := fib.Refresh(t.Context())
		if err != nil || len(rejected) != 0 {
			t.Fatalf("refresh rejected %v with error %v, want no rejection", rejected, err)
		}
		routes, err := netlink.RouteListFiltered(
			unix.AF_INET6,
			learnedFilter,
			netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL,
		)
		if err != nil || len(routes) != 1 || !routes[0].Gw.Equal(net.IP(neighbor.AsSlice())) ||
			routes[0].Priority != sessionRouteMetric {
			t.Fatalf(
				"BGP routes = %v (%v), want one route to %s through %s",
				routes,
				err,
				covering,
				neighbor,
			)
		}
	}
	refresh()
	refresh()

	learned, err := netlink.RouteListFiltered(
		unix.AF_INET6,
		learnedFilter,
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL,
	)
	if err != nil || len(learned) != 1 {
		t.Fatalf("BGP routes = %v (%v), want one route", learned, err)
	}
	if err := netlink.RouteDel(&learned[0]); err != nil {
		t.Fatalf("delete the learned route: %v", err)
	}
	refresh()
}
