//go:build netns

package bgp_test

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/daemon/internal/bgp"
)

const (
	sessionRouteTable  = 100
	sessionRouteMetric = 50
	// The kernel stores an IPv6 route added without a metric at metric 1024.
	kernelDefaultIPv6Metric = 1024
)

func addDummyLink(t *testing.T, name string, addresses ...string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: name},
	}); err != nil {
		t.Fatalf("add link %s: %v", name, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("find link %s: %v", name, err)
	}
	for _, address := range addresses {
		parsed, err := netlink.ParseAddr(address)
		if err != nil {
			t.Fatalf("parse address %s: %v", address, err)
		}
		if parsed.IP.To4() == nil {
			// A tentative address cannot be a TCP source address. Duplicate address
			// detection maintains a new address's tentative state.
			parsed.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrAdd(link, parsed); err != nil {
			t.Fatalf("add address %s to %s: %v", address, name, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("set link %s up: %v", name, err)
	}
	return link
}

// The kernel reports the default route without a destination.
func kernelRoute(t *testing.T, prefix netip.Prefix, link netlink.Link) (netlink.Route, bool) {
	t.Helper()
	family := unix.AF_INET6
	defaultDestination := "::/0"
	if prefix.Addr().Is4() {
		family = unix.AF_INET
		defaultDestination = "0.0.0.0/0"
	}
	filter := &netlink.Route{Table: sessionRouteTable}
	routes, err := netlink.RouteListFiltered(family, filter, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("list table %d routes: %v", sessionRouteTable, err)
	}
	for _, route := range routes {
		destination := defaultDestination
		if route.Dst != nil {
			destination = route.Dst.String()
		}
		if destination == prefix.String() && route.LinkIndex == link.Attrs().Index {
			return route, true
		}
	}
	return netlink.Route{}, false
}

func hasKernelRoute(t *testing.T, prefix netip.Prefix, link netlink.Link) bool {
	t.Helper()
	_, found := kernelRoute(t, prefix, link)
	return found
}

func assertKernelRoute(
	t *testing.T,
	prefix netip.Prefix,
	link netlink.Link,
	gateway netip.Addr,
	metric int,
	protocol int,
) {
	t.Helper()
	route, found := kernelRoute(t, prefix, link)
	if !found {
		t.Fatalf("kernel route for %s on %s is missing", prefix, link.Attrs().Name)
	}
	if int(route.Protocol) != protocol {
		t.Errorf("route %s protocol = %d, want %d", prefix, route.Protocol, protocol)
	}
	if !route.Gw.Equal(net.IP(gateway.AsSlice())) {
		t.Errorf("route %s gateway = %s, want %s", prefix, route.Gw, gateway)
	}
	if route.Priority != metric {
		t.Errorf("route %s metric = %d, want %d", prefix, route.Priority, metric)
	}
}

func assertNoKernelRoute(t *testing.T, prefix netip.Prefix, link netlink.Link) {
	t.Helper()
	if route, found := kernelRoute(t, prefix, link); found {
		t.Fatalf("kernel route for %s on %s = %v, want none", prefix, link.Attrs().Name, route)
	}
}

func applyFIB(t *testing.T, fib *bgp.FIB, event bgp.PathEvent) {
	t.Helper()
	if err := fib.Apply(t.Context(), event); err != nil {
		t.Fatalf("apply %+v: %v", event, err)
	}
}

func TestSessionInstallsAcceptedRoutesInKernel(t *testing.T) {
	const childEnv = "MWAN_BGP_SESSION_KERNEL_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(os.Args[0], "-test.run=^TestSessionInstallsAcceptedRoutesInKernel$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated session kernel test: %v: %s", err, output)
		}
		return
	}

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find the loopback link: %v", err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("set the loopback link up: %v", err)
	}
	sessionLink := addDummyLink(t, "bgpext0", "2001:db8:ffff::1/64")
	internalLink := addDummyLink(t, "bgpint0", "2001:db8:fffe::1/64")

	transport := netip.MustParseAddr("2001:db8:ffff::1")
	peerNextHop := netip.MustParseAddr("2001:db8:ffff::2")
	defaultRoute := netip.MustParsePrefix("::/0")
	allowed := netip.MustParsePrefix("2001:db8:100::/48")
	undeclared := netip.MustParsePrefix("3fff:100::/32")
	leftover := netip.MustParsePrefix("2001:db8:400::/48")
	exported := netip.MustParsePrefix("2001:db8:500::/48")
	internalPrefix := netip.MustParsePrefix("2001:db8:300::/48")
	internalNextHop := netip.MustParseAddr("2001:db8:fffe::2")

	// The internal speaker's installer writes BGP routes for another device in
	// the same table. The session also installs one of the BGP prefixes.
	internalFIB := bgp.NewFIB(
		bgp.FIBConfig{Tables: []int{sessionRouteTable}, InternalIface: internalLink.Attrs().Name},
		sessionLogger(),
	)
	internalFIB.ArmSweep()
	internalOnly := bgp.PathEvent{
		Peer:    "internal",
		Prefix:  internalPrefix,
		NextHop: internalNextHop,
	}
	internalShared := bgp.PathEvent{Peer: "internal", Prefix: allowed, NextHop: internalNextHop}
	applyFIB(t, internalFIB, internalOnly)
	applyFIB(t, internalFIB, internalShared)
	// A BGP route from a previous process exists on the session device.
	previousFIB := bgp.NewFIB(
		bgp.FIBConfig{
			Tables:        []int{sessionRouteTable},
			InternalIface: sessionLink.Attrs().Name,
			Protocol:      netstate.EBGPRouteProtocol,
		},
		sessionLogger(),
	)
	applyFIB(
		t,
		previousFIB,
		bgp.PathEvent{Peer: "previous", Prefix: leftover, NextHop: peerNextHop},
	)

	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", transport, transport, sessionASN)
	cfg := baseSessionConfig("kernel", externalPeerASN, peer)
	cfg.LocalAddress = transport
	cfg.Interface = sessionLink.Attrs().Name
	cfg.Tables = []int{sessionRouteTable}
	cfg.RouteMetric = sessionRouteMetric
	cfg.Import = []bgp.ImportRule{
		{Prefix: defaultRoute, MinLength: 0, MaxLength: 0},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
	}
	cfg.Export = []bgp.ExportRule{{Prefix: exported, Mode: bgp.ExportAlways, NextHop: transport}}
	session := startSession(t, cfg)
	waitEstablished(t, session)

	peer.announce(t, defaultRoute, peerNextHop)
	peer.announce(t, allowed, peerNextHop)
	peer.announce(t, undeclared, peerNextHop)
	peer.announce(t, exported, peerNextHop)
	eventually(
		t,
		"the session to accept two prefixes and reject two",
		func() bool {
			state := session.State()
			return len(state.Accepted) == 2 && len(state.Rejected) == 2
		},
	)
	assertNoKernelRoute(t, exported, sessionLink)
	peer.withdraw(t, exported)
	assertKernelRoute(
		t,
		defaultRoute,
		sessionLink,
		peerNextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		allowed,
		sessionLink,
		peerNextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		allowed,
		internalLink,
		internalNextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)
	assertNoKernelRoute(t, undeclared, sessionLink)

	if err := session.SweepStale(t.Context()); err != nil {
		t.Fatalf("sweep the session routes: %v", err)
	}
	if err := internalFIB.SweepStale(t.Context()); err != nil {
		t.Fatalf("sweep the internal routes: %v", err)
	}
	assertNoKernelRoute(t, leftover, sessionLink)
	assertNoKernelRoute(t, exported, sessionLink)
	assertKernelRoute(
		t,
		defaultRoute,
		sessionLink,
		peerNextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		allowed,
		sessionLink,
		peerNextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		allowed,
		internalLink,
		internalNextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		internalPrefix,
		internalLink,
		internalNextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)

	internalWithdrawal := bgp.PathEvent{Peer: "internal", Prefix: allowed, Withdrawn: true}
	applyFIB(t, internalFIB, internalWithdrawal)
	assertNoKernelRoute(t, allowed, internalLink)
	assertKernelRoute(
		t,
		allowed,
		sessionLink,
		peerNextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	applyFIB(t, internalFIB, internalShared)

	peer.withdraw(t, defaultRoute)
	eventually(
		t,
		"the default route to disappear after the peer withdrawal",
		func() bool {
			return !hasKernelRoute(t, defaultRoute, sessionLink)
		},
	)
	assertKernelRoute(
		t,
		allowed,
		sessionLink,
		peerNextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)

	// The kernel rejects a gateway that is an address of the host.
	peer.announceWithMED(t, allowed, transport, 1)
	eventually(
		t,
		"the session to reject the path with the unusable next hop",
		func() bool {
			return len(session.State().Accepted) == 0
		},
	)
	var installReason string
	for _, rejection := range session.State().Rejected {
		if rejection.Prefix == allowed {
			installReason = rejection.Reason
		}
	}
	if !strings.Contains(installReason, "kernel route installation failed") {
		t.Errorf(
			"failed installation reason = %q, want a kernel installation failure",
			installReason,
		)
	}
	assertNoKernelRoute(t, allowed, sessionLink)
	assertKernelRoute(
		t,
		allowed,
		internalLink,
		internalNextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)

	peer.announce(t, allowed, peerNextHop)
	eventually(
		t,
		"the kernel route to return after a usable announcement",
		func() bool {
			return hasKernelRoute(t, allowed, sessionLink)
		},
	)
	peer.withdraw(t, allowed)
	eventually(
		t,
		"the kernel route to disappear after the peer withdrawal",
		func() bool {
			return !hasKernelRoute(t, allowed, sessionLink)
		},
	)
	assertKernelRoute(
		t,
		allowed,
		internalLink,
		internalNextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)

	peer.announce(t, allowed, peerNextHop)
	eventually(
		t,
		"the kernel route to return after the new announcement",
		func() bool {
			return hasKernelRoute(t, allowed, sessionLink)
		},
	)
	peer.server.Stop()
	eventually(
		t,
		"the kernel route to disappear after peer loss",
		func() bool {
			return !hasKernelRoute(t, allowed, sessionLink)
		},
	)
	assertKernelRoute(
		t,
		allowed,
		internalLink,
		internalNextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		internalPrefix,
		internalLink,
		internalNextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)
}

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
	assertKernelRoute(
		t,
		speakerPrefix,
		link,
		nextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)

	sessionFIB := bgp.NewFIB(
		bgp.FIBConfig{
			Tables: []int{
				sessionRouteTable,
			},
			InternalIface:  link.Attrs().Name,
			Metric:         sessionRouteMetric,
			Protocol:       netstate.EBGPRouteProtocol,
			ResolveNextHop: true,
		},
		sessionLogger(),
	)
	applyFIB(
		t,
		sessionFIB,
		bgp.PathEvent{Peer: "external", Prefix: sessionPrefix, NextHop: nextHop},
	)
	assertKernelRoute(
		t,
		sessionPrefix,
		link,
		neighbor,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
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
	link, fib, first, second := providerFIBFixture(t)
	assertProviderRoute(t, first.Prefix, first.NextHop, true)
	assertProviderRoute(t, second.Prefix, second.NextHop, true)

	static := &netlink.Route{
		Table:     unix.RT_TABLE_MAIN,
		Dst:       &net.IPNet{IP: recursive.AsSlice(), Mask: net.CIDRMask(128, 128)},
		Gw:        second.NextHop.AsSlice(),
		LinkIndex: link.Attrs().Index,
		Protocol:  netstate.OwnedStaticRouteProtocol,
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
			InternalIface:    link.Attrs().Name,
			Protocol:         netstate.IBGPRouteProtocol,
			ProviderNextHops: true,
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
			if route.Protocol != netstate.IBGPRouteProtocol {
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
	learnedFilter := &netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: netstate.EBGPRouteProtocol}
	fib := bgp.NewFIB(
		bgp.FIBConfig{
			Tables: []int{
				unix.RT_TABLE_MAIN,
			},
			InternalIface:  link.Attrs().Name,
			Metric:         sessionRouteMetric,
			Protocol:       netstate.EBGPRouteProtocol,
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

func TestSessionRetryInstallsUnresolvedPathAndRemovesRejection(t *testing.T) {
	if !nextHopNamespace(t) {
		return
	}
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find the loopback link: %v", err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("set the loopback link up: %v", err)
	}
	link := addDummyLink(t, "bgpext0", "2001:db8:ffff::1/64")
	transport := netip.MustParseAddr("2001:db8:ffff::1")
	neighbor := netip.MustParseAddr("2001:db8:ffff::2")
	learned := netip.MustParsePrefix("2001:db8:100::/48")
	remote := netip.MustParsePrefix("2001:db8:50::/64")
	nextHop := netip.MustParseAddr("2001:db8:50::1")

	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", transport, transport, sessionASN)
	cfg := baseSessionConfig("retry", externalPeerASN, peer)
	cfg.LocalAddress = transport
	cfg.Interface = link.Attrs().Name
	cfg.Tables = []int{sessionRouteTable}
	cfg.RouteMetric = sessionRouteMetric
	cfg.Import = []bgp.ImportRule{
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
	}
	session := startSession(t, cfg)
	waitEstablished(t, session)

	peer.announce(t, learned, nextHop)
	eventually(
		t,
		"the session to reject the path without a route to the next hop",
		func() bool {
			state := session.State()
			return len(state.Accepted) == 0 && len(state.Rejected) == 1 &&
				strings.Contains(state.Rejected[0].Reason, "kernel route installation failed")
		},
	)
	assertNoKernelRoute(t, learned, link)

	addNextHopRoute(t, link, unix.RT_TABLE_MAIN, remote, neighbor)
	session.RefreshRoutes(t.Context())
	state := session.State()
	if !slices.Equal(state.Accepted, []netip.Prefix{learned}) || len(state.Rejected) != 0 {
		t.Fatalf(
			"state after the retry = accepted %v rejected %v, want %s accepted and no rejection",
			state.Accepted,
			state.Rejected,
			learned,
		)
	}
	assertKernelRoute(t, learned, link, neighbor, sessionRouteMetric, netstate.EBGPRouteProtocol)
}
