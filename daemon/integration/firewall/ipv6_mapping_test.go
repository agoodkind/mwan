//go:build firewall

package firewall_test

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
)

const (
	mappingWAN          = "mapped-wan"
	mappingLAN          = "mapped-lan"
	mappingWANPeer      = "isp-peer"
	mappingWANAddress   = "2001:db8:99::2"
	mappingISPAddress   = "2001:db8:99::1"
	mappingLANAddress   = "fd53::1"
	mappingInternal     = "fd00:10::/48"
	mappingExternal     = "2001:db8:100::/48"
	mappingPrefixA      = "fd00:10:1::/64"
	mappingPrefixB      = "fd00:10:2::/64"
	mappingOrdinaryNet  = "fd00:10:0:2::/64"
	mappingOrdinary     = "fd00:10:0:2::10"
	mappingInternalA    = "fd00:10:1::10"
	mappingInternalB    = "fd00:10:2::10"
	mappingOutboundHost = "fd00:10:2::11"
	mappingRetarget     = "fd00:10:2::12"
	mappingPublicA      = "2001:db8:100::101"
	mappingPublicB      = "2001:db8:100::102"
	mappingOutboundOnly = "2001:db8:100::103"
	mappingPrefixOne    = "2001:db8:100::1"
	mappingWANLocal     = "2001:db8:199::1"
	mappingTable        = 100
	mappingPort         = 18186
)

type mappingPacketTopology struct {
	testenv.TunnelRuntimeTopology
	routers   [2]*testenv.BgpRuntimeRouter
	names     [2]string
	addresses [2]netip.Addr
	peers     [2]netns.NsHandle
}

func TestIPv6AddressMappingsWithIBGPRoutes(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, runIPv6AddressMappingsWithIBGPRoutes)
}

func runIPv6AddressMappingsWithIBGPRoutes(t *testing.T, run *testenv.BgpRuntimeRun) {
	topology := buildMappingPacketTopology(t, run.Gateway)
	unrelatedRules := seedUnrelatedMappingNAT(t)
	const serviceB = `{"name":"service-b","internal":"` + mappingInternalB +
		`","external-address":"` + mappingPublicB + `","direction":"both","delivery":"routed"}`
	const outboundOnly = `{"name":"outbound","internal":"` + mappingOutboundHost +
		`","external-address":"` + mappingOutboundOnly + `","direction":"outbound","delivery":"routed"}`
	initial :=
		`{"name":"service-a","internal":"` + mappingInternalA + `","external-host":"::101","direction":"both","delivery":"routed"},` +
			serviceB + "," + outboundOnly
	writeMappingPacketNetwork(t, run, initial)
	config, err := os.ReadFile(run.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	config = fmt.Appendf(
		config,
		`enabled = true
asn = %d
learned_route_iface = %q
keepalive_seconds = %d
hold_seconds = %d
[[bgp.neighbors_v6]]
address = %q
[[bgp.neighbors_v6]]
address = %q
`,
		testenv.BgpRuntimeLocalASN,
		mappingLAN,
		testenv.BgpRuntimeKeepalive,
		testenv.BgpRuntimeHold,
		topology.addresses[0],
		topology.addresses[1],
	)
	if err := os.WriteFile(run.ConfigPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	daemon := run.Start(t, "mapping-initial")
	daemonPID := daemon.Command.Process.Pid
	prefixA, prefixB := netip.MustParsePrefix(mappingPrefixA), netip.MustParsePrefix(mappingPrefixB)
	ordinaryPrefix := netip.MustParsePrefix(mappingOrdinaryNet)
	topology.routers[0].Announce(t, prefixA, topology.addresses[0])
	topology.routers[1].Announce(t, prefixB, topology.addresses[1])
	topology.routers[1].Announce(t, ordinaryPrefix, topology.addresses[1])
	waitMappingPacketRoute(t, run, daemon, prefixA, topology.addresses[0])
	waitMappingPacketRoute(t, run, daemon, prefixB, topology.addresses[1])
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)
	testenv.WaitMappedRuntimeRule(t, daemon, "ip6", testenv.RuntimeNPTTable, mappingPublicB, 10*time.Second)
	testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, mappingWAN, "ipv6", "ready", "ready", 10*time.Second)
	assertMappingViaRouter(t, daemon, topology, mappingPublicA, mappingInternalA, 0)
	assertMappingViaRouter(t, daemon, topology, mappingPublicB, mappingInternalB, 1)
	assertUnrelatedMappingNAT(t, unrelatedRules)

	client, server := openMappingUDP(
		t, topology, topology.Remote, topology.Isp, mappingOutboundHost, mappingISPAddress, mappingISPAddress,
	)
	outboundPeer := exchangeMappingUDP(t, client, server, mappingOutboundOnly)
	requireMappingPacketBlocked(t, topology, mappingOutboundOnly, mappingOutboundHost)

	topology.routers[0].Withdraw(t, prefixA)
	topology.routers[1].Announce(t, prefixA, topology.addresses[1])
	waitMappingPacketRoute(t, run, daemon, prefixA, topology.addresses[1])
	assertMappingViaRouter(t, daemon, topology, mappingPublicA, mappingInternalA, 1)

	topology.routers[1].Withdraw(t, prefixA)
	waitMappingPacketRoute(t, run, daemon, prefixA, netip.Addr{})
	requireMappingPacketBlocked(t, topology, mappingPublicA, mappingInternalA)
	assertMappingPackets(t, daemon, topology, mappingPublicB, mappingInternalB)

	retargeted := `{"name":"service-a","internal":"` + mappingRetarget +
		`","external-host":"::101","direction":"both","delivery":"routed"},` + outboundOnly
	writeMappingPacketNetwork(t, run, retargeted)
	reloadRuntimeNetwork(t, daemon)
	testenv.WaitMappedRuntimeRule(t, daemon, "ip6", testenv.RuntimeNPTTable, "dnat to "+mappingRetarget, 10*time.Second)
	assertRuntimeDaemonPID(t, daemon, daemonPID)
	testenv.AssertMappedRuntimeRuleAbsent(t, "ip6", testenv.RuntimeNPTTable, mappingPublicB)
	testenv.AssertMappedRuntimeRuleAbsent(t, "ip6", testenv.RuntimeNPTTable, mappingInternalA)
	testenv.WaitBGPRuntime(t, daemon, run.Read, "readiness of the retargeted mapping", 10*time.Second, func() bool {
		document := run.Read()
		entry, found := testenv.ReadBGPRuntimeInterface(func() string { return document }, mappingWAN)
		return found && entry.V6.Ownership.Readiness == "ready" && strings.Contains(document, "dnat to "+mappingRetarget)
	})
	replyMappingUDP(t, client, server, outboundPeer, "reply to the existing outbound connection")
	assertMappingPackets(t, daemon, topology, mappingPublicA, mappingRetarget)
	requireMappingPacketBlocked(t, topology, mappingPublicB, mappingInternalB)
	assertUnrelatedMappingNAT(t, unrelatedRules)

	assertInvalidMappingReload(t, run, daemon, daemonPID, retargeted)
	writeMappingPacketNetwork(t, run, "")
	reloadRuntimeNetwork(t, daemon)
	pair := nptpolicy.PrefixPair{
		ID:       1,
		Internal: netip.MustParsePrefix(mappingInternal),
		External: netip.MustParsePrefix(mappingExternal),
	}
	ordinary, err := nptpolicy.TranslateAddress(pair, netip.MustParseAddr(mappingOrdinary), true)
	if err != nil {
		t.Fatal(err)
	}
	testenv.WaitBGPRuntime(t, daemon, run.Read, "removal of the explicit NAT rules", 10*time.Second, func() bool {
		output, err := exec.Command("nft", "list", "table", "ip6", testenv.RuntimeNPTTable).CombinedOutput()
		return err == nil && !strings.Contains(string(output), mappingPublicA) &&
			!strings.Contains(string(output), mappingPublicB) && !strings.Contains(string(output), mappingOutboundOnly)
	})
	testenv.WaitBGPRuntime(t, daemon, run.Read, "resolution of the network reload alert", 10*time.Second, func() bool {
		return testenv.MappedRuntimeHasLine(testenv.RuntimeDaemonLog(t, daemon), []string{
			`"alert_kind":"network_reload"`, `"resolved":true`,
		})
	})
	assertRuntimeDaemonPID(t, daemon, daemonPID)
	testenv.WaitStaticRuntimeAddress(t, daemon, mappingWAN, mappingPrefixOne+"/128", false)
	testenv.WaitStaticRuntimeAddress(t, daemon, mappingWAN, mappingWANLocal+"/128", true)
	testenv.AssertMappedRuntimeRuleAbsent(t, "ip6", testenv.RuntimeNPTTable, "ip6 daddr "+mappingPrefixOne+" ")
	testenv.AssertMappedRuntimeRuleAbsent(t, "ip6", testenv.RuntimeNPTTable, "ip6 daddr "+mappingWANLocal+" ")
	testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, mappingWAN, "ipv6", "ready", "ready", 10*time.Second)
	waitMappingPacketRoute(t, run, daemon, ordinaryPrefix, topology.addresses[1])
	assertMappingPackets(t, daemon, topology, ordinary.String(), mappingOrdinary)
	requireMappingPacketBlocked(t, topology, mappingPrefixOne, mappingInternalB)
	requireMappingPacketBlocked(t, topology, mappingWANLocal, mappingInternalB)
	assertUnrelatedMappingNAT(t, unrelatedRules)
}

func reloadRuntimeNetwork(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	if err := daemon.Command.Process.Signal(unix.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP to mwan-daemon: %v", err)
	}
}

func assertRuntimeDaemonPID(t *testing.T, daemon *testenv.RuntimeDaemon, want int) {
	t.Helper()
	testenv.AssertRuntimeDaemonRunning(t, daemon)
	if got := daemon.Command.Process.Pid; got != want {
		t.Fatalf("mwan-daemon PID after reload = %d, want %d", got, want)
	}
}

func assertInvalidMappingReload(t *testing.T, run *testenv.BgpRuntimeRun, daemon *testenv.RuntimeDaemon, pid int, mappings string) {
	t.Helper()
	const invalidDirection = "invalid-direction"
	rules := readMappingRules(t)
	invalid := strings.Replace(mappings, `"direction":"both"`, `"direction":"`+invalidDirection+`"`, 1)
	writeMappingPacketNetwork(t, run, invalid)
	reloadRuntimeNetwork(t, daemon)
	testenv.WaitBGPRuntime(t, daemon, run.Read, "network reload alert for the invalid mapping direction", 10*time.Second, func() bool {
		return testenv.MappedRuntimeHasLine(testenv.RuntimeDaemonLog(t, daemon), []string{
			`"alert_kind":"network_reload"`, invalidDirection,
		})
	})
	assertRuntimeDaemonPID(t, daemon, pid)
	if got := readMappingRules(t); got != rules {
		t.Fatalf("invalid reload changed IPv6 NPT rules:\ngot:\n%s\nwant:\n%s", got, rules)
	}
}

func readMappingRules(t *testing.T) string {
	t.Helper()
	output, err := exec.Command("nft", "-s", "list", "table", "ip6", testenv.RuntimeNPTTable).CombinedOutput()
	if err != nil {
		t.Fatalf("read IPv6 NPT rules: %v: %s", err, output)
	}
	return string(output)
}

func seedUnrelatedMappingNAT(t *testing.T) string {
	t.Helper()
	testenv.RunRuntimeNFT(t, "add", "table", "ip6", "nat")
	testenv.RunRuntimeNFT(t, "add", "chain", "ip6", "nat", "prerouting",
		"{ type nat hook prerouting priority dstnat; policy accept; }")
	testenv.RunRuntimeNFT(t, "add", "rule", "ip6", "nat", "prerouting",
		"ip6", "daddr", "2001:db8:199::2", "dnat", "to", "2001:db8:199::3")
	return readUnrelatedMappingNAT(t)
}

func readUnrelatedMappingNAT(t *testing.T) string {
	t.Helper()
	output, err := exec.Command("nft", "-a", "list", "table", "ip6", "nat").CombinedOutput()
	if err != nil {
		t.Fatalf("read the unrelated IPv6 NAT table: %v: %s", err, output)
	}
	return string(output)
}

func assertUnrelatedMappingNAT(t *testing.T, want string) {
	t.Helper()
	if got := readUnrelatedMappingNAT(t); got != want {
		t.Fatalf("mapping changes modified the unrelated IPv6 NAT table:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func buildMappingPacketTopology(t *testing.T, gateway netns.NsHandle) mappingPacketTopology {
	t.Helper()
	isp := testenv.NewRuntimePeer(
		t, gateway, mappingWAN, mappingWANPeer,
		[]string{mappingWANAddress + "/64", mappingWANLocal + "/128"}, []string{mappingISPAddress + "/64"}, "",
	)
	t.Cleanup(func() { _ = isp.Namespace.Close() })
	testenv.SetRuntimeNamespace(t, isp.Namespace)
	disableMappingPacketOffloads(t, mappingWANPeer)
	testenv.AddMappedRuntimeRoute(t, mappingExternal, mappingWANAddress, mappingWANPeer)
	testenv.AddMappedRuntimeRoute(t, mappingWANLocal+"/128", mappingWANAddress, mappingWANPeer)
	testenv.SetRuntimeNamespace(t, gateway)
	disableMappingPacketOffloads(t, mappingWAN)
	management := testenv.NewRuntimePeer(
		t, gateway, "enmgmt0", "mgmt-host", []string{"192.0.2.65/29"}, []string{"192.0.2.66/29"}, "",
	)
	t.Cleanup(func() { _ = management.Namespace.Close() })
	testenv.AddRuntimeDefault(t, mappingWAN, mappingISPAddress)
	testenv.WriteTunnelRuntimeSetting(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")
	bridge := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: mappingLAN}}
	if err := netlink.LinkAdd(bridge); err != nil {
		t.Fatal(err)
	}
	testenv.ConfigureRuntimeLink(t, mappingLAN, []string{mappingLANAddress + "/64", "192.0.2.1/29"})
	backend := testenv.NewTunnelRuntimeNamespace(t)
	t.Cleanup(func() { _ = backend.Close() })
	testenv.ConfigureRuntimeLink(t, "lo", []string{
		mappingInternalA + "/128", mappingInternalB + "/128", mappingRetarget + "/128", mappingOutboundHost + "/128", mappingOrdinary + "/128",
	})
	topology := mappingPacketTopology{
		TunnelRuntimeTopology: testenv.TunnelRuntimeTopology{Gateway: gateway, Isp: isp.Namespace, Remote: backend},
		names:                 [2]string{"router-a", "router-b"},
		addresses:             [2]netip.Addr{netip.MustParseAddr("fd53::2"), netip.MustParseAddr("fd53::3")},
	}
	for index, name := range topology.names {
		peerLink := fmt.Sprintf("port-%d", index)
		peer := testenv.NewRuntimePeer(
			t, gateway, peerLink, name, nil, []string{topology.addresses[index].String() + "/64"}, "",
		)
		t.Cleanup(func() { _ = peer.Namespace.Close() })
		topology.peers[index] = peer.Namespace
		link, err := netlink.LinkByName(peerLink)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetMaster(link, bridge); err != nil {
			t.Fatal(err)
		}
		disableMappingPacketOffloads(t, peerLink)
		routerLink := fmt.Sprintf("fd54:%d::1", index)
		backendLink := fmt.Sprintf("fd54:%d::2", index)
		backendDevice := fmt.Sprintf("service-%d", index)
		testenv.LinkTunnelRuntimeNamespaces(t, peer.Namespace, "router-far", []string{routerLink + "/64"}, backend, backendDevice, []string{backendLink + "/64"})
		disableMappingPacketOffloads(t, backendDevice)
		if index == 1 {
			testenv.AddRuntimeDefault(t, backendDevice, routerLink)
		}
		testenv.SetRuntimeNamespace(t, peer.Namespace)
		disableMappingPacketOffloads(t, name)
		disableMappingPacketOffloads(t, "router-far")
		testenv.AddMappedRuntimeRoute(t, mappingPrefixA, backendLink, "router-far")
		testenv.AddMappedRuntimeRoute(t, mappingPrefixB, backendLink, "router-far")
		testenv.AddMappedRuntimeRoute(t, mappingOrdinaryNet, backendLink, "router-far")
		testenv.AddRuntimeDefault(t, name, mappingLANAddress)
		testenv.WriteTunnelRuntimeSetting(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")
		topology.routers[index] = testenv.StartBGPRuntimeRouter(
			t, peer.Namespace, name, fmt.Sprintf("198.51.100.%d", index+1), testenv.BgpRuntimeLocalASN,
			topology.addresses[index], netip.MustParseAddr(mappingLANAddress), testenv.BgpRuntimeLocalASN,
		)
	}
	testenv.SetRuntimeNamespace(t, gateway)
	return topology
}

func writeMappingPacketNetwork(t *testing.T, run *testenv.BgpRuntimeRun, mappings string) {
	t.Helper()
	document := fmt.Sprintf(
		`{"ietf-interfaces:interfaces":{
  "interface":[
    {"name":%q,"type":"iana-if-type:other","goodkind-mwan-steering:owner":"external",
     "ietf-ip:ipv6":{"address":[{"ip":%q,"prefix-length":64}],"goodkind-mwan-steering:gateway":%q,
       "goodkind-mwan-steering:translation":{"mode":"ietf-nat:nptv6","nptv6":{
         "internal-prefix":%q,"external-source":"configured","external-prefix":%q,"address-mapping":[%s]}}},
     "goodkind-mwan-steering:wan":{"name":"isp","table-id":%d,"fw-mark":1,"fw-mark-prio":100,"from-prio":55,"health":{"enabled":false}},
     "goodkind-mwan-steering:steering":{"tier":0,"weight":1}},
    {"name":%q,"type":"iana-if-type:bridge"},{"name":"enmgmt0","type":"iana-if-type:other"}],
  "goodkind-mwan-steering:steering-group":{
    "hash-mode":"source",
    "routes":{"internal-interface":[%q],"internal-network-v4":["192.0.2.0/29"]},
    "firewall":{"management-interface":"enmgmt0","management-service":[{"protocol":"tcp","port":22}]},
    "health":{"probe-timeout":500}}}}`,
		mappingWAN, mappingWANAddress, mappingISPAddress, mappingInternal, mappingExternal, mappings, mappingTable, mappingLAN, mappingLAN,
	)
	if err := os.WriteFile(filepath.Join(run.NetworkDir, "network.json"), []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitMappingPacketRoute(t *testing.T, run *testenv.BgpRuntimeRun, agent *testenv.RuntimeDaemon, prefix netip.Prefix, nextHop netip.Addr) {
	t.Helper()
	expected := fmt.Sprintf("BGP route %s via %s in provider and main tables", prefix, nextHop)
	if !nextHop.IsValid() {
		expected = fmt.Sprintf("withdrawal of %s from provider and main tables", prefix)
	}
	testenv.WaitBGPRuntime(t, agent, run.Read, expected, 15*time.Second, func() bool {
		for _, table := range []int{mappingTable, unix.RT_TABLE_MAIN} {
			filter := &netlink.Route{Table: table, Protocol: netif.IBGPRouteProtocol}
			routes, err := netlink.RouteListFiltered(unix.AF_INET6, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
			if err != nil {
				t.Fatal(err)
			}
			var actual netip.Addr
			for _, route := range routes {
				if route.Dst != nil && route.Dst.String() == prefix.String() {
					actual, _ = netip.AddrFromSlice(route.Gw)
				}
			}
			if actual != nextHop {
				return false
			}
		}
		return true
	})
}

const mappingPacketDeadline = 2 * time.Second

func assertMappingViaRouter(t *testing.T, daemon *testenv.RuntimeDaemon, topology mappingPacketTopology, external, internal string, router int) {
	t.Helper()
	ispCapture := testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.Isp, mappingWANPeer)
	captures := [2]int{}
	for index, name := range topology.names {
		captures[index] = testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.peers[index], name)
	}
	assertMappingPackets(t, daemon, topology, external, internal)
	isp, service := netip.MustParseAddr(mappingISPAddress), netip.MustParseAddr(internal)
	assertMappingCapture(t, mappingWANPeer, testenv.ReadTunnelRuntimeCapture(t, ispCapture), netip.MustParseAddr(external), isp, false)
	for index, capture := range captures {
		frames := testenv.ReadTunnelRuntimeCapture(t, capture)
		if index == router {
			assertMappingCapture(t, topology.names[index], frames, isp, service, true)
			continue
		}
		for _, frame := range frames {
			if !frame.Outgoing && frame.Source == isp && frame.DestinationPort == mappingPort {
				t.Fatalf("%s received traffic for %s routed through %s", topology.names[index], internal, topology.names[router])
			}
		}
	}
}

func assertMappingCapture(t *testing.T, iface string, frames []testenv.TunnelRuntimeFrame, source, destination netip.Addr, inbound bool) {
	t.Helper()
	var tcp, udp bool
	for _, frame := range frames {
		port := frame.SourcePort
		if inbound {
			port = frame.DestinationPort
		}
		if frame.Outgoing || frame.Source != source || frame.Destination != destination || port != mappingPort {
			continue
		}
		if !frame.ValidChecksum {
			t.Fatalf("%s captured protocol %d with an invalid checksum from %s to %s", iface, frame.Protocol, source, destination)
		}
		tcp = tcp || frame.Protocol == unix.IPPROTO_TCP
		udp = udp || frame.Protocol == unix.IPPROTO_UDP
	}
	if !tcp || !udp {
		t.Fatalf("%s received translated traffic from %s to %s: TCP=%t UDP=%t", iface, source, destination, tcp, udp)
	}
}

func assertMappingPackets(t *testing.T, daemon *testenv.RuntimeDaemon, topology mappingPacketTopology, external, internal string) {
	t.Helper()
	destination := netip.AddrPortFrom(netip.MustParseAddr(external), mappingPort).String()
	listen := netip.AddrPortFrom(netip.MustParseAddr(internal), mappingPort).String()
	source := netip.MustParseAddr(mappingISPAddress)
	peer, err := testenv.TunnelRuntimeTransferTo(
		t, topology.TunnelRuntimeTopology, topology.Remote, topology.Isp,
		"tcp6", listen, destination, netip.AddrPortFrom(source, 0).String(), testenv.TunnelRuntimeTransferSize, 5*time.Second,
	)
	if err != nil || peer != source {
		t.Fatalf("TCP transfer to %s mapped to %s: source=%s, error=%v", destination, listen, peer, err)
	}
	testenv.AssertMappedRuntimeReply(t, daemon, topology.Gateway, topology.Isp, topology.Remote, "udp6", destination, listen)
}

func openMappingUDP(
	t *testing.T,
	topology mappingPacketTopology,
	source, destination netns.NsHandle,
	sourceAddress, listenerAddress, targetAddress string,
) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	defer testenv.SetRuntimeNamespace(t, topology.Gateway)
	testenv.SetRuntimeNamespace(t, destination)
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(listenerAddress)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	testenv.SetRuntimeNamespace(t, source)
	client, err := net.DialUDP(
		"udp6",
		&net.UDPAddr{IP: net.ParseIP(sourceAddress)},
		&net.UDPAddr{IP: net.ParseIP(targetAddress), Port: listener.LocalAddr().(*net.UDPAddr).Port},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, listener
}

func exchangeMappingUDP(t *testing.T, client, listener *net.UDPConn, expectedSource string) netip.AddrPort {
	t.Helper()
	if err := listener.SetReadDeadline(time.Now().Add(mappingPacketDeadline)); err != nil {
		t.Fatal(err)
	}
	request := []byte("mapped UDP request")
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var received [64]byte
	count, peer, err := listener.ReadFromUDPAddrPort(received[:])
	if err != nil || peer.Addr().Unmap().String() != expectedSource || string(received[:count]) != string(request) {
		t.Fatalf("UDP request at %s: from %s, %q, %v; want source %s", listener.LocalAddr(), peer, received[:count], err, expectedSource)
	}
	replyMappingUDP(t, client, listener, peer, "mapped UDP reply")
	return peer
}

func replyMappingUDP(t *testing.T, client, listener *net.UDPConn, peer netip.AddrPort, reply string) {
	t.Helper()
	if err := client.SetReadDeadline(time.Now().Add(mappingPacketDeadline)); err != nil {
		t.Fatal(err)
	}
	if _, err := listener.WriteToUDPAddrPort([]byte(reply), peer); err != nil {
		t.Fatal(err)
	}
	var received [64]byte
	count, err := client.Read(received[:])
	if err != nil || string(received[:count]) != reply {
		t.Fatalf("UDP reply from %s: %q, %v", client.RemoteAddr(), received[:count], err)
	}
}

func requireMappingPacketBlocked(t *testing.T, topology mappingPacketTopology, external, internal string) {
	t.Helper()
	captures := map[string]int{
		mappingWANPeer: testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.Isp, mappingWANPeer),
	}
	for index, name := range topology.names {
		captures[name] = testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.peers[index], name)
	}
	client, listener := openMappingUDP(t, topology, topology.Isp, topology.Remote, mappingISPAddress, internal, external)
	const marker = "unexpected inbound mapping"
	if _, err := client.Write([]byte(marker)); err != nil {
		t.Fatalf("send to %s during the blocked observation: %v", external, err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buffer [64]byte
	count, peer, err := listener.ReadFromUDPAddrPort(buffer[:])
	var networkError net.Error
	if !errors.As(err, &networkError) || !networkError.Timeout() {
		t.Fatalf("request to %s was not blocked: received %d bytes from %s, %v", external, count, peer, err)
	}
	var sent bool
	for name, capture := range captures {
		for _, frame := range testenv.ReadTunnelRuntimeCapture(t, capture) {
			if frame.UDPPayload != marker {
				continue
			}
			sent = sent || name == mappingWANPeer && frame.Outgoing
			if !frame.Outgoing {
				t.Fatalf("gateway forwarded a request for %s on %s with destination %s", external, name, frame.Destination)
			}
		}
	}
	if !sent {
		t.Fatalf("ISP did not transmit the test packet to %s", external)
	}
}

func disableMappingPacketOffloads(t *testing.T, iface string) {
	t.Helper()
	const (
		setTXChecksum = 0x17
		setTSO        = 0x1f
		setGSO        = 0x24
		setGRO        = 0x2c
	)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()

	for _, operation := range [...]uint32{setTSO, setGSO, setGRO, setTXChecksum} {
		request := struct {
			name  [unix.IFNAMSIZ]byte
			value *[2]uint32
			_     [16]byte
		}{value: &[2]uint32{operation, 0}}
		copy(request.name[:], iface)
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&request)))
		if errno != 0 {
			t.Fatalf("disable ethtool feature %#x on %s: %v", operation, iface, errno)
		}
	}
}
