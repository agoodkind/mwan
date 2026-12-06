//go:build linux && (firewall || netns)

package firewall_test

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/integration/internal/testenv"
	"goodkind.io/mwan/gateway/internal/nptpolicy"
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
[agent]
tcp_addr = "127.0.0.1:0"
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
	agent := testenv.StartRuntimeDaemonProcess(
		t, run.Binary, filepath.Join(run.Root, "mapping-agent.log"), nil, "agent", "--config", run.ConfigPath,
	)
	prefixA, prefixB := netip.MustParsePrefix(mappingPrefixA), netip.MustParsePrefix(mappingPrefixB)
	ordinaryPrefix := netip.MustParsePrefix(mappingOrdinaryNet)
	topology.routers[0].Announce(t, prefixA, topology.addresses[0])
	topology.routers[1].Announce(t, prefixB, topology.addresses[1])
	topology.routers[1].Announce(t, ordinaryPrefix, topology.addresses[1])
	waitMappingPacketRoute(t, run, agent, prefixA, topology.addresses[0])
	waitMappingPacketRoute(t, run, agent, prefixB, topology.addresses[1])
	testenv.WaitRuntimeTable(t, daemon, "inet", "filter", 10*time.Second)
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
	waitMappingPacketRoute(t, run, agent, prefixA, topology.addresses[1])
	assertMappingViaRouter(t, daemon, topology, mappingPublicA, mappingInternalA, 1)

	topology.routers[1].Withdraw(t, prefixA)
	waitMappingPacketRoute(t, run, agent, prefixA, netip.Addr{})
	requireMappingPacketBlocked(t, topology, mappingPublicA, mappingInternalA)
	assertMappingPackets(t, daemon, topology, mappingPublicB, mappingInternalB)

	retargeted := `{"name":"service-a","internal":"` + mappingRetarget +
		`","external-host":"::101","direction":"both","delivery":"routed"},` + outboundOnly
	writeMappingPacketNetwork(t, run, retargeted)
	reloadMappingPacketNetwork(t, daemon)
	testenv.WaitMappedRuntimeRule(t, daemon, "ip6", testenv.RuntimeNPTTable, "dnat to "+mappingRetarget, 10*time.Second)
	assertMappingDaemonPID(t, daemon, daemonPID)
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
	reloadMappingPacketNetwork(t, daemon)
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
	assertMappingDaemonPID(t, daemon, daemonPID)
	testenv.WaitStaticRuntimeAddress(t, daemon, mappingWAN, mappingPrefixOne+"/128", false)
	testenv.WaitStaticRuntimeAddress(t, daemon, mappingWAN, mappingWANLocal+"/128", true)
	testenv.AssertMappedRuntimeRuleAbsent(t, "ip6", testenv.RuntimeNPTTable, "ip6 daddr "+mappingPrefixOne+" ")
	testenv.AssertMappedRuntimeRuleAbsent(t, "ip6", testenv.RuntimeNPTTable, "ip6 daddr "+mappingWANLocal+" ")
	testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, mappingWAN, "ipv6", "ready", "ready", 10*time.Second)
	waitMappingPacketRoute(t, run, agent, ordinaryPrefix, topology.addresses[1])
	assertMappingPackets(t, daemon, topology, ordinary.String(), mappingOrdinary)
	requireMappingPacketBlocked(t, topology, mappingPrefixOne, mappingInternalB)
	requireMappingPacketBlocked(t, topology, mappingWANLocal, mappingInternalB)
	assertUnrelatedMappingNAT(t, unrelatedRules)
}

func reloadMappingPacketNetwork(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	if err := daemon.Command.Process.Signal(unix.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP to mwan ifmgr: %v", err)
	}
}

func assertMappingDaemonPID(t *testing.T, daemon *testenv.RuntimeDaemon, want int) {
	t.Helper()
	testenv.AssertRuntimeDaemonRunning(t, daemon)
	if got := daemon.Command.Process.Pid; got != want {
		t.Fatalf("mwan ifmgr PID after reload = %d, want %d", got, want)
	}
}

func assertInvalidMappingReload(t *testing.T, run *testenv.BgpRuntimeRun, daemon *testenv.RuntimeDaemon, pid int, mappings string) {
	t.Helper()
	const invalidDirection = "invalid-direction"
	rules := readMappingRules(t)
	invalid := strings.Replace(mappings, `"direction":"both"`, `"direction":"`+invalidDirection+`"`, 1)
	writeMappingPacketNetwork(t, run, invalid)
	reloadMappingPacketNetwork(t, daemon)
	testenv.WaitBGPRuntime(t, daemon, run.Read, "network reload alert for the invalid mapping direction", 10*time.Second, func() bool {
		return testenv.MappedRuntimeHasLine(testenv.RuntimeDaemonLog(t, daemon), []string{
			`"alert_kind":"network_reload"`, invalidDirection,
		})
	})
	assertMappingDaemonPID(t, daemon, pid)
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
			filter := &netlink.Route{Table: table, Protocol: unix.RTPROT_BGP}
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
