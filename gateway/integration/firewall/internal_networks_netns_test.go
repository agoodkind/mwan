//go:build linux && netns

package firewall_test

import (
	"fmt"
	"net"
	"net/netip"
	"os"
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

type packetLAN struct {
	name, network4, gateway4, client4 string
	internal, gateway6, client6       string
}

type packetISP struct {
	name, external, gateway4, peer4, gateway6, peer6 string
	table, mark                                      int
}

var packetLANs = [...]packetLAN{
	{"lan-a", "192.0.2.0/29", "192.0.2.1", "192.0.2.2", "fd00:10::/48", "fd00:10:0:1::1", "fd00:10:0:1::2"},
	{"lan-b", "192.0.2.8/29", "192.0.2.9", "192.0.2.10", "fd00:20::/48", "fd00:20:0:2::1", "fd00:20:0:2::2"},
}

var packetISPs = [...]packetISP{
	{"isp-a", "2001:db8:100::/48", "198.51.100.1", "198.51.100.2", "2001:db8:1::1", "2001:db8:1::2", 100, 1},
	{"isp-b", "2001:db8:200::/48", "198.51.100.5", "198.51.100.6", "2001:db8:2::1", "2001:db8:2::2", 200, 2},
}

const (
	policyOriginal    = "203.0.113.41"
	policyReplacement = "203.0.113.42"
)

type policyPacketTopology struct {
	clients   [2]netns.NsHandle
	providers [2]netns.NsHandle
}

func setupPolicyPacketNetwork(t *testing.T, run *testenv.BgpRuntimeRun) policyPacketTopology {
	t.Helper()
	var topology policyPacketTopology
	management := testenv.NewRuntimePeer(t, run.Gateway, "enmgmt0", "mgmt-host", []string{"192.0.2.65/29"}, []string{"192.0.2.66/29"}, "")
	t.Cleanup(func() { _ = management.Namespace.Close() })
	for i, lan := range packetLANs {
		peer := testenv.NewRuntimePeer(t, run.Gateway, lan.name, "client", []string{lan.gateway4 + "/29", lan.gateway6 + "/64"}, []string{lan.client4 + "/29", lan.client6 + "/64"}, "")
		t.Cleanup(func() { _ = peer.Namespace.Close() })
		topology.clients[i] = peer.Namespace
		disableMappingPacketOffloads(t, lan.name)
		testenv.SetRuntimeNamespace(t, peer.Namespace)
		disableMappingPacketOffloads(t, "client")
		testenv.AddRuntimeDefault(t, "client", lan.gateway4)
		testenv.AddRuntimeDefault(t, "client", lan.gateway6)
		testenv.SetRuntimeNamespace(t, run.Gateway)
	}
	for i, isp := range packetISPs {
		peer := testenv.NewRuntimePeer(t, run.Gateway, isp.name, "upstream", []string{isp.gateway4 + "/30", isp.gateway6 + "/64"}, []string{isp.peer4 + "/30", isp.peer6 + "/64"}, "")
		t.Cleanup(func() { _ = peer.Namespace.Close() })
		topology.providers[i] = peer.Namespace
		disableMappingPacketOffloads(t, isp.name)
		device, err := netlink.LinkByName(isp.name)
		if err != nil {
			t.Fatal(err)
		}
		for _, nextHop := range []string{isp.peer4, isp.peer6} {
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: device.Attrs().Index, Gw: net.ParseIP(nextHop), Priority: isp.table, Table: unix.RT_TABLE_MAIN}); err != nil {
				t.Fatal(err)
			}
		}
		testenv.SetRuntimeNamespace(t, peer.Namespace)
		disableMappingPacketOffloads(t, "upstream")
		testenv.ConfigureRuntimeLink(t, "lo", []string{policyOriginal + "/32", policyReplacement + "/32"})
		testenv.AddMappedRuntimeRoute(t, isp.external, isp.gateway6, "upstream")
		testenv.SetRuntimeNamespace(t, run.Gateway)
	}
	testenv.WriteTunnelRuntimeSetting(t, "/proc/sys/net/ipv4/ip_forward", "1")
	testenv.WriteTunnelRuntimeSetting(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")
	for i, isp := range packetISPs {
		testenv.WaitAutoconfigurationLinkLocal(t, isp.name)
		testenv.WaitAutoconfigurationLinkLocal(t, packetLANs[i].name)
		testenv.SetRuntimeNamespace(t, topology.providers[i])
		testenv.WaitAutoconfigurationLinkLocal(t, "upstream")
		testenv.SetRuntimeNamespace(t, topology.clients[i])
		testenv.WaitAutoconfigurationLinkLocal(t, "client")
		testenv.SetRuntimeNamespace(t, run.Gateway)
	}
	return topology
}

func writePolicyPacketNetwork(t *testing.T, run *testenv.BgpRuntimeRun, policies []string) {
	t.Helper()
	var entries, interfaces, networks []string
	for i, lan := range packetLANs {
		isp := packetISPs[i]
		entries = append(entries, fmt.Sprintf(`{"name":%q,"type":"iana-if-type:other"}`, lan.name))
		interfaces = append(interfaces, fmt.Sprintf("%q", lan.name))
		networks = append(networks, fmt.Sprintf("%q", lan.network4))
		entries = append(entries, fmt.Sprintf(`{"name":%q,"type":"iana-if-type:other","goodkind-mwan-steering:owner":"external","goodkind-mwan-steering:connection-id":%q,
			"ietf-ip:ipv4":{"address":[{"ip":%q,"prefix-length":30}],"goodkind-mwan-steering:gateway":%q,"goodkind-mwan-steering:translation":{"mode":"ietf-nat:napt44"}},
			"ietf-ip:ipv6":{"address":[{"ip":%q,"prefix-length":64}],"goodkind-mwan-steering:gateway":%q,"goodkind-mwan-steering:translation":{"mode":"ietf-nat:nptv6","nptv6":{"internal-prefix":%q,"external-source":"configured","external-prefix":%q}}},
			"goodkind-mwan-steering:wan":{"name":%q,"table-id":%d,"fw-mark":%d,"fw-mark-prio":%d,"from-prio":%d,"health":{"enabled":false}},
			"goodkind-mwan-steering:steering":{"tier":0,"weight":1}}`, isp.name, isp.name, isp.gateway4, isp.peer4, isp.gateway6, isp.peer6, lan.internal, isp.external, isp.name, isp.table, isp.mark, isp.table, 55+i))
	}
	entries = append(entries, `{"name":"enmgmt0","type":"iana-if-type:other"}`)
	policy := ""
	if len(policies) != 0 {
		policy = `"policy":[` + strings.Join(policies, ",") + "],"
	}
	document := fmt.Sprintf(`{"ietf-interfaces:interfaces":{"interface":[%s],"goodkind-mwan-steering:steering-group":{
		"hash-mode":"random","routes":{"internal-interface":[%s],"internal-network-v4":[%s]},%s
		"firewall":{"management-interface":"enmgmt0","management-service":[{"protocol":"tcp","port":22}]},"health":{"probe-timeout":500}}}}`,
		strings.Join(entries, ","), strings.Join(interfaces, ","), strings.Join(networks, ","), policy)
	if err := os.WriteFile(filepath.Join(run.NetworkDir, "network.json"), []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInternalInterfacesReturnTranslatedTraffic(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, func(t *testing.T, run *testenv.BgpRuntimeRun) {
		topology := setupPolicyPacketNetwork(t, run)
		// Each ISP must see traffic from the LAN that uses its translation prefix.
		// Select the ISP table by destination for these requests. The replies use
		// the return routes and firewall rules installed by the daemon.
		for _, isp := range packetISPs {
			for _, destination := range []string{isp.peer4 + "/32", isp.peer6 + "/128"} {
				_, network, err := net.ParseCIDR(destination)
				if err != nil {
					t.Fatal(err)
				}
				rule := netlink.NewRule()
				rule.Dst = network
				rule.Table = isp.table
				rule.Priority = 40
				if err := netlink.RuleAdd(rule); err != nil {
					t.Fatal(err)
				}
			}
		}
		writePolicyPacketNetwork(t, run, nil)
		daemon := run.Start(t, "two-internal-interfaces")
		for i, isp := range packetISPs {
			testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, isp.name, "ipv6", "ready", "ready", 10*time.Second)
			testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, isp.name, "ipv4", "ready", "ready", 10*time.Second)
			testenv.WaitMappedRuntimeRule(t, daemon, "inet", "mwan_steer", "ip6 saddr "+packetLANs[i].internal, 10*time.Second)
		}
		for i, lan := range packetLANs {
			isp := packetISPs[i]
			pair := nptpolicy.PrefixPair{ID: 1, Internal: netip.MustParsePrefix(lan.internal), External: netip.MustParsePrefix(isp.external)}
			expected, err := nptpolicy.TranslateAddress(pair, netip.MustParseAddr(lan.client6), true)
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct{ network, source, target, translated string }{
				{"udp6", lan.client6, isp.peer6, expected.String()}, {"udp4", lan.client4, isp.peer4, isp.gateway4},
			} {
				testenv.SetRuntimeNamespace(t, topology.providers[i])
				server, err := net.ListenUDP(test.network, &net.UDPAddr{IP: net.ParseIP(test.target)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = server.Close() })
				testenv.SetRuntimeNamespace(t, topology.clients[i])
				client, err := net.DialUDP(test.network, &net.UDPAddr{IP: net.ParseIP(test.source)}, server.LocalAddr().(*net.UDPAddr))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = client.Close() })
				testenv.SetRuntimeNamespace(t, run.Gateway)
				exchangeMappingUDP(t, client, server, test.translated)
			}
		}
	})
}
