//go:build linux && netns

package commandline_test

// An OVS internal port created after the WAN daemon starts uses owner: mwan
// without a hardware-address match or setup script. The daemon brings the port
// up, installs its IPv4 and IPv6 addresses and route, resolves ARP and IPv6
// Neighbor Discovery through OpenFlow rules, and reloads BGP BFD timers on SIGHUP.

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/internal/ovstest"
)

func TestOVSNamedInternalPortOwnerMWAN(t *testing.T) {
	runOVSPacketTest(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			run := func(program string, args ...string) string {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, program, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("%s %v: %v: %s", program, args, err, out)
				}

				return string(out)
			}

			const peerNS = "nl-peer"
			run("ip", "netns", "add", peerNS)
			t.Cleanup(func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if out, err := exec.CommandContext(
					cleanupCtx,
					"ip",
					"netns",
					"delete",
					peerNS,
				).CombinedOutput(); err != nil {
					t.Errorf("remove %s: %v: %s", peerNS, err, out)
				}
			})

			ovsPacketLink(t, "wire-ovs", "wire-peer")
			ovsPacketLink(t, "mgmt-in", "mgmt-peer")
			run("ip", "link", "set", "wire-peer", "netns", peerNS)
			run("ip", "-n", peerNS, "addr", "add", "100.64.1.1/24", "dev", "wire-peer")
			run("ip", "-n", peerNS, "addr", "add", "fd20:bf2::1/64", "dev", "wire-peer", "nodad")
			run("ip", "-n", peerNS, "link", "set", "wire-peer", "up")

			document := `{
  "ietf-interfaces:interfaces": {
    "interface": [
      {
        "name": "mgmt-in",
        "type": "iana-if-type:other"
      },
      {
        "name": "wire-ovs",
        "type": "iana-if-type:other"
      },
      {
        "name": "probe-a",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:connection-id": "isp-a",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": {
          "mtu": 1500
        },
        "ietf-ip:ipv4": {
          "enabled": true,
          "address": [
            {
              "ip": "100.64.1.2",
              "prefix-length": 24
            }
          ],
          "goodkind-mwan-steering:route": [
            {
              "destination": "198.51.100.0/24",
              "gateway": "100.64.1.1"
            }
          ]
        },
        "ietf-ip:ipv6": {
          "enabled": true,
          "address": [
            {
              "ip": "fd20:bf2::2",
              "prefix-length": 64
            }
          ]
        },
        "goodkind-mwan-steering:wan": {
          "name": "isp-a",
          "bgp-session": [
            {
              "name": "peer-a",
              "peer-address": "fd20:bf2::1",
              "local-address": "fd20:bf2::2",
              "local-as": 65001,
              "remote-as": 65002,
              "family": ["ipv6-unicast"],
              "keepalive": 3,
              "hold": 9,
              "connect-retry": 2,
              "route-metric": 313,
              "bfd": {
                "min-tx-millis": 100,
                "min-rx-millis": 100,
                "multiplier": 3
              }
            }
          ]
        }
      }
    ],
    "goodkind-mwan-steering:steering-group": {
      "routes": {
        "internal-interface": ["mgmt-in"]
      },
      "firewall": {
        "management-interface": "mgmt-in",
        "management-service": [{"protocol": "tcp", "port": 22}]
      }
    },
    "goodkind-mwan-steering:dataplane": "ovs",
    "goodkind-mwan-steering:ovs": {
      "database-socket": "` + ovs.DatabaseSocket + `",
      "startup-timeout-millis": 10000,
      "status-poll-millis": 50,
      "port-retry-max-millis": 300000,
      "bridge": "br-named",
      "datapath-type": "netdev",
      "port": [
        {"name": "wire-ovs", "type": "system"},
        {"name": "probe-a", "type": "internal"}
      ],
      "openflow": {
        "update-timeout-millis": 2500,
        "reconnect-max-millis": 1000,
        "socket": "` + ovs.ManagementSocket("br-named") + `",
        "flow": [
          {
            "name": "probe-a-arp-out",
            "priority": 400,
            "match": [{"field": "in_port", "value": "probe-a"}, {"field": "arp"}],
            "action": [{"id": 1, "name": "output", "argument": "wire-ovs"}]
          },
          {
            "name": "probe-a-arp-in",
            "priority": 400,
            "match": [{"field": "in_port", "value": "wire-ovs"}, {"field": "arp"}],
            "action": [{"id": 1, "name": "output", "argument": "probe-a"}]
          },
          {
            "name": "probe-a-nd-ns-out",
            "priority": 400,
            "match": [
              {"field": "in_port", "value": "probe-a"},
              {"field": "icmp6"},
              {"field": "icmpv6_type", "value": "135"}
            ],
            "action": [{"id": 1, "name": "output", "argument": "wire-ovs"}]
          },
          {
            "name": "probe-a-nd-na-out",
            "priority": 400,
            "match": [
              {"field": "in_port", "value": "probe-a"},
              {"field": "icmp6"},
              {"field": "icmpv6_type", "value": "136"}
            ],
            "action": [{"id": 1, "name": "output", "argument": "wire-ovs"}]
          },
          {
            "name": "probe-a-nd-ns-in",
            "priority": 400,
            "match": [
              {"field": "in_port", "value": "wire-ovs"},
              {"field": "icmp6"},
              {"field": "icmpv6_type", "value": "135"}
            ],
            "action": [{"id": 1, "name": "output", "argument": "probe-a"}]
          },
          {
            "name": "probe-a-nd-na-in",
            "priority": 400,
            "match": [
              {"field": "in_port", "value": "wire-ovs"},
              {"field": "icmp6"},
              {"field": "icmpv6_type", "value": "136"}
            ],
            "action": [{"id": 1, "name": "output", "argument": "probe-a"}]
          },
          {
            "name": "probe-a-icmp-out",
            "priority": 300,
            "match": [{"field": "in_port", "value": "probe-a"}, {"field": "icmp"}],
            "action": [{"id": 1, "name": "output", "argument": "wire-ovs"}]
          },
          {
            "name": "probe-a-icmp-in",
            "priority": 300,
            "match": [{"field": "in_port", "value": "wire-ovs"}, {"field": "icmp"}],
            "action": [{"id": 1, "name": "output", "argument": "probe-a"}]
          },
          {
            "name": "probe-a-icmp6-out",
            "priority": 300,
            "match": [{"field": "in_port", "value": "probe-a"}, {"field": "icmp6"}],
            "action": [{"id": 1, "name": "output", "argument": "wire-ovs"}]
          },
          {
            "name": "probe-a-icmp6-in",
            "priority": 300,
            "match": [{"field": "in_port", "value": "wire-ovs"}, {"field": "icmp6"}],
            "action": [{"id": 1, "name": "output", "argument": "probe-a"}]
          }
        ]
      }
    }
  }
}`

			path := filepath.Join(t.TempDir(), "network.json")
			writeOVSPacketDocument(t, path, document)
			extra := fmt.Sprintf(
				"[ifmgr.modules.bgp_sessions]\nstate_file = %q\n[bgp]\nrouter_id = \"100.64.1.2\"\n",
				filepath.Join(t.TempDir(), "bgp.json"),
			)
			service := launchOVSPacketService(
				t,
				path,
				writeOVSPacketConfig(t, 200*time.Millisecond, extra),
			)
			startPID := service.pid

			wantV4 := netip.MustParseAddr("100.64.1.2")
			wantV6 := netip.MustParseAddr("fd20:bf2::2")
			deadline := time.Now().Add(ovsReconcileWait)
			ready := false
			for time.Now().Before(deadline) {
				link, err := netlink.LinkByName("probe-a")
				if err == nil && link.Attrs().Flags&unix.IFF_UP != 0 {
					if hasAssignedAddr(link, netlink.FAMILY_V4, wantV4) &&
						hasAssignedAddr(link, netlink.FAMILY_V6, wantV6) &&
						hasStaticRoute(link, "198.51.100.0/24", "100.64.1.1") {
						ready = true

						break
					}
				}

				time.Sleep(100 * time.Millisecond)
			}
			if !ready {
				t.Fatal(
					"mwan did not raise, address, and route late-appearing OVS internal port probe-a",
				)
			}

			run("ping", "-n", "-w", "3", "-c", "1", "100.64.1.1")
			run("ping", "-6", "-n", "-w", "3", "-c", "1", "fd20:bf2::1")

			neigh := run("ip", "neigh", "show", "dev", "probe-a")
			if !strings.Contains(neigh, "100.64.1.1") || !strings.Contains(neigh, "fd20:bf2::1") {
				t.Fatalf(
					"expected dynamic ARP and IPv6 neighbor entries on probe-a, got:\n%s",
					neigh,
				)
			}
			if strings.Contains(neigh, "PERMANENT") {
				t.Fatalf("expected dynamic neighbors without PERMANENT entries, got:\n%s", neigh)
			}

			updated := strings.Replace(document, `"min-tx-millis": 100`, `"min-tx-millis": 150`, 1)
			writeOVSPacketDocument(t, path, updated)
			service.reload(t)
			if service.pid != startPID {
				t.Fatalf(
					"SIGHUP BGP BFD reload changed daemon PID from %d to %d",
					startPID,
					service.pid,
				)
			}
		},
	)
}

func hasAssignedAddr(link netlink.Link, family int, want netip.Addr) bool {
	addrs, err := netlink.AddrList(link, family)
	if err != nil {
		return false
	}

	for _, entry := range addrs {
		ip, ok := netip.AddrFromSlice(entry.IP)
		if !ok {
			continue
		}

		if ip.Unmap() == want && entry.Flags&unix.IFA_F_TENTATIVE == 0 {
			return true
		}
	}

	return false
}

func hasStaticRoute(link netlink.Link, destination, gateway string) bool {
	routes, err := netlink.RouteList(link, netlink.FAMILY_V4)
	if err != nil {
		return false
	}

	for _, route := range routes {
		if route.Dst != nil && route.Dst.String() == destination &&
			route.Gw != nil && route.Gw.String() == gateway {
			return true
		}
	}

	return false
}
