//go:build linux && ovs

package commandline_test

// These UDP exchanges check the egress WAN for connections that start on the
// LAN. When WAN A recovers, an existing connection keeps using WAN B and a
// new connection to the same server uses WAN A.

import (
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket/layers"
)

func checkOutgoingOVSMemory(t *testing.T, bridge string, lan int, wans [2]int) {
	t.Helper()
	for _, test := range []struct {
		name   string
		family layers.EthernetType
		client string
		server string
	}{
		{"IPv4", layers.EthernetTypeIPv4, "192.0.2.54", "203.0.113.53:8054"},
		{"IPv6", layers.EthernetTypeIPv6, "2001:db8:4::54", "[2001:db8:3::53]:8054"},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				client := netip.MustParseAddr(test.client)
				server := netip.MustParseAddrPort(test.server)
				checkEgress := func(wan int, tuple packetTuple, label string) {
					t.Helper()
					other := ovsPacketSocket(t, wans[1-wan], uint16(test.family))
					if got := sendReceiveUDP(t, lan, wans[wan], tuple, label); got != tuple {
						t.Fatalf("%s on WAN %d: received %v, want %v", label, wan+1, got, tuple)
					}
					if ovsPacketWithMarker(t, other, []byte(label), ovsPacketRetry) != nil {
						t.Fatalf("%s appeared on both WANs", label)
					}
				}

				original := packetTuple{netip.AddrPortFrom(client, 35001), server}
				changeOVSBlockedProbe(t, "add", firstTarget)
				func() {
					defer changeOVSBlockedProbe(t, "delete", firstTarget)
					waitForOVSHealth(t, bridge, [2]bool{false, true})
					checkEgress(1, original, "LAN request during outage")
					reply := original.reply()
					if got := sendReceiveUDP(
						t,
						wans[1],
						lan,
						reply,
						"WAN reply during outage",
					); got != reply {
						t.Fatalf("LAN received %v, want reply %v", got, reply)
					}
				}()

				waitForOVSHealth(t, bridge, [2]bool{true, true})
				checkEgress(1, original, "established LAN request after recovery")
				fresh := packetTuple{netip.AddrPortFrom(client, 35002), server}
				checkEgress(0, fresh, "new LAN request after recovery")
			},
		)
	}
}
