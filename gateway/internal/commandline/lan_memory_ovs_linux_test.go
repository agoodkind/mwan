//go:build linux && netns

package commandline_test

// These UDP exchanges check the egress WAN for connections that start on the
// LAN. When WAN A recovers, an existing connection keeps using WAN B and a
// new connection to the same server uses WAN A.

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func checkOutgoingOVSMemory(t *testing.T, bridge string, lan int, wans [2]int) {
	t.Helper()
	for _, test := range []struct {
		name   string
		client string
		server string
	}{
		{"IPv4", "192.0.2.54", "203.0.113.53:8054"},
		{"IPv6", "2001:db8:4::54", "[2001:db8:3::53]:8054"},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				client := netip.MustParseAddr(test.client)
				server := netip.MustParseAddrPort(test.server)
				original := packetTuple{netip.AddrPortFrom(client, 35001), server}
				changeOVSBlockedProbe(t, "add", firstTarget)
				func() {
					defer changeOVSBlockedProbe(t, "delete", firstTarget)
					waitForOVSHealth(t, bridge, [2]bool{false, true})
					checkOVSUDPEgress(t, lan, wans, 1, original, "LAN request during outage")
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
				checkOVSUDPEgress(
					t,
					lan,
					wans,
					1,
					original,
					"established LAN request after recovery",
				)
				fresh := packetTuple{netip.AddrPortFrom(client, 35002), server}
				checkOVSUDPEgress(t, lan, wans, 0, fresh, "new LAN request after recovery")
			},
		)
	}
}

func checkOVSUDPEgress(
	t *testing.T,
	lan int,
	wans [2]int,
	selected int,
	tuple packetTuple,
	label string,
) {
	t.Helper()
	var receivers [2]unix.PollFd
	family := uint16(tuple.ethernetType())
	for index, output := range wans {
		socket := ovsPacketSocket(t, output, family)
		receivers[index] = unix.PollFd{Fd: int32(socket), Events: unix.POLLIN}
	}
	sendOVSUDP(t, lan, tuple, label)

	marker := []byte(label)
	var received, expected [2]int
	expected[selected] = 1
	deadline := time.Now().Add(2 * time.Second)
	for remaining := time.Until(deadline); remaining > 0; remaining = time.Until(deadline) {
		if pollOVSPackets(t, receivers[:], int(remaining.Milliseconds())+1) == 0 {
			break
		}
		for index, receiver := range receivers {
			if receiver.Revents&unix.POLLIN == 0 {
				continue
			}
			got, ok := readOVSUDPTuple(t, int(receiver.Fd), marker)
			if !ok {
				continue
			}
			if got != tuple {
				t.Fatalf("%s on WAN %d: received %v, want %v", label, index+1, got, tuple)
			}
			received[index]++
			if received[index] > expected[index] {
				t.Fatalf(
					"%s: received %v packets on WAN A and WAN B, want %v",
					label,
					received,
					expected,
				)
			}
			deadline = time.Now().Add(time.Duration(ovsPacketRetry) * time.Millisecond)
		}
	}
	if received != expected {
		t.Fatalf("%s: received %v packets on WAN A and WAN B, want %v", label, received, expected)
	}
}
