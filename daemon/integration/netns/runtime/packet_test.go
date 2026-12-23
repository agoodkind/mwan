//go:build netns

package runtime_test

import (
	"bytes"
	"context"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

// A disposable software OVS bridge connects virtual Ethernet peers. Packet sockets
// send UDP requests and replies and record addresses and ports at each receiver.
//
//	LAN peer <-> OVS rules <-> WAN peer
//
// Packet cases cover VLAN tags, IPv6 prefix translation, a fixed IPv4 mapping,
// and two clients that share one translated IPv4 address and need distinct
// public socket addresses.

type packetTuple struct {
	source, destination netip.AddrPort
}

func (p packetTuple) reply() packetTuple { return packetTuple{p.destination, p.source} }

func (p packetTuple) ethernetType() layers.EthernetType {
	if p.source.Addr().Is4() {
		return layers.EthernetTypeIPv4
	}
	return layers.EthernetTypeIPv6
}

func sendOVSUDP(t *testing.T, sender int, packet packetTuple, payload string) {
	t.Helper()
	sendOVSUDPWithFields(t, sender, packet, payload, 0, 64)
}

func sendOVSUDPWithFields(
	t *testing.T,
	sender int,
	packet packetTuple,
	payload string,
	trafficClass uint8,
	hopLimit uint8,
) {
	t.Helper()
	family := packet.ethernetType()
	src, dst := packet.source.Addr().AsSlice(), packet.destination.Addr().AsSlice()
	var network interface {
		gopacket.NetworkLayer
		gopacket.SerializableLayer
	}
	if family == layers.EthernetTypeIPv4 {
		network = &layers.IPv4{
			Version:  4,
			TOS:      trafficClass,
			TTL:      hopLimit,
			Protocol: layers.IPProtocolUDP,
			SrcIP:    src,
			DstIP:    dst,
		}
	} else {
		network = &layers.IPv6{
			Version:      6,
			TrafficClass: trafficClass,
			HopLimit:     hopLimit,
			NextHeader:   layers.IPProtocolUDP,
			SrcIP:        src,
			DstIP:        dst,
		}
	}
	send := ovsPacketSocket(t, sender, uint16(family))
	ethernet := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{2, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{2, 0, 0, 0, 0, 2},
		EthernetType: family,
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(packet.source.Port()),
		DstPort: layers.UDPPort(packet.destination.Port()),
	}
	if err := udp.SetNetworkLayerForChecksum(network); err != nil {
		t.Fatal(err)
	}
	data := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(
		data,
		options,
		ethernet,
		network,
		udp,
		gopacket.Payload(payload),
	); err != nil {
		t.Fatal(err)
	}
	target := &unix.SockaddrLinklayer{
		Ifindex:  sender,
		Protocol: bits.ReverseBytes16(uint16(family)),
	}
	if err := unix.Sendto(send, data.Bytes(), 0, target); err != nil {
		t.Fatal(err)
	}
}

func readOVSUDPTuple(t *testing.T, socket int, marker []byte) (packetTuple, bool) {
	t.Helper()
	var buffer [2048]byte
	length, _, err := unix.Recvfrom(socket, buffer[:], 0)
	if err != nil {
		t.Fatal(err)
	}
	frame := gopacket.NewPacket(buffer[:length], layers.LayerTypeEthernet, gopacket.Default)
	transport, ok := frame.TransportLayer().(*layers.UDP)
	if !ok || !bytes.Equal(transport.Payload, marker) {
		return packetTuple{}, false
	}
	ips := frame.NetworkLayer().NetworkFlow()
	source, ok := netip.AddrFromSlice(ips.Src().Raw())
	if !ok {
		t.Fatalf("invalid captured source %v", ips.Src())
	}
	destination, ok := netip.AddrFromSlice(ips.Dst().Raw())
	if !ok {
		t.Fatalf("invalid captured destination %v", ips.Dst())
	}
	return packetTuple{
		netip.AddrPortFrom(source.Unmap(), uint16(transport.SrcPort)),
		netip.AddrPortFrom(destination.Unmap(), uint16(transport.DstPort)),
	}, true
}

func sendReceiveUDP(
	t *testing.T,
	sender int,
	receiver int,
	packet packetTuple,
	payload string,
) packetTuple {
	t.Helper()
	receive := ovsPacketSocket(t, receiver, uint16(packet.ethernetType()))
	sendOVSUDP(t, sender, packet, payload)
	poll := []unix.PollFd{{Fd: int32(receive), Events: unix.POLLIN}}
	marker := []byte(payload)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pollOVSPackets(t, poll, 100) == 0 {
			continue
		}
		if tuple, ok := readOVSUDPTuple(t, receive, marker); ok {
			return tuple
		}
	}
	t.Fatalf(
		"interface %d did not receive UDP payload %q from interface %d",
		receiver,
		payload,
		sender,
	)
	return packetTuple{}
}

func TestOVSReadableTranslation(t *testing.T) {
	runOVSPacketTest(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			ports := map[string]int{}
			for _, port := range []string{
				"vlan-l",
				"vlan-w",
				"v6-l",
				"v6-w",
				"map-l",
				"map-w",
				"nat-l",
				"nat-w",
			} {
				ports[port] = ovsPacketLink(t, "rp-"+port, "peer-"+port)
			}
			vlan := &netlink.Vlan{
				LinkAttrs: netlink.LinkAttrs{Name: "peer-rp-tag", ParentIndex: ports["vlan-w"]},
				VlanId:    37,
			}
			if err := netlink.LinkAdd(vlan); err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetUp(vlan); err != nil {
				t.Fatal(err)
			}
			vlanLink, err := netlink.LinkByName("peer-rp-tag")
			if err != nil {
				t.Fatal(err)
			}
			ports["tag"] = vlanLink.Attrs().Index
			document, err := os.ReadFile("testdata/ovs-readable-packets.json")
			if err != nil {
				t.Fatal(err)
			}
			config := strings.ReplaceAll(string(document), "/run/openvswitch/", ovs.Dir+"/")
			path := filepath.Join(t.TempDir(), "network.json")
			writeOVSPacketDocument(t, path, config)
			startOVSPacketService(t, path, time.Hour)
			bridge := "unix:" + ovs.ManagementSocket("br-rp")
			deadline := time.Now().Add(ovsReconcileWait)
			for {
				data, err := runOVSTestCommand(
					t,
					"ovs-ofctl",
					"-O",
					"OpenFlow15",
					"dump-flows",
					bridge,
					"table=1",
				)
				if err == nil && bytes.Contains(data, []byte("ct_state=")) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf(
						"MWAN did not install the connection tracking rules: %v: %s",
						err,
						data,
					)
				}
				time.Sleep(15 * time.Millisecond)
			}
			server := netip.MustParseAddrPort("198.51.100.7:443")
			for _, tc := range []struct {
				name, lan, wan             string
				source, translated, server netip.AddrPort
			}{
				{
					"vlan",
					"vlan-l",
					"tag",
					netip.MustParseAddrPort("192.0.2.1:35001"),
					netip.MustParseAddrPort("192.0.2.1:35001"),
					server,
				},
				{
					"static-ipv4",
					"map-l",
					"map-w",
					netip.MustParseAddrPort("192.0.2.41:35002"),
					netip.MustParseAddrPort("203.0.113.41:35002"),
					server,
				},
				{
					"masked-ipv6",
					"v6-l",
					"v6-w",
					netip.MustParseAddrPort("[fd01:2345:6789:abcd:1234:5678:9abc:def0]:35003"),
					netip.MustParseAddrPort("[2001:db8:123:456:1234:5678:9abc:def0]:35003"),
					netip.MustParseAddrPort("[2001:db8:ffff::7]:443"),
				},
			} {
				t.Run(
					tc.name,
					func(t *testing.T) {
						original := packetTuple{tc.source, tc.server}
						out := sendReceiveUDP(
							t,
							ports[tc.lan],
							ports[tc.wan],
							original,
							tc.name+"-out",
						)
						if want := (packetTuple{tc.translated, tc.server}); out != want {
							t.Fatalf("outbound %v, want %v", out, want)
						}
						back := sendReceiveUDP(
							t,
							ports[tc.wan],
							ports[tc.lan],
							out.reply(),
							tc.name+"-reply",
						)
						if back != original.reply() {
							t.Fatalf("return %v, want %v", back, original.reply())
						}
					},
				)
			}
			t.Run(
				"shared-ipv4",
				func(t *testing.T) {
					public := netip.MustParseAddr("203.0.113.61")
					mappings := map[netip.AddrPort]packetTuple{}
					for i, client := range []string{"192.0.2.61:39000", "192.0.2.62:39000"} {
						original := packetTuple{netip.MustParseAddrPort(client), server}
						out := sendReceiveUDP(
							t,
							ports["nat-l"],
							ports["nat-w"],
							original,
							fmt.Sprintf("shared-%d", i),
						)
						if out.source.Addr() != public || out.destination != server {
							t.Fatalf("unexpected outbound tuple %v", out)
						}
						if _, exists := mappings[out.source]; exists {
							t.Fatalf("both clients used %v", out.source)
						}
						mappings[out.source] = original
					}
					for external, original := range mappings {
						back := sendReceiveUDP(
							t,
							ports["nat-w"],
							ports["nat-l"],
							packetTuple{server, external},
							"reply-"+original.source.String(),
						)
						if back != original.reply() {
							t.Fatalf(
								"reply for %v became %v; want %v",
								external,
								back,
								original.reply(),
							)
						}
					}
				},
			)
		},
	)
}

// Two Linux network namespaces provide the endpoints for a software VXLAN test.
//
//	tn-client <-> br-tun-tests <-> tn-underlay <-> vx73
//
// An IPv4 echo checks both directions of the VNI 73 tunnel. An IPv6 echo
// checks that the remote endpoint can use the translated LAN address.

func TestOVSReadableTunnel(t *testing.T) {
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
			for _, namespace := range []string{"tn-local", "tn-remote"} {
				run("ip", "netns", "add", namespace)
				t.Cleanup(func() {
					cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					if out, err := exec.CommandContext(
						cleanupCtx,
						"ip",
						"netns",
						"delete",
						namespace,
					).CombinedOutput(); err != nil {
						t.Errorf("remove %s: %v: %s", namespace, err, out)
					}
				})
			}
			ovsPacketLink(t, "tn-wire", "tn-endpoint")
			ovsPacketLink(t, "tn-in", "tn-client")
			run("ip", "link", "set", "tn-client", "netns", "tn-local")
			run("ip", "link", "set", "tn-endpoint", "netns", "tn-remote")

			// Only the underlay bridge uses ordinary Ethernet switching.
			// mwan installs the two rules on br-tun-tests from the network document.
			run(
				"ovs-vsctl",
				"add-br",
				"tn-underlay",
				"--",
				"set",
				"bridge",
				"tn-underlay",
				"datapath_type=netdev",
				"--",
				"add-port",
				"tn-underlay",
				"tn-wire",
			)
			t.Cleanup(func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if out, err := exec.CommandContext(
					cleanupCtx,
					"ovs-vsctl",
					"del-br",
					"tn-underlay",
				).CombinedOutput(); err != nil {
					t.Errorf("remove tunnel underlay: %v: %s", err, out)
				}
			})
			run("ip", "link", "set", "tn-underlay", "up")
			run("ip", "addr", "add", "192.0.2.1/30", "dev", "tn-underlay")
			run("ip", "-n", "tn-remote", "addr", "add", "192.0.2.2/30", "dev", "tn-endpoint")
			run("ip", "-n", "tn-remote", "link", "set", "tn-endpoint", "up")
			// IPv4 VXLAN permits the Linux endpoint to send a zero UDP checksum.
			// This mode exercises the return path without hardware checksum offload.
			run(
				"ip",
				"-n",
				"tn-remote",
				"link",
				"add",
				"vx73",
				"type",
				"vxlan",
				"id",
				"73",
				"local",
				"192.0.2.2",
				"remote",
				"192.0.2.1",
				"dev",
				"tn-endpoint",
				"dstport",
				"4789",
				"noudpcsum",
			)
			run("ip", "-n", "tn-remote", "addr", "add", "198.51.100.2/30", "dev", "vx73")
			run("ip", "-n", "tn-remote", "link", "set", "vx73", "up")
			run("ip", "-n", "tn-local", "addr", "add", "198.51.100.1/30", "dev", "tn-client")
			run("ip", "-n", "tn-local", "link", "set", "tn-client", "up")
			run("ovs-appctl", "ovs/route/add", "192.0.2.2/32", "tn-underlay")

			document, err := os.ReadFile("testdata/ovs-readable-tunnel.json")
			if err != nil {
				t.Fatal(err)
			}
			config := strings.ReplaceAll(string(document), "/run/openvswitch/", ovs.Dir+"/")
			path := filepath.Join(t.TempDir(), "network.json")
			writeOVSPacketDocument(t, path, config)
			startOVSPacketService(t, path, time.Hour)

			// Each namespace owns a single overlay endpoint. Only VNI 73 can deliver
			// the request to vx73, and only the return rule can deliver the echo reply.
			result := run(
				"ip",
				"netns",
				"exec",
				"tn-local",
				"ping",
				"-n",
				"-w",
				"10",
				"-c",
				"5",
				"-p",
				"6d77616e",
				"198.51.100.2",
			)
			if !strings.Contains(result, "bytes from 198.51.100.2:") {
				t.Fatalf("missing echo reply from the remote VXLAN interface: %s", result)
			}

			const internal = "fd01:203:405:1::1234"
			const external = "2001:db8:1:d550::1234"
			const remote = "2001:db8:ffff::7"
			const localMAC = "02:00:00:00:73:01"
			const remoteMAC = "02:00:00:00:73:02"
			run("ip", "-n", "tn-local", "link", "set", "tn-client", "address", localMAC)
			run("ip", "-n", "tn-remote", "link", "set", "vx73", "address", remoteMAC)
			run("ip", "-n", "tn-local", "addr", "add", internal+"/128", "dev", "tn-client", "nodad")
			run("ip", "-n", "tn-remote", "addr", "add", remote+"/128", "dev", "vx73", "nodad")
			run(
				"ip",
				"-n",
				"tn-local",
				"route",
				"add",
				remote+"/128",
				"dev",
				"tn-client",
				"src",
				internal,
			)
			run(
				"ip",
				"-n",
				"tn-remote",
				"route",
				"add",
				external+"/128",
				"dev",
				"vx73",
				"src",
				remote,
			)
			run(
				"ip",
				"-n",
				"tn-local",
				"neigh",
				"replace",
				remote,
				"lladdr",
				remoteMAC,
				"nud",
				"permanent",
				"dev",
				"tn-client",
			)
			run(
				"ip",
				"-n",
				"tn-remote",
				"neigh",
				"replace",
				external,
				"lladdr",
				localMAC,
				"nud",
				"permanent",
				"dev",
				"vx73",
			)
			// Only the LAN endpoint owns the internal address. The remote endpoint
			// can send the echo and accept its reply only under the external address.
			result = run(
				"ip",
				"netns",
				"exec",
				"tn-remote",
				"ping",
				"-6",
				"-n",
				"-w",
				"3",
				"-c",
				"1",
				external,
			)
			if !strings.Contains(result, "bytes from "+external+":") {
				t.Fatalf("missing translated IPv6 reply over VXLAN: %s", result)
			}
		},
	)
}

// The WAN service installs the rules for a software Open vSwitch bridge.
// Packet sockets observe the egress and the Ethernet and IP fields at each port.
// For example, IPv6 with DSCP 46 and ECN 3 exits the selected port with hop
// limit 63 and two new MAC addresses when it enters with hop limit 64.

const (
	ovsFieldDSCP          = 46
	ovsFieldInputLimit    = 64
	ovsFieldOutputLimit   = 63
	ovsFieldArrivalMillis = 1000
	ovsFieldSelectedSrc   = "02:00:00:00:01:01"
	ovsFieldSelectedDst   = "02:00:00:00:01:02"
)

type ovsFieldExpectation struct {
	trafficClass, hopLimit    uint8
	sourceMAC, destinationMAC string
}

func TestOVSReadablePacketFields(t *testing.T) {
	runOVSPacketTest(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			lan := ovsPacketLink(t, "pf-lan", "peer-pf-lan")
			selected := ovsPacketLink(t, "pf-selected", "peer-pf-sel")
			alternate := ovsPacketLink(t, "pf-alternate", "peer-pf-alt")
			document, err := os.ReadFile("testdata/ovs-packet-fields.json")
			if err != nil {
				t.Fatal(err)
			}
			configuration := strings.ReplaceAll(string(document), "/run/openvswitch/", ovs.Dir+"/")
			path := filepath.Join(t.TempDir(), "network.json")
			writeOVSPacketDocument(t, path, configuration)
			startOVSPacketService(t, path, time.Hour)
			waitForOVSFieldRules(t, "unix:"+ovs.ManagementSocket("br-pf"))

			for _, family := range []struct {
				name, client, server string
			}{
				{"IPv4", "192.0.2.17:35017", "198.51.100.31:443"},
				{"IPv6", "[2001:db8:1::17]:35017", "[2001:db8:2::31]:443"},
			} {
				t.Run(
					family.name,
					func(t *testing.T) {
						tuple := packetTuple{
							source:      netip.MustParseAddrPort(family.client),
							destination: netip.MustParseAddrPort(family.server),
						}
						checkOVSFieldPackets(t, tuple, lan, selected, alternate)
					},
				)
			}
		},
	)
}

func waitForOVSFieldRules(t *testing.T, bridge string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ovsReconcileWait)
	defer cancel()
	poll := time.NewTicker(15 * time.Millisecond)
	defer poll.Stop()
	for {
		output, err := exec.CommandContext(
			ctx,
			"ovs-ofctl",
			"-O",
			"OpenFlow15",
			"dump-flows",
			bridge,
			"table=0",
		).
			CombinedOutput()
		if err == nil && bytes.Contains(output, []byte("priority=100,")) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("WAN service did not install the packet field rules: %v: %s", err, output)
		case <-poll.C:
		}
	}
}

func checkOVSFieldPackets(t *testing.T, tuple packetTuple, lan, selected, alternate int) {
	t.Helper()
	family := uint16(tuple.ethernetType())
	lanCapture := ovsPacketSocket(t, lan, family)
	selectedCapture := ovsPacketSocket(t, selected, family)
	alternateCapture := ovsPacketSocket(t, alternate, family)
	for _, tc := range []struct {
		name          string
		egress, other int
		want          ovsFieldExpectation
	}{
		{
			name:   "matching DSCP with ECN 0",
			egress: selectedCapture,
			other:  alternateCapture,
			want: ovsFieldExpectation{
				ovsFieldDSCP << 2,
				ovsFieldOutputLimit,
				ovsFieldSelectedSrc,
				ovsFieldSelectedDst,
			},
		},
		{
			name:   "matching DSCP with ECN 3",
			egress: selectedCapture,
			other:  alternateCapture,
			want: ovsFieldExpectation{
				ovsFieldDSCP<<2 | 3,
				ovsFieldOutputLimit,
				ovsFieldSelectedSrc,
				ovsFieldSelectedDst,
			},
		},
		{
			name:   "different DSCP with ECN 3",
			egress: alternateCapture,
			other:  selectedCapture,
			want: ovsFieldExpectation{
				45<<2 | 3,
				ovsFieldInputLimit,
				"02:00:00:00:00:01",
				"02:00:00:00:00:02",
			},
		},
	} {
		sendOVSUDPWithFields(t, lan, tuple, tc.name, tc.want.trafficClass, ovsFieldInputLimit)
		frame := captureOVSFieldPacket(t, tc.egress, tc.other, tc.name)
		checkOVSFieldPacket(t, frame, tuple, tc.name, tc.want)
	}

	const expired = "matching DSCP with expired hop limit"
	sendOVSUDPWithFields(t, lan, tuple, expired, ovsFieldDSCP<<2|3, 1)
	for _, egress := range []struct {
		name    string
		capture int
	}{
		{"selected", selectedCapture},
		{"alternate", alternateCapture},
	} {
		if ovsPacketWithMarker(t, egress.capture, []byte(expired), ovsPacketRetry) != nil {
			t.Errorf("packet with TTL or hop limit 1 appeared on the %s port", egress.name)
		}
	}

	const reply = "reply from selected port"
	wantReply := ovsFieldExpectation{
		trafficClass:   ovsFieldDSCP<<2 | 2,
		hopLimit:       ovsFieldOutputLimit,
		sourceMAC:      "02:00:00:00:02:01",
		destinationMAC: "02:00:00:00:02:02",
	}
	replyTuple := tuple.reply()
	sendOVSUDPWithFields(t, selected, replyTuple, reply, wantReply.trafficClass, ovsFieldInputLimit)
	frame := captureOVSFieldPacket(t, lanCapture, alternateCapture, reply)
	checkOVSFieldPacket(t, frame, replyTuple, reply, wantReply)
}

func captureOVSFieldPacket(t *testing.T, egress, other int, payload string) gopacket.Packet {
	t.Helper()
	marker := []byte(payload)
	frame := ovsPacketWithMarker(t, egress, marker, ovsFieldArrivalMillis)
	if ovsPacketWithMarker(t, other, marker, ovsPacketRetry) != nil {
		t.Errorf("%q appeared on the wrong egress port", payload)
	}
	if frame == nil {
		t.Fatalf("%q did not appear on the expected egress port", payload)
	}
	return frame
}

func checkOVSFieldPacket(
	t *testing.T,
	frame gopacket.Packet,
	tuple packetTuple,
	payload string,
	want ovsFieldExpectation,
) {
	t.Helper()
	ethernet, ok := frame.LinkLayer().(*layers.Ethernet)
	if !ok {
		t.Fatalf("%q has link layer %T, want Ethernet", payload, frame.LinkLayer())
	}
	if ethernet.EthernetType != tuple.ethernetType() {
		t.Errorf("%q EtherType = %s, want %s", payload, ethernet.EthernetType, tuple.ethernetType())
	}
	if ethernet.SrcMAC.String() != want.sourceMAC {
		t.Errorf("%q Ethernet source = %s, want %s", payload, ethernet.SrcMAC, want.sourceMAC)
	}
	if ethernet.DstMAC.String() != want.destinationMAC {
		t.Errorf(
			"%q Ethernet destination = %s, want %s",
			payload,
			ethernet.DstMAC,
			want.destinationMAC,
		)
	}

	var trafficClass, hopLimit uint8
	var source, destination net.IP
	switch network := frame.NetworkLayer().(type) {
	case *layers.IPv4:
		trafficClass, hopLimit = network.TOS, network.TTL
		source, destination = network.SrcIP, network.DstIP
		if residual := gopacket.FoldChecksum(
			gopacket.ComputeChecksum(network.Contents, 0),
		); residual != 0 {
			t.Errorf(
				"%q has an invalid IPv4 header checksum, with residual %#04x",
				payload,
				residual,
			)
		}
	case *layers.IPv6:
		trafficClass, hopLimit = network.TrafficClass, network.HopLimit
		source, destination = network.SrcIP, network.DstIP
	default:
		t.Fatalf("%q has network layer %T, want IPv4 or IPv6", payload, frame.NetworkLayer())
	}
	if got, expected := trafficClass>>2, want.trafficClass>>2; got != expected {
		t.Errorf("%q DSCP = %d, want %d", payload, got, expected)
	}
	if got, expected := trafficClass&3, want.trafficClass&3; got != expected {
		t.Errorf("%q ECN = %d, want %d", payload, got, expected)
	}
	if hopLimit != want.hopLimit {
		t.Errorf("%q TTL or hop limit = %d, want %d", payload, hopLimit, want.hopLimit)
	}
	if !source.Equal(tuple.source.Addr().AsSlice()) ||
		!destination.Equal(tuple.destination.Addr().AsSlice()) {
		t.Errorf(
			"%q IP addresses = %s to %s, want %s to %s",
			payload,
			source,
			destination,
			tuple.source.Addr(),
			tuple.destination.Addr(),
		)
	}
	udp, ok := frame.TransportLayer().(*layers.UDP)
	if !ok {
		t.Fatalf("%q has transport layer %T, want UDP", payload, frame.TransportLayer())
	}
	if uint16(udp.SrcPort) != tuple.source.Port() ||
		uint16(udp.DstPort) != tuple.destination.Port() {
		t.Errorf(
			"%q UDP ports = %d to %d, want %d to %d",
			payload,
			udp.SrcPort,
			udp.DstPort,
			tuple.source.Port(),
			tuple.destination.Port(),
		)
	}
	if string(udp.Payload) != payload {
		t.Errorf("UDP payload = %q, want %q", udp.Payload, payload)
	}
}
