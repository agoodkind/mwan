//go:build linux && ovs

package commandline_test

// The WAN service installs the rules for a software Open vSwitch bridge.
// Packet sockets observe the egress and the Ethernet and IP fields at each port.
// For example, IPv6 with DSCP 46 and ECN 3 exits the selected port with hop
// limit 63 and two new MAC addresses when it enters with hop limit 64.

import (
	"bytes"
	"context"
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
)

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
	socket := os.Getenv("MWAN_TEST_OVS_SOCKET")
	if socket == "" {
		t.Fatal("run make test-ovs to start a disposable OVS instance")
	}
	lan := ovsPacketLink(t, "pf-lan", "peer-pf-lan")
	selected := ovsPacketLink(t, "pf-selected", "peer-pf-sel")
	alternate := ovsPacketLink(t, "pf-alternate", "peer-pf-alt")
	document, err := os.ReadFile("testdata/ovs-packet-fields.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(socket)
	configuration := strings.ReplaceAll(string(document), "/run/openvswitch/", dir+"/")
	configuration = strings.Replace(configuration, filepath.Join(dir, "db.sock"), socket, 1)
	path := filepath.Join(t.TempDir(), "network.json")
	writeOVSPacketDocument(t, path, configuration)
	startOVSPacketService(t, path, "pf-lan", time.Hour)
	waitForOVSFieldRules(t, "unix:"+filepath.Join(dir, "br-pf.mgmt"))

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
}

func waitForOVSFieldRules(t *testing.T, bridge string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ovsReconcileWait)
	defer cancel()
	poll := time.NewTicker(25 * time.Millisecond)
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
