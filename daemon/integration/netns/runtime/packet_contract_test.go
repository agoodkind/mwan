//go:build netns

package runtime_test

// Shared packet contract runner for the kernel and OVS dataplanes. Every case
// in packetContractCases runs against both adapters with full Layer 3 packet
// and checksum verification.
//
// For example, TestPacketContract runs TestPacketContract/kernel and
// TestPacketContract/ovs over the same table of NPTv6, IPv4 NAT, ICMP, and
// fragmentation cases.

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	pcReceiveTimeout = 2 * time.Second
	pcDropWait       = 75 * time.Millisecond
)

type packetContractAdapter interface {
	send(t *testing.T, side packetSide, l3Packet []byte)
	receive(
		t *testing.T,
		side packetSide,
		etherType uint16,
		timeout time.Duration,
		match func([]byte) bool,
	) []byte
	receiveAll(
		t *testing.T,
		side packetSide,
		etherType uint16,
		timeout time.Duration,
		match func([]byte) bool,
		complete func([][]byte) bool,
	) [][]byte
	assertHealthy(t *testing.T)
}

func TestPacketContract(t *testing.T) {
	t.Run("kernel", runKernelPacketContract)
	t.Run("ovs", runOVSPacketContract)
}

func runPacketContractSuite(t *testing.T, adapter packetContractAdapter) {
	t.Helper()

	for _, tc := range packetContractCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			for _, step := range tc.steps {
				runPacketContractStep(t, adapter, step)
			}
		})
	}
}

func runPacketContractStep(
	t *testing.T,
	adapter packetContractAdapter,
	step packetContractStep,
) {
	t.Helper()

	switch step.expect {
	case expectExact:
		for _, pkt := range step.inputPackets {
			adapter.send(t, step.inSide, pkt)
		}
		got := adapter.receive(t, step.outSide, step.etherType, pcReceiveTimeout, step.match)
		if got == nil {
			t.Fatalf(
				"step %q: did not receive expected packet on %s",
				step.label,
				step.outSide,
			)
		}
		verifyExactL3Packet(t, step.label, got, step.expectedPacket)
	case expectDrop:
		for _, pkt := range step.inputPackets {
			adapter.send(t, step.inSide, pkt)
		}
		if got := adapter.receive(t, step.outSide, step.etherType, pcDropWait, step.match); got != nil {
			t.Fatalf(
				"step %q: expected drop on %s, but received %x",
				step.label,
				step.outSide,
				got,
			)
		}
	case expectValidOrDrop:
		for _, pkt := range step.inputPackets {
			adapter.send(t, step.inSide, pkt)
		}
		if got := adapter.receive(t, step.outSide, step.etherType, pcDropWait, step.match); got != nil {
			verifyValidIPv6ICMPPacket(t, step.label, got)
		}
		adapter.assertHealthy(t)
	case expectReassembled:
		for _, pkt := range step.inputPackets {
			adapter.send(t, step.inSide, pkt)
		}
		packets := adapter.receiveAll(
			t,
			step.outSide,
			step.etherType,
			pcReceiveTimeout,
			step.match,
			func(captured [][]byte) bool {
				return reassembleComplete(step.expectedReassembled.version, captured)
			},
		)
		if len(packets) == 0 {
			t.Fatalf(
				"step %q: did not receive fragmented or reassembled packets on %s",
				step.label,
				step.outSide,
			)
		}
		verifyReassembledUDPPacket(t, step.label, packets, step.expectedReassembled)
	default:
		t.Fatalf("step %q: unknown expectation %d", step.label, step.expect)
	}
}

func verifyExactL3Packet(t *testing.T, label string, got, want []byte) {
	t.Helper()

	if !bytes.Equal(got, want) {
		t.Fatalf(
			"step %q: packet bytes differ\nreceived (%d bytes): %x\nexpected (%d bytes): %x",
			label,
			len(got),
			got,
			len(want),
			want,
		)
	}
	verifyPacketChecksums(t, label, got)
}

func verifyPacketChecksums(t *testing.T, label string, l3 []byte) {
	t.Helper()

	if len(l3) == 0 {
		t.Fatalf("step %q: empty packet", label)
	}
	switch l3[0] >> 4 {
	case 4:
		verifyIPv4Checksums(t, label, l3)
	case 6:
		verifyIPv6Checksums(t, label, l3)
	default:
		t.Fatalf("step %q: unexpected IP version %d", label, l3[0]>>4)
	}
}

func verifyIPv4Checksums(t *testing.T, label string, l3 []byte) {
	t.Helper()

	if len(l3) < 20 {
		t.Fatalf("step %q: truncated IPv4 packet (%d bytes)", label, len(l3))
	}
	ihl := int(l3[0]&0x0f) * 4
	if ihl < 20 || len(l3) < ihl {
		t.Fatalf("step %q: invalid IPv4 IHL %d for length %d", label, ihl, len(l3))
	}
	if res := internetChecksum(l3[:ihl]); res != 0 {
		t.Fatalf("step %q: invalid IPv4 header checksum residual %#04x", label, res)
	}
	proto := layers.IPProtocol(l3[9])
	payload := l3[ihl:]
	switch proto {
	case layers.IPProtocolTCP, layers.IPProtocolUDP:
		if res := ipv4PseudoChecksum(l3[12:16], l3[16:20], uint8(proto), payload); res != 0 {
			t.Fatalf("step %q: invalid IPv4 %s checksum residual %#04x", label, proto, res)
		}
	case layers.IPProtocolICMPv4:
		if res := internetChecksum(payload); res != 0 {
			t.Fatalf("step %q: invalid ICMPv4 checksum residual %#04x", label, res)
		}
		if len(payload) >= 8 && (payload[0] == 3 || payload[0] == 11) && len(payload) >= 28 {
			quoted := payload[8:]
			qIHL := int(quoted[0]&0x0f) * 4
			if qIHL >= 20 && len(quoted) >= qIHL {
				if res := internetChecksum(quoted[:qIHL]); res != 0 {
					t.Fatalf(
						"step %q: invalid quoted IPv4 header checksum residual %#04x",
						label,
						res,
					)
				}
			}
		}
	}
}

func verifyIPv6Checksums(t *testing.T, label string, l3 []byte) {
	t.Helper()

	if len(l3) < 40 {
		t.Fatalf("step %q: truncated IPv6 packet (%d bytes)", label, len(l3))
	}
	payloadLen := int(binary.BigEndian.Uint16(l3[4:6]))
	if len(l3) < 40+payloadLen {
		t.Fatalf(
			"step %q: IPv6 payload length %d exceeds packet length %d",
			label,
			payloadLen,
			len(l3),
		)
	}
	next := layers.IPProtocol(l3[6])
	payload := l3[40 : 40+payloadLen]
	switch next {
	case layers.IPProtocolTCP, layers.IPProtocolUDP, layers.IPProtocolICMPv6:
		if res := ipv6PseudoChecksum(l3[8:24], l3[24:40], uint8(next), payload); res != 0 {
			t.Fatalf("step %q: invalid IPv6 %s checksum residual %#04x", label, next, res)
		}
	}
}

func verifyValidIPv6ICMPPacket(t *testing.T, label string, l3 []byte) {
	t.Helper()

	if len(l3) < 48 {
		t.Fatalf("step %q: truncated ICMPv6 packet (%d bytes)", label, len(l3))
	}
	if l3[0]>>4 != 6 {
		t.Fatalf("step %q: expected IPv6 packet, got version %d", label, l3[0]>>4)
	}
	if layers.IPProtocol(l3[6]) != layers.IPProtocolICMPv6 {
		t.Fatalf("step %q: expected ICMPv6 next header, got %d", label, l3[6])
	}
	verifyIPv6Checksums(t, label, l3)
}

func verifyReassembledUDPPacket(
	t *testing.T,
	label string,
	captured [][]byte,
	want *reassembledExpectation,
) {
	t.Helper()

	var src, dst netip.Addr
	var hopOrTTL uint8
	var udpBytes []byte

	switch want.version {
	case 4:
		src, dst, hopOrTTL, udpBytes = reassembleIPv4(t, label, captured)
		if res := ipv4PseudoChecksum(
			src.AsSlice(),
			dst.AsSlice(),
			uint8(layers.IPProtocolUDP),
			udpBytes,
		); res != 0 {
			t.Fatalf("step %q: invalid reassembled IPv4 UDP checksum residual %#04x", label, res)
		}
	case 6:
		src, dst, hopOrTTL, udpBytes = reassembleIPv6(t, label, captured)
		if res := ipv6PseudoChecksum(
			src.AsSlice(),
			dst.AsSlice(),
			uint8(layers.IPProtocolUDP),
			udpBytes,
		); res != 0 {
			t.Fatalf("step %q: invalid reassembled IPv6 UDP checksum residual %#04x", label, res)
		}
	default:
		t.Fatalf("step %q: unsupported IP version %d", label, want.version)
	}

	if src != want.srcAddr || dst != want.dstAddr {
		t.Fatalf(
			"step %q: reassembled addresses %s -> %s, want %s -> %s",
			label,
			src,
			dst,
			want.srcAddr,
			want.dstAddr,
		)
	}
	if hopOrTTL != want.hopOrTTL {
		t.Fatalf("step %q: reassembled TTL/HopLimit %d, want %d", label, hopOrTTL, want.hopOrTTL)
	}
	if len(udpBytes) < 8 {
		t.Fatalf("step %q: reassembled UDP shorter than header (%d bytes)", label, len(udpBytes))
	}
	gotSrcPort := binary.BigEndian.Uint16(udpBytes[0:2])
	gotDstPort := binary.BigEndian.Uint16(udpBytes[2:4])
	if gotSrcPort != want.srcPort || gotDstPort != want.dstPort {
		t.Fatalf(
			"step %q: reassembled UDP ports %d -> %d, want %d -> %d",
			label,
			gotSrcPort,
			gotDstPort,
			want.srcPort,
			want.dstPort,
		)
	}
	gotPayload := udpBytes[8:]
	if !bytes.Equal(gotPayload, want.udpPayload) {
		t.Fatalf(
			"step %q: reassembled UDP payload %q, want %q",
			label,
			gotPayload,
			want.udpPayload,
		)
	}
}

type fragmentSlice struct {
	offset int
	more   bool
	data   []byte
}

func reassembleComplete(version uint8, captured [][]byte) bool {
	if len(captured) == 0 {
		return false
	}
	var frags []fragmentSlice
	for _, pkt := range captured {
		switch version {
		case 4:
			if len(pkt) < 20 {
				continue
			}
			ihl := int(pkt[0]&0x0f) * 4
			totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
			if ihl < 20 || totalLen > len(pkt) || totalLen < ihl {
				continue
			}
			fragField := binary.BigEndian.Uint16(pkt[6:8])
			more := (fragField & 0x2000) != 0
			offset := int(fragField&0x1fff) * 8
			if offset == 0 && !more {
				return true
			}
			frags = append(frags, fragmentSlice{offset: offset, more: more, data: pkt[ihl:totalLen]})
		case 6:
			if len(pkt) < 40 {
				continue
			}
			payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
			if 40+payloadLen > len(pkt) {
				continue
			}
			if layers.IPProtocol(pkt[6]) != layers.IPProtocolIPv6Fragment {
				return true
			}
			if payloadLen < 8 {
				continue
			}
			fragOff := binary.BigEndian.Uint16(pkt[42:44])
			more := (fragOff & 0x1) != 0
			offset := int(fragOff & 0xfff8)
			frags = append(frags, fragmentSlice{
				offset: offset,
				more:   more,
				data:   pkt[48 : 40+payloadLen],
			})
		}
	}

	return fragmentsContiguous(frags)
}

func fragmentsContiguous(frags []fragmentSlice) bool {
	if len(frags) == 0 {
		return false
	}
	sorted := slices.Clone(frags)
	slices.SortFunc(sorted, func(a, b fragmentSlice) int {
		return a.offset - b.offset
	})
	cursor := 0
	sawFinal := false
	for _, f := range sorted {
		if f.offset > cursor {
			return false
		}
		if end := f.offset + len(f.data); end > cursor {
			cursor = end
		}
		if !f.more {
			sawFinal = true
		}
	}

	return sawFinal && cursor > 0
}

func reassembleIPv4(
	t *testing.T,
	label string,
	captured [][]byte,
) (netip.Addr, netip.Addr, uint8, []byte) {
	t.Helper()

	var src, dst netip.Addr
	var ttl uint8
	var frags []fragmentSlice

	for _, pkt := range captured {
		if len(pkt) < 20 {
			t.Fatalf("step %q: truncated IPv4 fragment (%d bytes)", label, len(pkt))
		}
		ihl := int(pkt[0]&0x0f) * 4
		if res := internetChecksum(pkt[:ihl]); res != 0 {
			t.Fatalf("step %q: invalid IPv4 fragment checksum residual %#04x", label, res)
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		src, _ = netip.AddrFromSlice(pkt[12:16])
		dst, _ = netip.AddrFromSlice(pkt[16:20])
		ttl = pkt[8]
		fragField := binary.BigEndian.Uint16(pkt[6:8])
		more := (fragField & 0x2000) != 0
		offset := int(fragField&0x1fff) * 8
		if offset == 0 && !more {
			return src, dst, ttl, pkt[ihl:totalLen]
		}
		frags = append(frags, fragmentSlice{offset: offset, more: more, data: pkt[ihl:totalLen]})
	}

	return src, dst, ttl, joinFragments(t, label, frags)
}

func reassembleIPv6(
	t *testing.T,
	label string,
	captured [][]byte,
) (netip.Addr, netip.Addr, uint8, []byte) {
	t.Helper()

	var src, dst netip.Addr
	var hopLimit uint8
	var frags []fragmentSlice

	for _, pkt := range captured {
		if len(pkt) < 40 {
			t.Fatalf("step %q: truncated IPv6 fragment (%d bytes)", label, len(pkt))
		}
		payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		src, _ = netip.AddrFromSlice(pkt[8:24])
		dst, _ = netip.AddrFromSlice(pkt[24:40])
		hopLimit = pkt[7]
		if layers.IPProtocol(pkt[6]) != layers.IPProtocolIPv6Fragment {
			return src, dst, hopLimit, pkt[40 : 40+payloadLen]
		}
		fragOff := binary.BigEndian.Uint16(pkt[42:44])
		more := (fragOff & 0x1) != 0
		offset := int(fragOff & 0xfff8)
		frags = append(frags, fragmentSlice{
			offset: offset,
			more:   more,
			data:   pkt[48 : 40+payloadLen],
		})
	}

	return src, dst, hopLimit, joinFragments(t, label, frags)
}

func joinFragments(t *testing.T, label string, frags []fragmentSlice) []byte {
	t.Helper()

	slices.SortFunc(frags, func(a, b fragmentSlice) int {
		return a.offset - b.offset
	})
	total := 0
	for _, f := range frags {
		if end := f.offset + len(f.data); end > total {
			total = end
		}
	}
	out := make([]byte, total)
	for _, f := range frags {
		copy(out[f.offset:], f.data)
	}
	if len(out) == 0 {
		t.Fatalf("step %q: empty reassembled payload", label)
	}

	return out
}

func internetChecksum(data []byte) uint16 {
	return gopacket.FoldChecksum(gopacket.ComputeChecksum(data, 0))
}

func ipv4PseudoChecksum(src, dst []byte, proto uint8, payload []byte) uint16 {
	var pseudo [12]byte
	copy(pseudo[0:4], src)
	copy(pseudo[4:8], dst)
	pseudo[9] = proto
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(payload)))

	csum := gopacket.ComputeChecksum(pseudo[:], 0)
	csum = gopacket.ComputeChecksum(payload, csum)

	return gopacket.FoldChecksum(csum)
}

func ipv6PseudoChecksum(src, dst []byte, nextHeader uint8, payload []byte) uint16 {
	var pseudo [40]byte
	copy(pseudo[0:16], src)
	copy(pseudo[16:32], dst)
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(payload)))
	pseudo[39] = nextHeader

	csum := gopacket.ComputeChecksum(pseudo[:], 0)
	csum = gopacket.ComputeChecksum(payload, csum)

	return gopacket.FoldChecksum(csum)
}

func matchContains(needle []byte) func([]byte) bool {
	return func(l3 []byte) bool {
		return bytes.Contains(l3, needle)
	}
}

func matchICMPv6TypeAndMTU(icmpType uint8, mtu uint32) func([]byte) bool {
	return func(l3 []byte) bool {
		if len(l3) < 48 || l3[0]>>4 != 6 || layers.IPProtocol(l3[6]) != layers.IPProtocolICMPv6 {
			return false
		}

		return l3[40] == icmpType && binary.BigEndian.Uint32(l3[44:48]) == mtu
	}
}

func matchICMPv4Error(icmpType, icmpCode uint8, ipID uint16) func([]byte) bool {
	return func(l3 []byte) bool {
		if len(l3) < 28 || l3[0]>>4 != 4 || layers.IPProtocol(l3[9]) != layers.IPProtocolICMPv4 {
			return false
		}
		ihl := int(l3[0]&0x0f) * 4
		if len(l3) < ihl+8 {
			return false
		}

		return binary.BigEndian.Uint16(l3[4:6]) == ipID &&
			l3[ihl] == icmpType &&
			l3[ihl+1] == icmpCode
	}
}

func matchIPv4UDPOrFragment(
	src, dst netip.Addr,
	ipID, srcPort, dstPort uint16,
) func([]byte) bool {
	return func(l3 []byte) bool {
		if len(l3) < 20 || l3[0]>>4 != 4 || layers.IPProtocol(l3[9]) != layers.IPProtocolUDP {
			return false
		}
		gotSrc, _ := netip.AddrFromSlice(l3[12:16])
		gotDst, _ := netip.AddrFromSlice(l3[16:20])
		if gotSrc != src || gotDst != dst {
			return false
		}
		if binary.BigEndian.Uint16(l3[4:6]) == ipID {
			return true
		}
		ihl := int(l3[0]&0x0f) * 4
		fragField := binary.BigEndian.Uint16(l3[6:8])
		if (fragField&0x3fff) == 0 && len(l3) >= ihl+8 {
			return binary.BigEndian.Uint16(l3[ihl:ihl+2]) == srcPort &&
				binary.BigEndian.Uint16(l3[ihl+2:ihl+4]) == dstPort
		}

		return false
	}
}

func matchIPv6UDPOrFragment(
	src, dst netip.Addr,
	srcPort, dstPort uint16,
) func([]byte) bool {
	return func(l3 []byte) bool {
		if len(l3) < 48 || l3[0]>>4 != 6 {
			return false
		}
		gotSrc, _ := netip.AddrFromSlice(l3[8:24])
		gotDst, _ := netip.AddrFromSlice(l3[24:40])
		if gotSrc != src || gotDst != dst {
			return false
		}
		switch layers.IPProtocol(l3[6]) {
		case layers.IPProtocolIPv6Fragment:
			// Linux nf_defrag_ipv6 may re-fragment with a fresh fragment ID.
			return layers.IPProtocol(l3[40]) == layers.IPProtocolUDP
		case layers.IPProtocolUDP:
			return binary.BigEndian.Uint16(l3[40:42]) == srcPort &&
				binary.BigEndian.Uint16(l3[42:44]) == dstPort
		default:
			return false
		}
	}
}
