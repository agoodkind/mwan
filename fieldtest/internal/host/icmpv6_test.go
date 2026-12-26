package host_test

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestBuildAndValidateICMPv6PacketTooBig(t *testing.T) {
	t.Parallel()

	innerSrc := netip.MustParseAddr("2001:db8:20::2")
	innerDst := netip.MustParseAddr("fd00:10::2")
	outerSrc := netip.MustParseAddr("fd00:10::2")
	outerDst := netip.MustParseAddr("2001:db8:20::2")

	spec := runner.ICMPv6ErrorSpec{
		SendNS:             "probe",
		RecvNS:             "isp",
		SrcIP:              outerSrc,
		DstIP:              outerDst,
		ExpectedSrcIP:      outerSrc,
		ExpectedDstIP:      outerDst,
		InnerSrcIP:         innerSrc,
		InnerDstIP:         innerDst,
		ExpectedInnerSrcIP: innerSrc,
		ExpectedInnerDstIP: innerDst,
		InnerSrcPort:       42511,
		InnerDstPort:       41511,
		ReportedMTU:        1280,
	}

	raw, err := host.BuildICMPv6PacketTooBig(spec)
	if err != nil {
		t.Fatalf("BuildICMPv6PacketTooBig returned error: %v", err)
	}

	if len(raw) != 72 {
		t.Fatalf("len(raw) = %d, want 72", len(raw))
	}

	if !host.MatchICMPv6PacketTooBigPorts(raw, spec) {
		t.Fatal("MatchICMPv6PacketTooBigPorts returned false for built packet")
	}

	if err := host.ValidateICMPv6PacketTooBig(raw, outerSrc, outerDst, spec); err != nil {
		t.Fatalf("ValidateICMPv6PacketTooBig returned unexpected error: %v", err)
	}
}

func TestValidateICMPv6PacketTooBigRejectsBadChecksumAndMismatch(t *testing.T) {
	t.Parallel()

	outerSrc := netip.MustParseAddr("2001:db8:20::2")
	outerDst := netip.MustParseAddr("2001:db8:10:d903::2")
	innerSrc := netip.MustParseAddr("2001:db8:10:d903::2")
	innerDst := netip.MustParseAddr("2001:db8:20::2")

	spec := runner.ICMPv6ErrorSpec{
		SrcIP:              outerSrc,
		DstIP:              outerDst,
		ExpectedSrcIP:      outerSrc,
		ExpectedDstIP:      outerDst,
		InnerSrcIP:         innerSrc,
		InnerDstIP:         innerDst,
		ExpectedInnerSrcIP: innerSrc,
		ExpectedInnerDstIP: innerDst,
		InnerSrcPort:       41512,
		InnerDstPort:       42512,
		ReportedMTU:        1280,
	}

	raw, err := host.BuildICMPv6PacketTooBig(spec)
	if err != nil {
		t.Fatalf("BuildICMPv6PacketTooBig returned error: %v", err)
	}

	// Corrupt checksum byte and ensure validation fails.
	corruptChecksum := append([]byte(nil), raw...)
	corruptChecksum[2] ^= 0xff
	if err := host.ValidateICMPv6PacketTooBig(
		corruptChecksum,
		outerSrc,
		outerDst,
		spec,
	); err == nil {
		t.Fatal("ValidateICMPv6PacketTooBig accepted corrupted checksum")
	}

	// Corrupt MTU and recompute checksum so MTU check specifically fails.
	corruptMTU := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(corruptMTU[4:8], 1400)
	corruptMTU[2] = 0
	corruptMTU[3] = 0
	recomputed := host.IPv6UpperChecksum(outerSrc, outerDst, 58, corruptMTU)
	binary.BigEndian.PutUint16(corruptMTU[2:4], recomputed)
	if err := host.ValidateICMPv6PacketTooBig(corruptMTU, outerSrc, outerDst, spec); err == nil {
		t.Fatal("ValidateICMPv6PacketTooBig accepted mismatched MTU")
	}

	// Wrong expected inner source IP must fail.
	wrongInner := spec
	wrongInner.ExpectedInnerSrcIP = netip.MustParseAddr("fd00:10::2")
	if err := host.ValidateICMPv6PacketTooBig(raw, outerSrc, outerDst, wrongInner); err == nil {
		t.Fatal("ValidateICMPv6PacketTooBig accepted mismatched inner source IP")
	}

	// Different inner ports must not match port filter.
	wrongPorts := spec
	wrongPorts.InnerSrcPort = 49999
	if host.MatchICMPv6PacketTooBigPorts(raw, wrongPorts) {
		t.Fatal("MatchICMPv6PacketTooBigPorts matched wrong port")
	}
}

func TestBuildICMPv6PacketTooBigRejectsIPv4(t *testing.T) {
	t.Parallel()

	spec := runner.ICMPv6ErrorSpec{
		SrcIP:       netip.MustParseAddr("10.0.0.2"),
		DstIP:       netip.MustParseAddr("2001:db8:20::2"),
		InnerSrcIP:  netip.MustParseAddr("2001:db8:20::2"),
		InnerDstIP:  netip.MustParseAddr("fd00:10::2"),
		ReportedMTU: 1280,
	}

	if _, err := host.BuildICMPv6PacketTooBig(spec); err == nil {
		t.Fatal("BuildICMPv6PacketTooBig accepted IPv4 address")
	}
}
