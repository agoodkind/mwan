package host

// Pure-Go ICMPv6 Packet Too Big wire encoding, RFC 4443 IPv6 pseudo-header
// checksum computation, and translated packet validation.
//
// Example:
//
//	BuildICMPv6PacketTooBig serializes a Type 2 ICMPv6 message quoting an
//	IPv6+UDP packet so Linux raw sockets can send and verify NPTv6 error
//	translation.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	icmpv6TypePacketTooBig  = 2
	icmpv6CodePacketTooBig  = 0
	icmpv6HeaderBytes       = 8
	ipv6HeaderBytes         = 40
	udpHeaderBytes          = 8
	icmpv6MinPTBBytes       = icmpv6HeaderBytes + ipv6HeaderBytes + udpHeaderBytes
	ipv6VersionByte         = 0x60
	ipv6VersionShift        = 4
	ipv6VersionNumber       = 6
	protoUDP                = 17
	protoICMPv6             = 58
	quotedHopLimit          = 63
	ipv6AddrBytes           = 16
	ipv6PseudoHeaderBytes   = 40
	onesCompFoldShift       = 16
	onesCompLowMask         = 0xffff
	udpZeroChecksumFallback = 0xffff
	wordBytes               = 2
	byteShift               = 8
	quotedPayloadLen        = 16
)

var (
	errICMPv6InvalidAddr     = errors.New("ICMPv6 Packet Too Big requires valid IPv6 addresses")
	errICMPv6PacketTooShort  = errors.New("ICMPv6 Packet Too Big payload too short")
	errICMPv6WrongTypeCode   = errors.New("unexpected ICMPv6 type or code")
	errICMPv6WrongMTU        = errors.New("ICMPv6 Packet Too Big MTU mismatch")
	errICMPv6WrongOuterSrc   = errors.New("ICMPv6 outer source IP mismatch")
	errICMPv6WrongOuterDst   = errors.New("ICMPv6 outer destination IP mismatch")
	errICMPv6BadChecksum     = errors.New("ICMPv6 checksum mismatch")
	errICMPv6BadInnerVersion = errors.New("quoted IPv6 header version mismatch")
	errICMPv6BadInnerProto   = errors.New("quoted IPv6 next header is not UDP")
	errICMPv6WrongInnerSrc   = errors.New("quoted inner source IP mismatch")
	errICMPv6WrongInnerDst   = errors.New("quoted inner destination IP mismatch")
	errICMPv6WrongInnerPorts = errors.New("quoted inner UDP ports mismatch")
)

// BuildICMPv6PacketTooBig serializes an ICMPv6
// Packet Too Big (Type 2, Code 0) message with
// an embedded quoted IPv6+UDP packet and valid
// RFC 4443 ICMPv6 and UDP checksums.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	SendAndVerifyICMPv6Error and
//	SendICMPv6ErrorFlood (icmpv6_linux.go)
//
// What it does:
//  1. Validates that outer and inner addresses
//     are IPv6 addresses.
//  2. Encodes the quoted IPv6 and UDP headers
//     with a deterministic 16-byte marker and
//     valid UDP checksum.
//  3. Encodes the ICMPv6 Type 2 header with
//     ReportedMTU and RFC 4443 checksum.
//
// Example:
//
//	BuildICMPv6PacketTooBig returns 72 bytes:
//	8-byte ICMPv6 header, 40-byte quoted IPv6
//	header, 8-byte quoted UDP header, and
//	16-byte marker payload.
func BuildICMPv6PacketTooBig(spec runner.ICMPv6ErrorSpec) ([]byte, error) {
	if !isValidIPv6(spec.SrcIP) || !isValidIPv6(spec.DstIP) ||
		!isValidIPv6(spec.InnerSrcIP) || !isValidIPv6(spec.InnerDstIP) {
		return nil, errICMPv6InvalidAddr
	}

	quotedPayload := []byte("mwan-icmpv6-ptb!")
	const quotedUDPLen uint16 = udpHeaderBytes + quotedPayloadLen
	udpSeg := make([]byte, quotedUDPLen)
	binary.BigEndian.PutUint16(udpSeg[0:2], spec.InnerSrcPort)
	binary.BigEndian.PutUint16(udpSeg[2:4], spec.InnerDstPort)
	binary.BigEndian.PutUint16(udpSeg[4:6], quotedUDPLen)
	copy(udpSeg[udpHeaderBytes:], quotedPayload)

	udpSum := IPv6UpperChecksum(spec.InnerSrcIP, spec.InnerDstIP, protoUDP, udpSeg)
	if udpSum == 0 {
		udpSum = udpZeroChecksumFallback
	}

	binary.BigEndian.PutUint16(udpSeg[6:8], udpSum)

	totalLen := icmpv6HeaderBytes + ipv6HeaderBytes + int(quotedUDPLen)
	msg := make([]byte, totalLen)
	msg[0] = icmpv6TypePacketTooBig
	msg[1] = icmpv6CodePacketTooBig
	binary.BigEndian.PutUint32(msg[4:8], spec.ReportedMTU)

	inner := msg[icmpv6HeaderBytes:]
	inner[0] = ipv6VersionByte
	binary.BigEndian.PutUint16(inner[4:6], quotedUDPLen)
	inner[6] = protoUDP
	inner[7] = quotedHopLimit
	innerSrc := spec.InnerSrcIP.As16()
	innerDst := spec.InnerDstIP.As16()
	copy(inner[8:8+ipv6AddrBytes], innerSrc[:])
	copy(inner[8+ipv6AddrBytes:ipv6HeaderBytes], innerDst[:])
	copy(inner[ipv6HeaderBytes:], udpSeg)

	icmpSum := IPv6UpperChecksum(spec.SrcIP, spec.DstIP, protoICMPv6, msg)
	binary.BigEndian.PutUint16(msg[2:4], icmpSum)

	return msg, nil
}

// MatchICMPv6PacketTooBigPorts reports whether
// raw is an ICMPv6 Packet Too Big carrying a
// quoted IPv6+UDP packet with InnerSrcPort and
// InnerDstPort.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	SendAndVerifyICMPv6Error (icmpv6_linux.go)
//
// What it does:
//  1. Checks length, ICMPv6 Type 2 / Code 0,
//     quoted IPv6 version, and UDP next header.
//  2. Compares quoted UDP source and destination
//     ports against spec.
//
// Example:
//
//	Returns false for unrelated Neighbor
//	Discovery or Echo packets on the raw socket.
func MatchICMPv6PacketTooBigPorts(raw []byte, spec runner.ICMPv6ErrorSpec) bool {
	if len(raw) < icmpv6MinPTBBytes {
		return false
	}

	if raw[0] != icmpv6TypePacketTooBig || raw[1] != icmpv6CodePacketTooBig {
		return false
	}

	inner := raw[icmpv6HeaderBytes:]
	if (inner[0] >> ipv6VersionShift) != ipv6VersionNumber {
		return false
	}

	if inner[6] != protoUDP {
		return false
	}

	udpHdr := inner[ipv6HeaderBytes:]
	srcPort := binary.BigEndian.Uint16(udpHdr[0:2])
	dstPort := binary.BigEndian.Uint16(udpHdr[2:4])

	return srcPort == spec.InnerSrcPort && dstPort == spec.InnerDstPort
}

// ValidateICMPv6PacketTooBig verifies outer
// addresses, MTU, RFC 4443 checksum, and quoted
// IPv6+UDP headers of a received ICMPv6 Packet
// Too Big payload.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	SendAndVerifyICMPv6Error (icmpv6_linux.go)
//
// What it does:
//  1. Checks length, ICMPv6 Type 2 / Code 0,
//     and ReportedMTU.
//  2. Verifies outerSrc, outerDst, and the
//     RFC 4443 ICMPv6 checksum.
//  3. Verifies quoted IPv6 source, destination,
//     and UDP ports against spec.
//
// Example:
//
//	Returns nil when NPTv6 translated both outer
//	and inner prefixes and updated the ICMPv6
//	checksum cleanly.
func ValidateICMPv6PacketTooBig(
	raw []byte,
	outerSrc netip.Addr,
	outerDst netip.Addr,
	spec runner.ICMPv6ErrorSpec,
) error {
	if len(raw) < icmpv6MinPTBBytes {
		slog.Error(
			"ICMPv6 Packet Too Big too short",
			"bytes",
			len(raw),
			"err",
			errICMPv6PacketTooShort,
		)

		return fmt.Errorf("%w: got %d bytes", errICMPv6PacketTooShort, len(raw))
	}

	if raw[0] != icmpv6TypePacketTooBig || raw[1] != icmpv6CodePacketTooBig {
		slog.Error(
			"unexpected ICMPv6 type or code",
			"type",
			raw[0],
			"code",
			raw[1],
			"err",
			errICMPv6WrongTypeCode,
		)

		return fmt.Errorf("%w: type=%d code=%d", errICMPv6WrongTypeCode, raw[0], raw[1])
	}

	gotMTU := binary.BigEndian.Uint32(raw[4:8])
	if gotMTU != spec.ReportedMTU {
		slog.Error(
			"ICMPv6 Packet Too Big MTU mismatch",
			"got",
			gotMTU,
			"want",
			spec.ReportedMTU,
			"err",
			errICMPv6WrongMTU,
		)

		return fmt.Errorf("%w: got %d want %d", errICMPv6WrongMTU, gotMTU, spec.ReportedMTU)
	}

	if outerSrc != spec.ExpectedSrcIP {
		slog.Error(
			"ICMPv6 outer source IP mismatch",
			"got",
			outerSrc,
			"want",
			spec.ExpectedSrcIP,
			"err",
			errICMPv6WrongOuterSrc,
		)

		return fmt.Errorf(
			"%w: got %s want %s",
			errICMPv6WrongOuterSrc,
			outerSrc,
			spec.ExpectedSrcIP,
		)
	}

	if outerDst != spec.ExpectedDstIP {
		slog.Error(
			"ICMPv6 outer destination IP mismatch",
			"got",
			outerDst,
			"want",
			spec.ExpectedDstIP,
			"err",
			errICMPv6WrongOuterDst,
		)

		return fmt.Errorf(
			"%w: got %s want %s",
			errICMPv6WrongOuterDst,
			outerDst,
			spec.ExpectedDstIP,
		)
	}

	if err := verifyICMPv6Checksum(outerSrc, outerDst, raw); err != nil {
		return err
	}

	return validateQuotedIPv6UDP(raw[icmpv6HeaderBytes:], spec)
}

func verifyICMPv6Checksum(outerSrc netip.Addr, outerDst netip.Addr, raw []byte) error {
	gotSum := binary.BigEndian.Uint16(raw[2:4])
	zeroed := make([]byte, len(raw))
	copy(zeroed, raw)
	zeroed[2] = 0
	zeroed[3] = 0

	wantSum := IPv6UpperChecksum(outerSrc, outerDst, protoICMPv6, zeroed)
	if gotSum != wantSum {
		slog.Error(
			"ICMPv6 checksum mismatch",
			"got",
			gotSum,
			"want",
			wantSum,
			"err",
			errICMPv6BadChecksum,
		)

		return fmt.Errorf("%w: got 0x%04x want 0x%04x", errICMPv6BadChecksum, gotSum, wantSum)
	}

	return nil
}

func validateQuotedIPv6UDP(inner []byte, spec runner.ICMPv6ErrorSpec) error {
	if (inner[0] >> ipv6VersionShift) != ipv6VersionNumber {
		slog.Error(
			"quoted IPv6 version mismatch",
			"got",
			inner[0]>>ipv6VersionShift,
			"err",
			errICMPv6BadInnerVersion,
		)

		return fmt.Errorf("%w: got %d", errICMPv6BadInnerVersion, inner[0]>>ipv6VersionShift)
	}

	if inner[6] != protoUDP {
		slog.Error(
			"quoted IPv6 next header mismatch",
			"got",
			inner[6],
			"err",
			errICMPv6BadInnerProto,
		)

		return fmt.Errorf("%w: got %d", errICMPv6BadInnerProto, inner[6])
	}

	var srcBytes [ipv6AddrBytes]byte
	var dstBytes [ipv6AddrBytes]byte
	copy(srcBytes[:], inner[8:8+ipv6AddrBytes])
	copy(dstBytes[:], inner[8+ipv6AddrBytes:ipv6HeaderBytes])

	gotInnerSrc := netip.AddrFrom16(srcBytes)
	gotInnerDst := netip.AddrFrom16(dstBytes)
	if gotInnerSrc != spec.ExpectedInnerSrcIP {
		slog.Error(
			"quoted inner source IP mismatch",
			"got",
			gotInnerSrc,
			"want",
			spec.ExpectedInnerSrcIP,
			"err",
			errICMPv6WrongInnerSrc,
		)

		return fmt.Errorf(
			"%w: got %s want %s",
			errICMPv6WrongInnerSrc,
			gotInnerSrc,
			spec.ExpectedInnerSrcIP,
		)
	}

	if gotInnerDst != spec.ExpectedInnerDstIP {
		slog.Error(
			"quoted inner destination IP mismatch",
			"got",
			gotInnerDst,
			"want",
			spec.ExpectedInnerDstIP,
			"err",
			errICMPv6WrongInnerDst,
		)

		return fmt.Errorf(
			"%w: got %s want %s",
			errICMPv6WrongInnerDst,
			gotInnerDst,
			spec.ExpectedInnerDstIP,
		)
	}

	udpHdr := inner[ipv6HeaderBytes:]
	gotSrcPort := binary.BigEndian.Uint16(udpHdr[0:2])
	gotDstPort := binary.BigEndian.Uint16(udpHdr[2:4])
	if gotSrcPort != spec.InnerSrcPort || gotDstPort != spec.InnerDstPort {
		slog.Error(
			"quoted inner UDP ports mismatch",
			"got_src",
			gotSrcPort,
			"got_dst",
			gotDstPort,
			"err",
			errICMPv6WrongInnerPorts,
		)

		return fmt.Errorf(
			"%w: got %d->%d want %d->%d",
			errICMPv6WrongInnerPorts,
			gotSrcPort,
			gotDstPort,
			spec.InnerSrcPort,
			spec.InnerDstPort,
		)
	}

	return nil
}

// IPv6UpperChecksum computes the RFC 8200 /
// RFC 4443 one's-complement checksum over the
// IPv6 pseudo-header and upper-layer payload.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	BuildICMPv6PacketTooBig and
//	verifyICMPv6Checksum (icmpv6.go)
//
// What it does:
//  1. Builds the 40-byte IPv6 pseudo-header
//     from src, dst, payload length, and
//     nextHeader.
//  2. Sums 16-bit big-endian words across the
//     pseudo-header and payload, folds carries,
//     and returns the one's complement.
//
// Example:
//
//	Passing nextHeader 58 computes the ICMPv6
//	checksum; passing 17 computes UDP checksum.
func IPv6UpperChecksum(
	src netip.Addr,
	dst netip.Addr,
	nextHeader uint8,
	payload []byte,
) uint16 {
	var pseudo [ipv6PseudoHeaderBytes]byte
	src16 := src.As16()
	dst16 := dst.As16()
	copy(pseudo[0:ipv6AddrBytes], src16[:])
	copy(pseudo[ipv6AddrBytes:2*ipv6AddrBytes], dst16[:])
	var payloadLen uint32
	if n := len(payload); n >= 0 && n <= math.MaxUint32 {
		payloadLen = uint32(n)
	}

	binary.BigEndian.PutUint32(pseudo[32:36], payloadLen)
	pseudo[39] = nextHeader

	sum := addChecksumWords(0, pseudo[:])
	sum = addChecksumWords(sum, payload)

	for (sum >> onesCompFoldShift) != 0 {
		sum = (sum & onesCompLowMask) + (sum >> onesCompFoldShift)
	}

	return ^uint16(sum)
}

func addChecksumWords(sum uint32, data []byte) uint32 {
	limit := len(data) - (len(data) % wordBytes)
	for idx := 0; idx < limit; idx += wordBytes {
		sum += uint32(binary.BigEndian.Uint16(data[idx : idx+wordBytes]))
	}

	if len(data)%wordBytes == 1 {
		sum += uint32(data[len(data)-1]) << byteShift
	}

	return sum
}

func isValidIPv6(addr netip.Addr) bool {
	return addr.IsValid() && addr.Is6()
}
