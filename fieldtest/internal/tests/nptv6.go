// Package tests declares the concrete gateway
// fieldtest scenarios and RFC 6296 address math.
//
// Example:
//
//	tests.All() returns bf2-clean-restart with
//	its four RFC-verified UDP streams.
package tests

import (
	"encoding/binary"
	"net/netip"
)

// TranslateNPTv648 computes the RFC 6296 /48
// checksum-neutral translated IPv6 address.
//
// Callstack: tests > [nptv6]
//
// Called by:
//
//	BF2CleanRestart (bf2_clean_restart.go)
//
// What it does:
//  1. Sums the 48-bit inner and outer prefixes
//     using 1's-complement 16-bit addition
//     (RFC 6296 Section 3.1).
//  2. Adds the 1's-complement difference into
//     the 16-bit subnet field at bits 48..63
//     (RFC 6296 Section 3.4, Appendix B).
//
// Example:
//
//	Translating fd00:10::2 from fd00:10::/48 to
//	2001:db8:10::/48 yields 2001:db8:10:cf47::2.
func TranslateNPTv648(
	inner netip.Addr,
	innerPrefix netip.Addr,
	outerPrefix netip.Addr,
) netip.Addr {
	inBytes := inner.As16()
	inPfx := innerPrefix.As16()
	outPfx := outerPrefix.As16()

	inSum := sum48(inPfx)
	outSum := sum48(outPfx)
	adj := sub1(inSum, outSum)

	var out [16]byte
	copy(out[0:6], outPfx[0:6])
	copy(out[6:16], inBytes[6:16])

	const onesComplementNegZero uint16 = 0xffff

	subnet := binary.BigEndian.Uint16(inBytes[6:8])
	adjusted := add1(subnet, adj)
	if adjusted == onesComplementNegZero {
		adjusted = 0
	}

	binary.BigEndian.PutUint16(out[6:8], adjusted)

	return netip.AddrFrom16(out)
}

func sum48(addr [16]byte) uint16 {
	s := add1(binary.BigEndian.Uint16(addr[0:2]), binary.BigEndian.Uint16(addr[2:4]))

	return add1(s, binary.BigEndian.Uint16(addr[4:6]))
}

func add1(a uint16, b uint16) uint16 {
	sum := a + b
	if sum < a {
		sum++
	}

	return sum
}

func sub1(a uint16, b uint16) uint16 {
	return add1(a, ^b)
}
