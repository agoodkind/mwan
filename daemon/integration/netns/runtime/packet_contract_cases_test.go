//go:build netns

package runtime_test

// Data-driven packet contract cases shared between the kernel and OVS
// dataplanes. Each case describes input Layer 3 packets, the entry and exit
// sides, and the expected output packet bytes or drop behavior without
// branching on the dataplane implementation.
//
// For example, a /48 NPTv6 TCP case sends a SYN from fd01:203:405:1::1234 to
// 2001:db8:ff01::10 on LAN and expects 2001:db8:1:d550::1234 with hop limit 63
// on WAN-48, followed by the SYN-ACK returning to fd01:203:405:1::1234 on LAN.

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type packetSide uint8

const (
	sideLAN packetSide = iota
	sideWAN48
	sideWAN56
)

func (s packetSide) String() string {
	switch s {
	case sideLAN:
		return "lan"
	case sideWAN48:
		return "wan-48"
	case sideWAN56:
		return "wan-56"
	default:
		return "unknown"
	}
}

type packetExpectation uint8

const (
	expectExact packetExpectation = iota
	expectDrop
	expectValidOrDrop
	expectReassembled
)

type reassembledExpectation struct {
	version    uint8
	srcAddr    netip.Addr
	dstAddr    netip.Addr
	srcPort    uint16
	dstPort    uint16
	hopOrTTL   uint8
	udpPayload []byte
}

type packetContractStep struct {
	label               string
	inSide              packetSide
	outSide             packetSide
	etherType           uint16
	inputPackets        [][]byte
	expect              packetExpectation
	expectedPacket      []byte
	expectedReassembled *reassembledExpectation
	match               func([]byte) bool
}

type packetContractCase struct {
	name  string
	steps []packetContractStep
}

const (
	pcInputTTL  = 64
	pcOutputTTL = 63
)

var (
	pcLANV4          = netip.MustParseAddr("192.0.2.10")
	pcWANV4          = netip.MustParseAddr("203.0.113.10")
	pcRemoteV4       = netip.MustParseAddr("198.51.100.7")
	pcRemoteRouterV4 = netip.MustParseAddr("198.51.100.1")

	pcLAN48V6      = netip.MustParseAddr("fd01:203:405:1::1234")
	pcWAN48V6      = netip.MustParseAddr("2001:db8:1:d550::1234")
	pcRemote48V6   = netip.MustParseAddr("2001:db8:ff01::10")
	pcUnmappedV6   = netip.MustParseAddr("2001:db8:9999::1")
	pcReserved48V6 = netip.MustParseAddr("fd01:203:405:ffff::1234")

	pcLAN56V6          = netip.MustParseAddr("fd01:203:406:1::1234")
	pcWAN56V6          = netip.MustParseAddr("2001:db8:2:ab01:2a4f::1234")
	pcLAN56ScanV6      = netip.MustParseAddr("fd01:203:406:1:ffff:1234:ffff:aaaa")
	pcWAN56ScanV6      = netip.MustParseAddr("2001:db8:2:ab01:ffff:3c83:ffff:aaaa")
	pcRemote56V6       = netip.MustParseAddr("2001:db8:ff02::10")
	pcReserved56ZeroV6 = netip.MustParseAddr("fd01:203:406:1::")
	pcReserved56OnesV6 = netip.MustParseAddr("fd01:203:406:1:ffff:ffff:ffff:ffff")
)

func packetContractCases(t *testing.T) []packetContractCase {
	t.Helper()

	var cases []packetContractCase
	cases = append(cases, nptv6TransportCases(t)...)
	cases = append(cases, nptv6ICMPv6Cases(t)...)
	cases = append(cases, nptv6ICMPv6ErrorTranslationCases(t)...)
	cases = append(cases, nptv6FragmentCases(t)...)
	cases = append(cases, ipv4NATCases(t)...)
	cases = append(cases, ipv4NATErrorCases(t)...)
	cases = append(cases, ipv4NATFragmentCases(t)...)
	cases = append(cases, rfc6296ReservedIIDCases(t)...)

	return cases
}

func nptv6TransportCases(t *testing.T) []packetContractCase {
	t.Helper()

	type nptTarget struct {
		name     string
		wanSide  packetSide
		lanAddr  netip.Addr
		wanAddr  netip.Addr
		peerAddr netip.Addr
		basePort uint16
	}

	targets := []nptTarget{
		{"nptv6-48", sideWAN48, pcLAN48V6, pcWAN48V6, pcRemote48V6, 40100},
		{"nptv6-56", sideWAN56, pcLAN56V6, pcWAN56V6, pcRemote56V6, 40200},
		{"nptv6-56-iid-scan", sideWAN56, pcLAN56ScanV6, pcWAN56ScanV6, pcRemote56V6, 40300},
	}

	var cases []packetContractCase
	for _, target := range targets {
		tcpPort := target.basePort
		udpPort := target.basePort + 1
		tcpOutPayload := []byte("pc-" + target.name + "-tcp-out")
		tcpInPayload := []byte("pc-" + target.name + "-tcp-in")
		udpOutPayload := []byte("pc-" + target.name + "-udp-out")
		udpInPayload := []byte("pc-" + target.name + "-udp-in")

		cases = append(cases, packetContractCase{
			name: target.name + "-tcp",
			steps: []packetContractStep{
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   target.wanSide,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildIPv6TCPPacket(
						t,
						netip.AddrPortFrom(target.lanAddr, tcpPort),
						netip.AddrPortFrom(target.peerAddr, 443),
						pcInputTTL,
						true,
						false,
						1000,
						0,
						tcpOutPayload,
					)},
					expect: expectExact,
					expectedPacket: buildIPv6TCPPacket(
						t,
						netip.AddrPortFrom(target.wanAddr, tcpPort),
						netip.AddrPortFrom(target.peerAddr, 443),
						pcOutputTTL,
						true,
						false,
						1000,
						0,
						tcpOutPayload,
					),
					match: matchContains(tcpOutPayload),
				},
				{
					label:     "inbound",
					inSide:    target.wanSide,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildIPv6TCPPacket(
						t,
						netip.AddrPortFrom(target.peerAddr, 443),
						netip.AddrPortFrom(target.wanAddr, tcpPort),
						pcInputTTL,
						true,
						true,
						2000,
						1001,
						tcpInPayload,
					)},
					expect: expectExact,
					expectedPacket: buildIPv6TCPPacket(
						t,
						netip.AddrPortFrom(target.peerAddr, 443),
						netip.AddrPortFrom(target.lanAddr, tcpPort),
						pcOutputTTL,
						true,
						true,
						2000,
						1001,
						tcpInPayload,
					),
					match: matchContains(tcpInPayload),
				},
			},
		})

		cases = append(cases, packetContractCase{
			name: target.name + "-udp",
			steps: []packetContractStep{
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   target.wanSide,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildIPv6UDPPacket(
						t,
						netip.AddrPortFrom(target.lanAddr, udpPort),
						netip.AddrPortFrom(target.peerAddr, 5353),
						pcInputTTL,
						udpOutPayload,
					)},
					expect: expectExact,
					expectedPacket: buildIPv6UDPPacket(
						t,
						netip.AddrPortFrom(target.wanAddr, udpPort),
						netip.AddrPortFrom(target.peerAddr, 5353),
						pcOutputTTL,
						udpOutPayload,
					),
					match: matchContains(udpOutPayload),
				},
				{
					label:     "inbound",
					inSide:    target.wanSide,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildIPv6UDPPacket(
						t,
						netip.AddrPortFrom(target.peerAddr, 5353),
						netip.AddrPortFrom(target.wanAddr, udpPort),
						pcInputTTL,
						udpInPayload,
					)},
					expect: expectExact,
					expectedPacket: buildIPv6UDPPacket(
						t,
						netip.AddrPortFrom(target.peerAddr, 5353),
						netip.AddrPortFrom(target.lanAddr, udpPort),
						pcOutputTTL,
						udpInPayload,
					),
					match: matchContains(udpInPayload),
				},
			},
		})
	}

	return cases
}

func nptv6ICMPv6Cases(t *testing.T) []packetContractCase {
	t.Helper()

	echoOutReq := []byte("pc-icmpv6-echo-out-req")
	echoInRep := []byte("pc-icmpv6-echo-in-rep")
	echoInReq := []byte("pc-icmpv6-echo-in-req")
	echoOutRep := []byte("pc-icmpv6-echo-out-rep")

	unmappedSeedPayload := []byte("pc-icmpv6-unmapped-seed")
	unmappedQuotedOut := buildIPv6UDPPacket(
		t,
		netip.AddrPortFrom(pcRemote48V6, 5353),
		netip.AddrPortFrom(pcUnmappedV6, 51001),
		pcOutputTTL,
		[]byte("pc-icmpv6-unmapped-out"),
	)
	unmappedQuotedIn := buildIPv6UDPPacket(
		t,
		netip.AddrPortFrom(pcUnmappedV6, 51002),
		netip.AddrPortFrom(pcRemote48V6, 5353),
		pcOutputTTL,
		[]byte("pc-icmpv6-unmapped-in"),
	)

	// Truncated quoted IPv6 header: only 20 bytes instead of the full 40-byte
	// IPv6 header, so the quoted destination address is absent.
	fullQuotedOut := buildIPv6UDPPacket(
		t,
		netip.AddrPortFrom(pcLAN48V6, 51003),
		netip.AddrPortFrom(pcRemote48V6, 5353),
		pcOutputTTL,
		[]byte("pc-trunc-out"),
	)
	truncatedQuotedOut := fullQuotedOut[:20]

	fullQuotedIn := buildIPv6UDPPacket(
		t,
		netip.AddrPortFrom(pcWAN48V6, 51004),
		netip.AddrPortFrom(pcRemote48V6, 5353),
		pcOutputTTL,
		[]byte("pc-trunc-in"),
	)
	truncatedQuotedIn := fullQuotedIn[:20]

	return []packetContractCase{
		{
			name: "icmpv6-echo-outbound-request-inbound-reply",
			steps: []packetContractStep{
				{
					label:     "echo-request-outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6EchoPacket(
						t, pcLAN48V6, pcRemote48V6, pcInputTTL, false, 0x1101, 1, echoOutReq,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6EchoPacket(
						t, pcWAN48V6, pcRemote48V6, pcOutputTTL, false, 0x1101, 1, echoOutReq,
					),
					match: matchContains(echoOutReq),
				},
				{
					label:     "echo-reply-inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6EchoPacket(
						t, pcRemote48V6, pcWAN48V6, pcInputTTL, true, 0x1101, 1, echoInRep,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6EchoPacket(
						t, pcRemote48V6, pcLAN48V6, pcOutputTTL, true, 0x1101, 1, echoInRep,
					),
					match: matchContains(echoInRep),
				},
			},
		},
		{
			name: "icmpv6-echo-inbound-request-outbound-reply",
			steps: []packetContractStep{
				{
					label:     "echo-request-inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6EchoPacket(
						t, pcRemote48V6, pcWAN48V6, pcInputTTL, false, 0x1102, 2, echoInReq,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6EchoPacket(
						t, pcRemote48V6, pcLAN48V6, pcOutputTTL, false, 0x1102, 2, echoInReq,
					),
					match: matchContains(echoInReq),
				},
				{
					label:     "echo-reply-outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6EchoPacket(
						t, pcLAN48V6, pcRemote48V6, pcInputTTL, true, 0x1102, 2, echoOutRep,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6EchoPacket(
						t, pcWAN48V6, pcRemote48V6, pcOutputTTL, true, 0x1102, 2, echoOutRep,
					),
					match: matchContains(echoOutRep),
				},
			},
		},
		{
			name: "icmpv6-error-outside-mapped-prefix",
			steps: []packetContractStep{
				{
					label:     "seed-unmapped-flow",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildIPv6UDPPacket(
						t,
						netip.AddrPortFrom(pcUnmappedV6, 51001),
						netip.AddrPortFrom(pcRemote48V6, 5353),
						pcInputTTL,
						unmappedSeedPayload,
					)},
					expect: expectExact,
					expectedPacket: buildIPv6UDPPacket(
						t,
						netip.AddrPortFrom(pcUnmappedV6, 51001),
						netip.AddrPortFrom(pcRemote48V6, 5353),
						pcOutputTTL,
						unmappedSeedPayload,
					),
					match: matchContains(unmappedSeedPayload),
				},
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6ErrorPacket(
						t,
						pcLAN48V6,
						pcRemote48V6,
						pcInputTTL,
						layers.CreateICMPv6TypeCode(layers.ICMPv6TypePacketTooBig, 0),
						1280,
						unmappedQuotedOut,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6ErrorPacket(
						t,
						pcWAN48V6,
						pcRemote48V6,
						pcOutputTTL,
						layers.CreateICMPv6TypeCode(layers.ICMPv6TypePacketTooBig, 0),
						1280,
						unmappedQuotedOut,
					),
					match: matchContains([]byte("pc-icmpv6-unmapped-out")),
				},
				{
					label:     "inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6ErrorPacket(
						t,
						pcRemote48V6,
						pcWAN48V6,
						pcInputTTL,
						layers.CreateICMPv6TypeCode(layers.ICMPv6TypeTimeExceeded, 0),
						0,
						unmappedQuotedIn,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6ErrorPacket(
						t,
						pcRemote48V6,
						pcLAN48V6,
						pcOutputTTL,
						layers.CreateICMPv6TypeCode(layers.ICMPv6TypeTimeExceeded, 0),
						0,
						unmappedQuotedIn,
					),
					match: matchContains([]byte("pc-icmpv6-unmapped-in")),
				},
			},
		},
		{
			name: "icmpv6-error-truncated-quoted-packet",
			steps: []packetContractStep{
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6ErrorPacket(
						t,
						pcLAN48V6,
						pcRemote48V6,
						pcInputTTL,
						layers.CreateICMPv6TypeCode(layers.ICMPv6TypePacketTooBig, 0),
						1280,
						truncatedQuotedOut,
					)},
					expect: expectValidOrDrop,
					match:  matchICMPv6TypeAndMTU(layers.ICMPv6TypePacketTooBig, 1280),
				},
				{
					label:     "inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6ErrorPacket(
						t,
						pcRemote48V6,
						pcWAN48V6,
						pcInputTTL,
						layers.CreateICMPv6TypeCode(layers.ICMPv6TypePacketTooBig, 0),
						1284,
						truncatedQuotedIn,
					)},
					expect: expectValidOrDrop,
					match:  matchICMPv6TypeAndMTU(layers.ICMPv6TypePacketTooBig, 1284),
				},
			},
		},
	}
}

func nptv6ICMPv6ErrorTranslationCases(t *testing.T) []packetContractCase {
	t.Helper()

	type errorSpec struct {
		name      string
		typeCode  layers.ICMPv6TypeCode
		bodyValue uint32
	}

	errorSpecs := []errorSpec{
		{
			name:      "type1-dest-unreach",
			typeCode:  layers.CreateICMPv6TypeCode(layers.ICMPv6TypeDestinationUnreachable, 3),
			bodyValue: 0,
		},
		{
			name:      "type2-packet-too-big",
			typeCode:  layers.CreateICMPv6TypeCode(layers.ICMPv6TypePacketTooBig, 0),
			bodyValue: 1280,
		},
		{
			name:      "type3-time-exceeded",
			typeCode:  layers.CreateICMPv6TypeCode(layers.ICMPv6TypeTimeExceeded, 0),
			bodyValue: 0,
		},
		{
			name:      "type4-param-problem",
			typeCode:  layers.CreateICMPv6TypeCode(layers.ICMPv6TypeParameterProblem, 0),
			bodyValue: 40,
		},
	}

	type quotedSpec struct {
		name       string
		buildFwd   func(src, dst netip.Addr, ttl uint8, marker []byte) []byte
		buildRev   func(src, dst netip.Addr, ttl uint8, marker []byte) []byte
	}

	quotedSpecs := []quotedSpec{
		{
			name: "tcp",
			buildFwd: func(src, dst netip.Addr, ttl uint8, marker []byte) []byte {
				return buildIPv6TCPPacket(
					t,
					netip.AddrPortFrom(src, 42001),
					netip.AddrPortFrom(dst, 443),
					ttl,
					true,
					false,
					0x10203040,
					0,
					marker,
				)
			},
			buildRev: func(src, dst netip.Addr, ttl uint8, marker []byte) []byte {
				return buildIPv6TCPPacket(
					t,
					netip.AddrPortFrom(src, 443),
					netip.AddrPortFrom(dst, 42001),
					ttl,
					true,
					true,
					0x50607080,
					0x10203041,
					marker,
				)
			},
		},
		{
			name: "udp",
			buildFwd: func(src, dst netip.Addr, ttl uint8, marker []byte) []byte {
				return buildIPv6UDPPacket(
					t,
					netip.AddrPortFrom(src, 42002),
					netip.AddrPortFrom(dst, 5353),
					ttl,
					marker,
				)
			},
			buildRev: func(src, dst netip.Addr, ttl uint8, marker []byte) []byte {
				return buildIPv6UDPPacket(
					t,
					netip.AddrPortFrom(src, 5353),
					netip.AddrPortFrom(dst, 42002),
					ttl,
					marker,
				)
			},
		},
		{
			name: "icmpv6-echo",
			buildFwd: func(src, dst netip.Addr, ttl uint8, marker []byte) []byte {
				return buildICMPv6EchoPacket(
					t,
					src,
					dst,
					ttl,
					false,
					0x4242,
					1,
					marker,
				)
			},
			buildRev: func(src, dst netip.Addr, ttl uint8, marker []byte) []byte {
				return buildICMPv6EchoPacket(
					t,
					src,
					dst,
					ttl,
					true,
					0x4242,
					1,
					marker,
				)
			},
		},
	}

	type prefixTarget struct {
		name    string
		wanSide packetSide
		lanAddr netip.Addr
		wanAddr netip.Addr
		remote  netip.Addr
	}

	targets := []prefixTarget{
		{"48", sideWAN48, pcLAN48V6, pcWAN48V6, pcRemote48V6},
		{"56", sideWAN56, pcLAN56V6, pcWAN56V6, pcRemote56V6},
	}

	var cases []packetContractCase
	for _, target := range targets {
		for _, errSpec := range errorSpecs {
			steps := make([]packetContractStep, 0, len(quotedSpecs)*4)
			for _, qSpec := range quotedSpecs {
				seedOut := []byte("pc-seed-" + target.name + "-" + errSpec.name + "-" + qSpec.name + "-out")
				seedIn := []byte("pc-seed-" + target.name + "-" + errSpec.name + "-" + qSpec.name + "-in")
				outMarker := []byte("pc-err-" + target.name + "-" + errSpec.name + "-" + qSpec.name + "-out")
				inMarker := []byte("pc-err-" + target.name + "-" + errSpec.name + "-" + qSpec.name + "-in")

				// Seed the flow in both directions so stateful conntrack recognizes
				// the subsequent outbound and inbound ICMPv6 errors as RELATED.
				steps = append(steps,
					packetContractStep{
						label:     qSpec.name + "-seed-outbound",
						inSide:    sideLAN,
						outSide:   target.wanSide,
						etherType: uint16(layers.EthernetTypeIPv6),
						inputPackets: [][]byte{
							qSpec.buildFwd(target.lanAddr, target.remote, pcInputTTL, seedOut),
						},
						expect: expectExact,
						expectedPacket: qSpec.buildFwd(
							target.wanAddr, target.remote, pcOutputTTL, seedOut,
						),
						match: matchContains(seedOut),
					},
					packetContractStep{
						label:     qSpec.name + "-seed-inbound",
						inSide:    target.wanSide,
						outSide:   sideLAN,
						etherType: uint16(layers.EthernetTypeIPv6),
						inputPackets: [][]byte{
							qSpec.buildRev(target.remote, target.wanAddr, pcInputTTL, seedIn),
						},
						expect: expectExact,
						expectedPacket: qSpec.buildRev(
							target.remote, target.lanAddr, pcOutputTTL, seedIn,
						),
						match: matchContains(seedIn),
					},
				)

				// Outbound error (LAN -> WAN): outer src is internal, quoted dst is internal.
				steps = append(steps, packetContractStep{
					label:     qSpec.name + "-outbound",
					inSide:    sideLAN,
					outSide:   target.wanSide,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6ErrorPacket(
						t,
						target.lanAddr,
						target.remote,
						pcInputTTL,
						errSpec.typeCode,
						errSpec.bodyValue,
						qSpec.buildRev(target.remote, target.lanAddr, pcOutputTTL, outMarker),
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6ErrorPacket(
						t,
						target.wanAddr,
						target.remote,
						pcOutputTTL,
						errSpec.typeCode,
						errSpec.bodyValue,
						qSpec.buildRev(target.remote, target.wanAddr, pcOutputTTL, outMarker),
					),
					match: matchContains(outMarker),
				})

				// Inbound error (WAN -> LAN): outer dst is external, quoted src is external.
				steps = append(steps, packetContractStep{
					label:     qSpec.name + "-inbound",
					inSide:    target.wanSide,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildICMPv6ErrorPacket(
						t,
						target.remote,
						target.wanAddr,
						pcInputTTL,
						errSpec.typeCode,
						errSpec.bodyValue,
						qSpec.buildFwd(target.wanAddr, target.remote, pcOutputTTL, inMarker),
					)},
					expect: expectExact,
					expectedPacket: buildICMPv6ErrorPacket(
						t,
						target.remote,
						target.lanAddr,
						pcOutputTTL,
						errSpec.typeCode,
						errSpec.bodyValue,
						qSpec.buildFwd(target.lanAddr, target.remote, pcOutputTTL, inMarker),
					),
					match: matchContains(inMarker),
				})
			}

			cases = append(cases, packetContractCase{
				name:  "icmpv6-error-" + target.name + "-" + errSpec.name,
				steps: steps,
			})
		}
	}

	return cases
}

func nptv6FragmentCases(t *testing.T) []packetContractCase {
	t.Helper()

	outPayload := []byte("pc-v6-frag-outbound-payload-0123456789abcdef")
	inPayload := []byte("pc-v6-frag-inbound-payload-fedcba9876543210")
	const (
		outFragID = uint32(0x41424301)
		inFragID  = uint32(0x41424302)
		srcPort   = uint16(41501)
		dstPort   = uint16(5353)
	)

	return []packetContractCase{
		{
			name: "nptv6-fragmented-udp",
			steps: []packetContractStep{
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: buildIPv6FragmentedUDPPackets(
						t,
						netip.AddrPortFrom(pcLAN48V6, srcPort),
						netip.AddrPortFrom(pcRemote48V6, dstPort),
						pcInputTTL,
						outFragID,
						outPayload,
						24,
					),
					expect: expectReassembled,
					expectedReassembled: &reassembledExpectation{
						version:    6,
						srcAddr:    pcWAN48V6,
						dstAddr:    pcRemote48V6,
						srcPort:    srcPort,
						dstPort:    dstPort,
						hopOrTTL:   pcOutputTTL,
						udpPayload: outPayload,
					},
					match: matchIPv6UDPOrFragment(pcWAN48V6, pcRemote48V6, srcPort, dstPort),
				},
				{
					label:     "inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: buildIPv6FragmentedUDPPackets(
						t,
						netip.AddrPortFrom(pcRemote48V6, dstPort),
						netip.AddrPortFrom(pcWAN48V6, srcPort),
						pcInputTTL,
						inFragID,
						inPayload,
						24,
					),
					expect: expectReassembled,
					expectedReassembled: &reassembledExpectation{
						version:    6,
						srcAddr:    pcRemote48V6,
						dstAddr:    pcLAN48V6,
						srcPort:    dstPort,
						dstPort:    srcPort,
						hopOrTTL:   pcOutputTTL,
						udpPayload: inPayload,
					},
					match: matchIPv6UDPOrFragment(pcRemote48V6, pcLAN48V6, dstPort, srcPort),
				},
			},
		},
	}
}

func ipv4NATCases(t *testing.T) []packetContractCase {
	t.Helper()

	tcpOut := []byte("pc-v4-nat-tcp-out")
	tcpIn := []byte("pc-v4-nat-tcp-in")
	udpOut := []byte("pc-v4-nat-udp-out")
	udpIn := []byte("pc-v4-nat-udp-in")
	icmpOut := []byte("pc-v4-nat-icmp-out")
	icmpIn := []byte("pc-v4-nat-icmp-in")

	return []packetContractCase{
		{
			name: "ipv4-nat-tcp",
			steps: []packetContractStep{
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildIPv4TCPPacket(
						t,
						netip.AddrPortFrom(pcLANV4, 42100),
						netip.AddrPortFrom(pcRemoteV4, 443),
						pcInputTTL,
						0x2101,
						true,
						false,
						3000,
						0,
						tcpOut,
					)},
					expect: expectExact,
					expectedPacket: buildIPv4TCPPacket(
						t,
						netip.AddrPortFrom(pcWANV4, 42100),
						netip.AddrPortFrom(pcRemoteV4, 443),
						pcOutputTTL,
						0x2101,
						true,
						false,
						3000,
						0,
						tcpOut,
					),
					match: matchContains(tcpOut),
				},
				{
					label:     "inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildIPv4TCPPacket(
						t,
						netip.AddrPortFrom(pcRemoteV4, 443),
						netip.AddrPortFrom(pcWANV4, 42100),
						pcInputTTL,
						0x2102,
						true,
						true,
						4000,
						3001,
						tcpIn,
					)},
					expect: expectExact,
					expectedPacket: buildIPv4TCPPacket(
						t,
						netip.AddrPortFrom(pcRemoteV4, 443),
						netip.AddrPortFrom(pcLANV4, 42100),
						pcOutputTTL,
						0x2102,
						true,
						true,
						4000,
						3001,
						tcpIn,
					),
					match: matchContains(tcpIn),
				},
			},
		},
		{
			name: "ipv4-nat-udp",
			steps: []packetContractStep{
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildIPv4UDPPacket(
						t,
						netip.AddrPortFrom(pcLANV4, 42101),
						netip.AddrPortFrom(pcRemoteV4, 5353),
						pcInputTTL,
						0x2103,
						udpOut,
					)},
					expect: expectExact,
					expectedPacket: buildIPv4UDPPacket(
						t,
						netip.AddrPortFrom(pcWANV4, 42101),
						netip.AddrPortFrom(pcRemoteV4, 5353),
						pcOutputTTL,
						0x2103,
						udpOut,
					),
					match: matchContains(udpOut),
				},
				{
					label:     "inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildIPv4UDPPacket(
						t,
						netip.AddrPortFrom(pcRemoteV4, 5353),
						netip.AddrPortFrom(pcWANV4, 42101),
						pcInputTTL,
						0x2104,
						udpIn,
					)},
					expect: expectExact,
					expectedPacket: buildIPv4UDPPacket(
						t,
						netip.AddrPortFrom(pcRemoteV4, 5353),
						netip.AddrPortFrom(pcLANV4, 42101),
						pcOutputTTL,
						0x2104,
						udpIn,
					),
					match: matchContains(udpIn),
				},
			},
		},
		{
			name: "ipv4-nat-icmp-echo",
			steps: []packetContractStep{
				{
					label:     "echo-request-outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildICMPv4EchoPacket(
						t, pcLANV4, pcRemoteV4, pcInputTTL, 0x2105, 0x3301, 1, false, icmpOut,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv4EchoPacket(
						t, pcWANV4, pcRemoteV4, pcOutputTTL, 0x2105, 0x3301, 1, false, icmpOut,
					),
					match: matchContains(icmpOut),
				},
				{
					label:     "echo-reply-inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildICMPv4EchoPacket(
						t, pcRemoteV4, pcWANV4, pcInputTTL, 0x2106, 0x3301, 1, true, icmpIn,
					)},
					expect: expectExact,
					expectedPacket: buildICMPv4EchoPacket(
						t, pcRemoteV4, pcLANV4, pcOutputTTL, 0x2106, 0x3301, 1, true, icmpIn,
					),
					match: matchContains(icmpIn),
				},
			},
		},
	}
}

func ipv4NATErrorCases(t *testing.T) []packetContractCase {
	t.Helper()

	fragSeedPayload := []byte("pc-v4-frag-needed-seed")
	fragSeedWAN := buildIPv4UDPPacket(
		t,
		netip.AddrPortFrom(pcWANV4, 42201),
		netip.AddrPortFrom(pcRemoteV4, 443),
		pcOutputTTL,
		0x2201,
		fragSeedPayload,
	)
	fragSeedLAN := buildIPv4UDPPacket(
		t,
		netip.AddrPortFrom(pcLANV4, 42201),
		netip.AddrPortFrom(pcRemoteV4, 443),
		pcOutputTTL,
		0x2201,
		fragSeedPayload,
	)

	ttlSeedPayload := []byte("pc-v4-ttl-exceeded-seed")
	ttlSeedWAN := buildIPv4UDPPacket(
		t,
		netip.AddrPortFrom(pcWANV4, 42202),
		netip.AddrPortFrom(pcRemoteV4, 443),
		pcOutputTTL,
		0x2203,
		ttlSeedPayload,
	)
	ttlSeedLAN := buildIPv4UDPPacket(
		t,
		netip.AddrPortFrom(pcLANV4, 42202),
		netip.AddrPortFrom(pcRemoteV4, 443),
		pcOutputTTL,
		0x2203,
		ttlSeedPayload,
	)

	// RFC 792 / RFC 1812: ICMPv4 error quotes the IPv4 header plus first 8 bytes
	// of the original datagram (the 8-byte UDP header).
	quotedLen := 20 + 8

	return []packetContractCase{
		{
			name: "ipv4-nat-icmp-fragmentation-needed",
			steps: []packetContractStep{
				{
					label:     "establish-nat",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildIPv4UDPPacket(
						t,
						netip.AddrPortFrom(pcLANV4, 42201),
						netip.AddrPortFrom(pcRemoteV4, 443),
						pcInputTTL,
						0x2201,
						fragSeedPayload,
					)},
					expect:         expectExact,
					expectedPacket: fragSeedWAN,
					match:          matchContains(fragSeedPayload),
				},
				{
					label:     "fragmentation-needed-inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildICMPv4ErrorPacket(
						t,
						pcRemoteRouterV4,
						pcWANV4,
						pcInputTTL,
						0x2202,
						layers.CreateICMPv4TypeCode(
							layers.ICMPv4TypeDestinationUnreachable,
							layers.ICMPv4CodeFragmentationNeeded,
						),
						1400,
						fragSeedWAN[:quotedLen],
					)},
					expect: expectExact,
					expectedPacket: buildICMPv4ErrorPacket(
						t,
						pcRemoteRouterV4,
						pcLANV4,
						pcOutputTTL,
						0x2202,
						layers.CreateICMPv4TypeCode(
							layers.ICMPv4TypeDestinationUnreachable,
							layers.ICMPv4CodeFragmentationNeeded,
						),
						1400,
						fragSeedLAN[:quotedLen],
					),
					match: matchICMPv4Error(
						layers.ICMPv4TypeDestinationUnreachable,
						layers.ICMPv4CodeFragmentationNeeded,
						0x2202,
					),
				},
			},
		},
		{
			name: "ipv4-nat-icmp-time-exceeded",
			steps: []packetContractStep{
				{
					label:     "establish-nat",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildIPv4UDPPacket(
						t,
						netip.AddrPortFrom(pcLANV4, 42202),
						netip.AddrPortFrom(pcRemoteV4, 443),
						pcInputTTL,
						0x2203,
						ttlSeedPayload,
					)},
					expect:         expectExact,
					expectedPacket: ttlSeedWAN,
					match:          matchContains(ttlSeedPayload),
				},
				{
					label:     "time-exceeded-inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: [][]byte{buildICMPv4ErrorPacket(
						t,
						pcRemoteRouterV4,
						pcWANV4,
						pcInputTTL,
						0x2204,
						layers.CreateICMPv4TypeCode(
							layers.ICMPv4TypeTimeExceeded,
							layers.ICMPv4CodeTTLExceeded,
						),
						0,
						ttlSeedWAN[:quotedLen],
					)},
					expect: expectExact,
					expectedPacket: buildICMPv4ErrorPacket(
						t,
						pcRemoteRouterV4,
						pcLANV4,
						pcOutputTTL,
						0x2204,
						layers.CreateICMPv4TypeCode(
							layers.ICMPv4TypeTimeExceeded,
							layers.ICMPv4CodeTTLExceeded,
						),
						0,
						ttlSeedLAN[:quotedLen],
					),
					match: matchICMPv4Error(
						layers.ICMPv4TypeTimeExceeded,
						layers.ICMPv4CodeTTLExceeded,
						0x2204,
					),
				},
			},
		},
	}
}

func ipv4NATFragmentCases(t *testing.T) []packetContractCase {
	t.Helper()

	// Use a 1536-byte UDP payload split at 1480 bytes (standard 1500-byte MTU
	// fragmentation) so OVS userspace conntrack ipf accepts the first fragment.
	outPayload := make([]byte, 1536)
	inPayload := make([]byte, 1536)
	for i := range outPayload {
		outPayload[i] = byte((i*31 + 7) & 0xff)
		inPayload[i] = byte((i*17 + 53) & 0xff)
	}
	copy(outPayload, "pc-v4-frag-outbound-payload")
	copy(inPayload, "pc-v4-frag-inbound-payload")
	const (
		outIPID = uint16(0x2301)
		inIPID  = uint16(0x2302)
		srcPort = uint16(42301)
		dstPort = uint16(5353)
		splitAt = 1480
	)

	return []packetContractCase{
		{
			name: "ipv4-nat-fragmented-udp",
			steps: []packetContractStep{
				{
					label:     "outbound",
					inSide:    sideLAN,
					outSide:   sideWAN48,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: buildIPv4FragmentedUDPPackets(
						t,
						netip.AddrPortFrom(pcLANV4, srcPort),
						netip.AddrPortFrom(pcRemoteV4, dstPort),
						pcInputTTL,
						outIPID,
						outPayload,
						splitAt,
					),
					expect: expectReassembled,
					expectedReassembled: &reassembledExpectation{
						version:    4,
						srcAddr:    pcWANV4,
						dstAddr:    pcRemoteV4,
						srcPort:    srcPort,
						dstPort:    dstPort,
						hopOrTTL:   pcOutputTTL,
						udpPayload: outPayload,
					},
					match: matchIPv4UDPOrFragment(pcWANV4, pcRemoteV4, outIPID, srcPort, dstPort),
				},
				{
					label:     "inbound",
					inSide:    sideWAN48,
					outSide:   sideLAN,
					etherType: uint16(layers.EthernetTypeIPv4),
					inputPackets: buildIPv4FragmentedUDPPackets(
						t,
						netip.AddrPortFrom(pcRemoteV4, dstPort),
						netip.AddrPortFrom(pcWANV4, srcPort),
						pcInputTTL,
						inIPID,
						inPayload,
						splitAt,
					),
					expect: expectReassembled,
					expectedReassembled: &reassembledExpectation{
						version:    4,
						srcAddr:    pcRemoteV4,
						dstAddr:    pcLANV4,
						srcPort:    dstPort,
						dstPort:    srcPort,
						hopOrTTL:   pcOutputTTL,
						udpPayload: inPayload,
					},
					match: matchIPv4UDPOrFragment(pcRemoteV4, pcLANV4, inIPID, dstPort, srcPort),
				},
			},
		},
	}
}

func rfc6296ReservedIIDCases(t *testing.T) []packetContractCase {
	t.Helper()

	type reservedCase struct {
		name    string
		outSide packetSide
		srcAddr netip.Addr
		dstAddr netip.Addr
		port    uint16
	}

	reserved := []reservedCase{
		{"rfc6296-reserved-48-subnet-ffff", sideWAN48, pcReserved48V6, pcRemote48V6, 43101},
		{"rfc6296-reserved-56-iid-zero", sideWAN56, pcReserved56ZeroV6, pcRemote56V6, 43102},
		{"rfc6296-reserved-56-iid-ffff", sideWAN56, pcReserved56OnesV6, pcRemote56V6, 43103},
	}

	cases := make([]packetContractCase, 0, len(reserved))
	for _, rc := range reserved {
		payload := []byte("pc-" + rc.name)
		cases = append(cases, packetContractCase{
			name: rc.name,
			steps: []packetContractStep{
				{
					label:     "dropped",
					inSide:    sideLAN,
					outSide:   rc.outSide,
					etherType: uint16(layers.EthernetTypeIPv6),
					inputPackets: [][]byte{buildIPv6UDPPacket(
						t,
						netip.AddrPortFrom(rc.srcAddr, rc.port),
						netip.AddrPortFrom(rc.dstAddr, 5353),
						pcInputTTL,
						payload,
					)},
					expect: expectDrop,
					match:  matchContains(payload),
				},
			},
		})
	}

	return cases
}

func buildIPv6TCPPacket(
	t *testing.T,
	src, dst netip.AddrPort,
	hopLimit uint8,
	syn, ack bool,
	seq, ackNum uint32,
	payload []byte,
) []byte {
	t.Helper()

	ip := &layers.IPv6{
		Version:    6,
		HopLimit:   hopLimit,
		NextHeader: layers.IPProtocolTCP,
		SrcIP:      src.Addr().AsSlice(),
		DstIP:      dst.Addr().AsSlice(),
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(src.Port()),
		DstPort: layers.TCPPort(dst.Port()),
		Seq:     seq,
		Ack:     ackNum,
		SYN:     syn,
		ACK:     ack,
		Window:  65535,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}

	return serializeLayers(t, ip, tcp, gopacket.Payload(payload))
}

func buildIPv6UDPPacket(
	t *testing.T,
	src, dst netip.AddrPort,
	hopLimit uint8,
	payload []byte,
) []byte {
	t.Helper()

	ip := &layers.IPv6{
		Version:    6,
		HopLimit:   hopLimit,
		NextHeader: layers.IPProtocolUDP,
		SrcIP:      src.Addr().AsSlice(),
		DstIP:      dst.Addr().AsSlice(),
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(src.Port()),
		DstPort: layers.UDPPort(dst.Port()),
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}

	return serializeLayers(t, ip, udp, gopacket.Payload(payload))
}

func buildICMPv6EchoPacket(
	t *testing.T,
	src, dst netip.Addr,
	hopLimit uint8,
	reply bool,
	id, seq uint16,
	payload []byte,
) []byte {
	t.Helper()

	icmpType := uint8(layers.ICMPv6TypeEchoRequest)
	if reply {
		icmpType = uint8(layers.ICMPv6TypeEchoReply)
	}
	ip := &layers.IPv6{
		Version:    6,
		HopLimit:   hopLimit,
		NextHeader: layers.IPProtocolICMPv6,
		SrcIP:      src.AsSlice(),
		DstIP:      dst.AsSlice(),
	}
	icmp := &layers.ICMPv6{
		TypeCode: layers.CreateICMPv6TypeCode(icmpType, 0),
	}
	echo := &layers.ICMPv6Echo{
		Identifier: id,
		SeqNumber:  seq,
	}
	if err := icmp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}

	return serializeLayers(t, ip, icmp, echo, gopacket.Payload(payload))
}

func buildICMPv6ErrorPacket(
	t *testing.T,
	src, dst netip.Addr,
	hopLimit uint8,
	typeCode layers.ICMPv6TypeCode,
	param uint32,
	quoted []byte,
) []byte {
	t.Helper()

	ip := &layers.IPv6{
		Version:    6,
		HopLimit:   hopLimit,
		NextHeader: layers.IPProtocolICMPv6,
		SrcIP:      src.AsSlice(),
		DstIP:      dst.AsSlice(),
	}
	icmp := &layers.ICMPv6{
		TypeCode: typeCode,
	}
	if err := icmp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 4+len(quoted))
	binary.BigEndian.PutUint32(body[:4], param)
	copy(body[4:], quoted)

	return serializeLayers(t, ip, icmp, gopacket.Payload(body))
}

func buildIPv6FragmentedUDPPackets(
	t *testing.T,
	src, dst netip.AddrPort,
	hopLimit uint8,
	fragID uint32,
	payload []byte,
	splitAt int,
) [][]byte {
	t.Helper()

	full := buildIPv6UDPPacket(t, src, dst, hopLimit, payload)
	l4 := full[40:]
	if splitAt <= 0 || splitAt%8 != 0 || splitAt >= len(l4) {
		t.Fatalf("invalid IPv6 fragment split offset %d for L4 length %d", splitAt, len(l4))
	}

	makeFrag := func(offset uint16, more bool, data []byte) []byte {
		ip := &layers.IPv6{
			Version:    6,
			HopLimit:   hopLimit,
			NextHeader: layers.IPProtocolIPv6Fragment,
			SrcIP:      src.Addr().AsSlice(),
			DstIP:      dst.Addr().AsSlice(),
		}
		frag := &layers.IPv6Fragment{
			NextHeader:     layers.IPProtocolUDP,
			FragmentOffset: offset,
			MoreFragments:  more,
			Identification: fragID,
		}

		return serializeLayers(t, ip, frag, gopacket.Payload(data))
	}

	return [][]byte{
		makeFrag(0, true, l4[:splitAt]),
		makeFrag(uint16(splitAt/8), false, l4[splitAt:]),
	}
}

func buildIPv4TCPPacket(
	t *testing.T,
	src, dst netip.AddrPort,
	ttl uint8,
	ipID uint16,
	syn, ack bool,
	seq, ackNum uint32,
	payload []byte,
) []byte {
	t.Helper()

	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		Id:       ipID,
		TTL:      ttl,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    src.Addr().AsSlice(),
		DstIP:    dst.Addr().AsSlice(),
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(src.Port()),
		DstPort: layers.TCPPort(dst.Port()),
		Seq:     seq,
		Ack:     ackNum,
		SYN:     syn,
		ACK:     ack,
		Window:  65535,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}

	return serializeLayers(t, ip, tcp, gopacket.Payload(payload))
}

func buildIPv4UDPPacket(
	t *testing.T,
	src, dst netip.AddrPort,
	ttl uint8,
	ipID uint16,
	payload []byte,
) []byte {
	t.Helper()

	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		Id:       ipID,
		TTL:      ttl,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    src.Addr().AsSlice(),
		DstIP:    dst.Addr().AsSlice(),
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(src.Port()),
		DstPort: layers.UDPPort(dst.Port()),
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}

	return serializeLayers(t, ip, udp, gopacket.Payload(payload))
}

func buildICMPv4EchoPacket(
	t *testing.T,
	src, dst netip.Addr,
	ttl uint8,
	ipID, echoID, seq uint16,
	reply bool,
	payload []byte,
) []byte {
	t.Helper()

	icmpType := uint8(layers.ICMPv4TypeEchoRequest)
	if reply {
		icmpType = uint8(layers.ICMPv4TypeEchoReply)
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		Id:       ipID,
		TTL:      ttl,
		Protocol: layers.IPProtocolICMPv4,
		SrcIP:    src.AsSlice(),
		DstIP:    dst.AsSlice(),
	}
	icmp := &layers.ICMPv4{
		TypeCode: layers.CreateICMPv4TypeCode(icmpType, 0),
		Id:       echoID,
		Seq:      seq,
	}

	return serializeLayers(t, ip, icmp, gopacket.Payload(payload))
}

func buildICMPv4ErrorPacket(
	t *testing.T,
	src, dst netip.Addr,
	ttl uint8,
	ipID uint16,
	typeCode layers.ICMPv4TypeCode,
	nextHopMTU uint16,
	quoted []byte,
) []byte {
	t.Helper()

	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		Id:       ipID,
		TTL:      ttl,
		Protocol: layers.IPProtocolICMPv4,
		SrcIP:    src.AsSlice(),
		DstIP:    dst.AsSlice(),
	}
	icmp := &layers.ICMPv4{
		TypeCode: typeCode,
		Id:       0,
		Seq:      nextHopMTU,
	}

	return serializeLayers(t, ip, icmp, gopacket.Payload(quoted))
}

func buildIPv4FragmentedUDPPackets(
	t *testing.T,
	src, dst netip.AddrPort,
	ttl uint8,
	ipID uint16,
	payload []byte,
	splitAt int,
) [][]byte {
	t.Helper()

	full := buildIPv4UDPPacket(t, src, dst, ttl, ipID, payload)
	l4 := full[20:]
	if splitAt <= 0 || splitAt%8 != 0 || splitAt >= len(l4) {
		t.Fatalf("invalid IPv4 fragment split offset %d for L4 length %d", splitAt, len(l4))
	}

	makeFrag := func(offset uint16, more bool, data []byte) []byte {
		var flags layers.IPv4Flag
		if more {
			flags = layers.IPv4MoreFragments
		}
		ip := &layers.IPv4{
			Version:    4,
			IHL:        5,
			Id:         ipID,
			Flags:      flags,
			FragOffset: offset,
			TTL:        ttl,
			Protocol:   layers.IPProtocolUDP,
			SrcIP:      src.Addr().AsSlice(),
			DstIP:      dst.Addr().AsSlice(),
		}

		return serializeLayers(t, ip, gopacket.Payload(data))
	}

	return [][]byte{
		makeFrag(0, true, l4[:splitAt]),
		makeFrag(uint16(splitAt/8), false, l4[splitAt:]),
	}
}

func serializeLayers(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}
