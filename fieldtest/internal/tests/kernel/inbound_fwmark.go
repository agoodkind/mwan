package kernel

// Inbound return fwmark reflection scenario
// (MWAN-847) verifies that internet-initiated IPv4
// and IPv6 flows arriving on backup isp-b return
// through isp-b via fwmark while outbound flows
// from probe use primary isp-a.
//
// Example:
//
//	Running kernel-inbound-return-fwmark-reflect
//	sends inbound flows from isp-b to 198.51.101.20
//	and 2001:db8:11::/48 while outbound flows exit
//	isp-a.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/inbound_fwmark_network.json
var inboundFWMarkNetworkJSON []byte

const (
	inboundFWMarkID       = "kernel-inbound-return-fwmark-reflect"
	inboundFWMarkBasePort = 6200
	ispBStaticPublicV4    = "198.51.101.20"
	portFWMarkInV4Probe   = 51501
	portFWMarkInV4ISP     = 52501
	portFWMarkOutV4Probe  = 51502
	portFWMarkOutV4ISP    = 52502
	portFWMarkInV6Probe   = 51503
	portFWMarkInV6ISP     = 52503
	portFWMarkOutV6Probe  = 51504
	portFWMarkOutV6ISP    = 52504
)

// InboundReturnFWMarkReflect returns the
// kernel-inbound-return-fwmark-reflect scenario
// definition (MWAN-847).
//
// Callstack: cli > tests > [kernel-fwmark]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - multiISPPorts (shared.go)
//   - inboundFWMarkStreams (inbound_fwmark.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Installs a two-ISP kernel config with isp-a
//     at tier 0 and isp-b at tier 1 with fw-mark 2
//     and 1-to-1 static-mapping 198.51.101.20.
//  2. Verifies internet-initiated IPv4 and IPv6
//     replies return via isp-b while outbound
//     flows exit isp-a.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-inbound-return-fwmark-reflect and checks
//	fwmark reply reflection on isp-b.
func InboundReturnFWMarkReflect() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          inboundFWMarkID,
		summary:     "Reflect internet-initiated IPv4 and IPv6 replies via arrival ISP fwmark while outbound uses isp-a",
		networkJSON: inboundFWMarkNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams:     inboundFWMarkStreams(),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			sharedV4Target,
			sharedV6Target,
			inboundFWMarkBasePort,
		),
		action:              nil,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func inboundFWMarkStreams() []runner.Stream {
	probeV4 := netip.MustParseAddr(probeV4Addr)
	ispAPubV4 := netip.MustParseAddr(ispAV4NATAddr)
	ispBStaticV4 := netip.MustParseAddr(ispBStaticPublicV4)
	remoteV4 := netip.MustParseAddr(sharedV4Target)
	innerV6 := netip.MustParseAddr(probeV6Addr)
	innerPfx := netip.MustParseAddr(innerV6Prefix48)
	ispAV6 := translateNPTv648(innerV6, innerPfx, netip.MustParseAddr(ispAV6Prefix48))
	ispBV6 := translateNPTv648(innerV6, innerPfx, netip.MustParseAddr(ispBV6Prefix48))
	remoteV6 := netip.MustParseAddr(sharedV6Target)

	return []runner.Stream{
		udpStream(
			"isp-b-inbound-v4",
			ispBNamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV4, portFWMarkInV4ISP),
			netip.AddrPortFrom(ispBStaticV4, portFWMarkInV4Probe),
			netip.AddrPortFrom(remoteV4, portFWMarkInV4ISP),
			netip.AddrPortFrom(probeV4, portFWMarkInV4Probe),
			"",
		),
		udpStream(
			"isp-b-reply-v4",
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(probeV4, portFWMarkInV4Probe),
			netip.AddrPortFrom(remoteV4, portFWMarkInV4ISP),
			netip.AddrPortFrom(ispBStaticV4, portFWMarkInV4Probe),
			netip.AddrPortFrom(remoteV4, portFWMarkInV4ISP),
			"isp-b-inbound-v4",
		),
		udpStream(
			"isp-a-outbound-v4",
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(probeV4, portFWMarkOutV4Probe),
			netip.AddrPortFrom(remoteV4, portFWMarkOutV4ISP),
			netip.AddrPortFrom(ispAPubV4, 0),
			netip.AddrPortFrom(remoteV4, portFWMarkOutV4ISP),
			"",
		),
		udpStream(
			"isp-b-inbound-v6",
			ispBNamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV6, portFWMarkInV6ISP),
			netip.AddrPortFrom(ispBV6, portFWMarkInV6Probe),
			netip.AddrPortFrom(remoteV6, portFWMarkInV6ISP),
			netip.AddrPortFrom(innerV6, portFWMarkInV6Probe),
			"",
		),
		udpStream(
			"isp-b-reply-v6",
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(innerV6, portFWMarkInV6Probe),
			netip.AddrPortFrom(remoteV6, portFWMarkInV6ISP),
			netip.AddrPortFrom(ispBV6, portFWMarkInV6Probe),
			netip.AddrPortFrom(remoteV6, portFWMarkInV6ISP),
			"isp-b-inbound-v6",
		),
		udpStream(
			"isp-a-outbound-v6",
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(innerV6, portFWMarkOutV6Probe),
			netip.AddrPortFrom(remoteV6, portFWMarkOutV6ISP),
			netip.AddrPortFrom(ispAV6, portFWMarkOutV6Probe),
			netip.AddrPortFrom(remoteV6, portFWMarkOutV6ISP),
			"",
		),
	}
}
