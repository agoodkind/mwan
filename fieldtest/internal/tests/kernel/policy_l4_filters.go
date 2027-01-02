package kernel

// Policy L4 and address filters scenario (MWAN-849)
// verifies steering-group/policy matches on
// protocol, source-address, source-port,
// destination-port, and destination-prefix.
//
// Example:
//
//	Running kernel-policy-l4-and-address-filters
//	steers matching UDP flows to isp-b while
//	non-matching flows stay on isp-a.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/policy_l4_filters_network.json
var policyL4FiltersNetworkJSON []byte

const (
	policyL4FiltersID       = "kernel-policy-l4-and-address-filters"
	policyL4FiltersBasePort = 6240
	portPolMatchProbeV4     = 51701
	portPolMatchISPV4       = 52701
	portPolMatchProbeV6     = 51702
	portPolMatchISPV6       = 52702
	portPolDefaultProbeV4   = 51703
	portPolDefaultISPV4     = 52703
	portPolDefaultProbeV6   = 51704
	portPolDefaultISPV6     = 52704
)

// PolicyL4AndAddressFilters returns the
// kernel-policy-l4-and-address-filters scenario
// definition (MWAN-849).
//
// Callstack: cli > tests > [kernel-policy-l4]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - multiISPPorts (shared.go)
//   - policyL4FilterStreams (policy_l4_filters.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Installs a two-ISP kernel config with L4 and
//     address policies steering matching UDP flows
//     to isp-b while default traffic uses isp-a.
//  2. Sends matching and non-matching IPv4 and IPv6
//     UDP streams to verify policy enforcement.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-policy-l4-and-address-filters and checks
//	protocol, port, and prefix policy matching.
func PolicyL4AndAddressFilters() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          policyL4FiltersID,
		summary:     "Verify steering-group/policy filters for protocol, source/dest ports, and addresses",
		networkJSON: policyL4FiltersNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams:     policyL4FilterStreams(),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			sharedV4Target,
			sharedV6Target,
			policyL4FiltersBasePort,
		),
		action:              nil,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func policyL4FilterStreams() []runner.Stream {
	probeV4 := netip.MustParseAddr(probeV4Addr)
	ispAV4 := netip.MustParseAddr(ispAV4NATAddr)
	ispBV4 := netip.MustParseAddr(ispBV4NATAddr)
	targetV4 := netip.MustParseAddr(sharedV4Target)
	innerV6 := netip.MustParseAddr(probeV6Addr)
	innerPfx := netip.MustParseAddr(innerV6Prefix48)
	ispAV6 := translateNPTv648(innerV6, innerPfx, netip.MustParseAddr(ispAV6Prefix48))
	ispBV6 := translateNPTv648(innerV6, innerPfx, netip.MustParseAddr(ispBV6Prefix48))
	targetV6 := netip.MustParseAddr(sharedV6Target)

	return []runner.Stream{
		udpStream(
			"policy-match-v4-isp-b",
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(probeV4, portPolMatchProbeV4),
			netip.AddrPortFrom(targetV4, portPolMatchISPV4),
			netip.AddrPortFrom(ispBV4, 0),
			netip.AddrPortFrom(targetV4, portPolMatchISPV4),
			"",
		),
		udpStream(
			"policy-match-v6-isp-b",
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(innerV6, portPolMatchProbeV6),
			netip.AddrPortFrom(targetV6, portPolMatchISPV6),
			netip.AddrPortFrom(ispBV6, portPolMatchProbeV6),
			netip.AddrPortFrom(targetV6, portPolMatchISPV6),
			"",
		),
		udpStream(
			"default-v4-isp-a",
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(probeV4, portPolDefaultProbeV4),
			netip.AddrPortFrom(targetV4, portPolDefaultISPV4),
			netip.AddrPortFrom(ispAV4, 0),
			netip.AddrPortFrom(targetV4, portPolDefaultISPV4),
			"",
		),
		udpStream(
			"default-v6-isp-a",
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(innerV6, portPolDefaultProbeV6),
			netip.AddrPortFrom(targetV6, portPolDefaultISPV6),
			netip.AddrPortFrom(ispAV6, portPolDefaultProbeV6),
			netip.AddrPortFrom(targetV6, portPolDefaultISPV6),
			"",
		),
	}
}
