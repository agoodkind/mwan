package kernel

// Forced DSCP precedence scenario (MWAN-850)
// verifies that wan/forced-dscp on isp-a overrides
// steering-group/policy entries pointing to isp-b.
//
// Example:
//
//	Running kernel-wan-forced-dscp-precedence sends
//	DSCP 8 flows out isp-a while DSCP 0 flows follow
//	the destination-prefix policy out isp-b.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/forced_dscp_network.json
var forcedDSCPNetworkJSON []byte

const (
	forcedDSCPID          = "kernel-wan-forced-dscp-precedence"
	forcedDSCPBasePort    = 6260
	forcedDSCPValue       = 8
	portDSCPForcedProbeV4 = 51751
	portDSCPForcedISPV4   = 52751
	portDSCPForcedProbeV6 = 51752
	portDSCPForcedISPV6   = 52752
	portDSCPPolicyProbeV4 = 51753
	portDSCPPolicyISPV4   = 52753
	portDSCPPolicyProbeV6 = 51754
	portDSCPPolicyISPV6   = 52754
)

// WANForcedDSCPPrecedence returns the
// kernel-wan-forced-dscp-precedence scenario
// definition (MWAN-850).
//
// Callstack: cli > tests > [kernel-forced-dscp]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - multiISPPorts (shared.go)
//   - forcedDSCPStreams (forced_dscp.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Installs a two-ISP kernel config where
//     steering-group/policy routes to isp-b while
//     isp-a sets wan/forced-dscp 8.
//  2. Sends DSCP 8 streams to verify isp-a
//     override precedence and DSCP 0 streams to
//     verify policy routing to isp-b.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-wan-forced-dscp-precedence and checks
//	DSCP 8 override over steering-group/policy.
func WANForcedDSCPPrecedence() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          forcedDSCPID,
		summary:     "Verify wan/forced-dscp override precedence over steering-group/policy",
		networkJSON: forcedDSCPNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams:     forcedDSCPStreams(),
		throughput: dualStackThroughput(
			ispBNamespace,
			linkISPB,
			sharedV4Target,
			sharedV6Target,
			forcedDSCPBasePort,
		),
		action:              nil,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func dscpUDPStream(
	name string,
	recvNS string,
	src netip.AddrPort,
	dst netip.AddrPort,
	expectedSrc netip.AddrPort,
	dscp uint8,
) runner.Stream {
	return runner.Stream{
		Name:   name,
		SendNS: probeNamespace,
		RecvNS: recvNS,
		Packet: runner.Packet{
			Src:  src,
			Dst:  dst,
			TTL:  defaultSendTTL,
			DSCP: dscp,
		},
		Expected: runner.Packet{
			Src:  expectedSrc,
			Dst:  dst,
			TTL:  routedExpectTTL,
			DSCP: dscp,
		},
		RatePPS:         defaultRatePPS,
		ReplyTo:         "",
		PayloadMTUMinus: 0,
	}
}

func forcedDSCPStreams() []runner.Stream {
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
		dscpUDPStream(
			"forced-dscp8-v4-isp-a",
			ispANamespace,
			netip.AddrPortFrom(probeV4, portDSCPForcedProbeV4),
			netip.AddrPortFrom(targetV4, portDSCPForcedISPV4),
			netip.AddrPortFrom(ispAV4, 0),
			forcedDSCPValue,
		),
		dscpUDPStream(
			"forced-dscp8-v6-isp-a",
			ispANamespace,
			netip.AddrPortFrom(innerV6, portDSCPForcedProbeV6),
			netip.AddrPortFrom(targetV6, portDSCPForcedISPV6),
			netip.AddrPortFrom(ispAV6, portDSCPForcedProbeV6),
			forcedDSCPValue,
		),
		dscpUDPStream(
			"policy-dscp0-v4-isp-b",
			ispBNamespace,
			netip.AddrPortFrom(probeV4, portDSCPPolicyProbeV4),
			netip.AddrPortFrom(targetV4, portDSCPPolicyISPV4),
			netip.AddrPortFrom(ispBV4, 0),
			0,
		),
		dscpUDPStream(
			"policy-dscp0-v6-isp-b",
			ispBNamespace,
			netip.AddrPortFrom(innerV6, portDSCPPolicyProbeV6),
			netip.AddrPortFrom(targetV6, portDSCPPolicyISPV6),
			netip.AddrPortFrom(ispBV6, portDSCPPolicyProbeV6),
			0,
		),
	}
}
