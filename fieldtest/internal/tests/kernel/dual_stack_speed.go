package kernel

// Dual-stack TCP and UDP speed scenario (MWAN-842)
// measures bidirectional IPv4 NAT44 and IPv6 NPTv6
// throughput and CPU load on the Linux kernel
// dataplane at MTU 1500 and 1600.
//
// Example:
//
//	Running kernel-dual-stack-tcp-udp-speed executes
//	uncapped TCP, UDP, UDP GSO, and 60-second
//	sustained phases across probe and isp.

import (
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	dualStackSpeedID       = "kernel-dual-stack-tcp-udp-speed"
	dualStackSpeedBasePort = 6100
	portSpeedProbeV4       = 51001
	portSpeedISPV4         = 52001
	portSpeedProbeV6       = 51002
	portSpeedISPV6         = 52002
	portSpeedProbeV6In     = 51003
	portSpeedISPV6In       = 52003
)

// DualStackTCPUDPSpeed returns the
// kernel-dual-stack-tcp-udp-speed scenario
// definition (MWAN-842).
//
// Callstack: cli > tests > [kernel-dual-stack]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - singleISPPorts (shared.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Installs a single-ISP Linux kernel dataplane
//     config with IPv4 NAPT44 and IPv6 NPTv6.
//  2. Runs dual-stack UDP verification streams and
//     uncapped TCP, UDP, UDP GSO, and 60-second
//     sustained throughput phases at MTU 1500 and
//     1600.
//
// Example:
//
//	The returned test has ID
//	kernel-dual-stack-tcp-udp-speed and reports
//	dual-stack Mbps, PPS, and host CPU usage.
func DualStackTCPUDPSpeed() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          dualStackSpeedID,
		summary:     "Measure bidirectional IPv4 NAT44 and IPv6 NPTv6 speed and CPU load on Linux kernel dataplane",
		networkJSON: singleISPNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       singleISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portSpeedProbeV4,
			portISPV4:     portSpeedISPV4,
			portProbeV6:   portSpeedProbeV6,
			portISPV6:     portSpeedISPV6,
			portProbeV6In: portSpeedProbeV6In,
			portISPV6In:   portSpeedISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			dualStackSpeedBasePort,
		),
		action:              nil,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}
