package kernel

// Static routes and on-link routes scenario
// (MWAN-861) verifies ipv4/route and ipv6/route
// including on-link routes without gateway and
// ipv4/source-addresses on Linux kernel dataplane.
//
// Example:
//
//	Running kernel-static-routes-and-onlink sends
//	traffic to gateway-routed 198.51.104.2 and
//	2001:db8:24::2 plus on-link destinations.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/static_routes_onlink_network.json
var staticRoutesOnlinkNetworkJSON []byte

const (
	staticRoutesOnlinkID       = "kernel-static-routes-and-onlink"
	staticRoutesOnlinkBasePort = 6480
	staticRouteV4Target        = "198.51.104.2"
	staticRouteV6Target        = "2001:db8:24::2"
	portStaticProbeV4          = 53301
	portStaticISPV4            = 54301
	portStaticProbeV6          = 53302
	portStaticISPV6            = 54302
	portStaticProbeV6In        = 53303
	portStaticISPV6In          = 54303
)

// StaticRoutesAndOnlink returns the
// kernel-static-routes-and-onlink scenario
// definition (MWAN-861).
//
// Callstack: cli > tests > [kernel-static-routes]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - staticRoutesOnlinkPorts (onlink_static_routes.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Configures ipv4/route and ipv6/route with
//     both gateway and on-link entries plus
//     ipv4/source-addresses on WAN p0.
//  2. Sends dual-stack streams to the static-routed
//     targets 198.51.104.2 and 2001:db8:24::2.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-static-routes-and-onlink and verifies
//	static gateway, on-link, and source-address
//	routes.
func StaticRoutesAndOnlink() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          staticRoutesOnlinkID,
		summary:     "Verify ipv4/route and ipv6/route including on-link routes and ipv4/source-addresses",
		networkJSON: staticRoutesOnlinkNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       staticRoutesOnlinkPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "static-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(staticRouteV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(staticRouteV6Target),
			portProbeV4:   portStaticProbeV4,
			portISPV4:     portStaticISPV4,
			portProbeV6:   portStaticProbeV6,
			portISPV6:     portStaticISPV6,
			portProbeV6In: portStaticProbeV6In,
			portISPV6In:   portStaticISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			staticRouteV4Target,
			staticRouteV6Target,
			staticRoutesOnlinkBasePort,
		),
		action:              nil,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func staticRoutesOnlinkPorts() []runner.HostPort {
	ports := singleISPPorts()
	for idx := range ports {
		if ports[idx].Namespace == ispNamespace {
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(staticRouteV4Target+"/32"),
				netip.MustParsePrefix(staticRouteV6Target+"/128"),
			)
		}
	}

	return ports
}
