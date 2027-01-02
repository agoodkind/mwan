package kernel

// IPv6 SLAAC, Router Advertisement, and RA DNS
// scenario (MWAN-860) verifies accept-ra,
// autoconf, accept-ra-default-route, and
// use-ra-dns on the Linux kernel dataplane.
//
// Example:
//
//	Running kernel-ipv6-slaac-ra-dns validates the
//	SLAAC and RA DNS config, verifies dual-stack
//	forwarding, and measures uncapped throughput.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ipv6_slaac_ra_dns_network.json
var ipv6SLAACRADNSNetworkJSON []byte

const (
	ipv6SLAACRADNSID       = "kernel-ipv6-slaac-ra-dns"
	ipv6SLAACRADNSBasePort = 6460
	portSLAACProbeV4       = 53201
	portSLAACISPV4         = 54201
	portSLAACProbeV6       = 53202
	portSLAACISPV6         = 54202
	portSLAACProbeV6In     = 53203
	portSLAACISPV6In       = 54203
)

// IPv6SLAACRADNS returns the
// kernel-ipv6-slaac-ra-dns scenario definition
// (MWAN-860).
//
// Callstack: cli > tests > [kernel-slaac-ra]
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
//  1. Installs a kernel config enabling IPv6
//     accept-ra, autoconf, accept-ra-default-route,
//     and use-ra-dns on WAN interface p0.
//  2. Validates the config via CheckNetwork and
//     verifies dual-stack forwarding streams.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-ipv6-slaac-ra-dns and exercises RA
//	default-route and resolver configuration.
func IPv6SLAACRADNS() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          ipv6SLAACRADNSID,
		summary:     "Verify IPv6 SLAAC Router Solicitation, RA default route installation, and RA DNS updates",
		networkJSON: ipv6SLAACRADNSNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       singleISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "slaac-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portSLAACProbeV4,
			portISPV4:     portSLAACISPV4,
			portProbeV6:   portSLAACProbeV6,
			portISPV6:     portSLAACISPV6,
			portProbeV6In: portSLAACProbeV6In,
			portISPV6In:   portSLAACISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			ipv6SLAACRADNSBasePort,
		),
		action:              ipv6SLAACRADNSAction,
		actionBeforeTraffic: true,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func ipv6SLAACRADNSAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, ipv6SLAACRADNSNetworkJSON); err != nil {
		slog.Error("validate IPv6 SLAAC RA DNS network.json failed", "err", err)

		return fmt.Errorf("validate IPv6 SLAAC RA DNS network.json: %w", err)
	}

	return nil
}
