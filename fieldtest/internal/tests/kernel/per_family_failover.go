package kernel

// Per-family failover scenario (MWAN-845) fails
// IPv6 on isp-a while IPv4 stays healthy, then
// reverses the failure so IPv4 fails while IPv6
// stays healthy, verifying independent kernel
// policy routing per address family.
//
// Example:
//
//	Running kernel-per-family-failover verifies
//	split-family routing across isp-a and isp-b
//	before restoring full dual-stack health.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	perFamilyFailoverID       = "kernel-per-family-failover"
	perFamilyFailoverBasePort = 6160
	portPerFamV6FailProbeV4   = 51301
	portPerFamV6FailISPV4     = 52301
	portPerFamV6FailProbeV6   = 51302
	portPerFamV6FailISPV6     = 52302
	portPerFamV6FailProbeV6In = 51303
	portPerFamV6FailISPV6In   = 52303
	portPerFamV4FailProbeV4   = 51311
	portPerFamV4FailISPV4     = 52311
	portPerFamV4FailProbeV6   = 51312
	portPerFamV4FailISPV6     = 52312
	portPerFamV4FailProbeV6In = 51313
	portPerFamV4FailISPV6In   = 52313
	portPerFamFinalProbeV4    = 51321
	portPerFamFinalISPV4      = 52321
	portPerFamFinalProbeV6    = 51322
	portPerFamFinalISPV6      = 52322
	portPerFamFinalProbeV6In  = 51323
	portPerFamFinalISPV6In    = 52323
)

// PerFamilyFailover returns the
// kernel-per-family-failover scenario definition
// (MWAN-845).
//
// Callstack: cli > tests > [kernel-per-family]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - multiISPPorts (shared.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Fails only IPv6 health on isp-a and verifies
//     IPv4 stays on isp-a while IPv6 shifts to
//     isp-b.
//  2. Restores IPv6 on isp-a, fails only IPv4 on
//     isp-a, and verifies IPv6 returns to isp-a
//     while IPv4 shifts to isp-b.
//  3. Restores both families and runs uncapped
//     dual-stack throughput phases.
//
// Example:
//
//	The returned test has ID
//	kernel-per-family-failover and exercises
//	independent IPv4 and IPv6 failover.
func PerFamilyFailover() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          perFamilyFailoverID,
		summary:     "Fail IPv6 independently of IPv4 (and reverse) on isp-a using kernel policy rules",
		networkJSON: multiISPNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "recovered-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(sharedV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(sharedV6Target),
			portProbeV4:   portPerFamFinalProbeV4,
			portISPV4:     portPerFamFinalISPV4,
			portProbeV6:   portPerFamFinalProbeV6,
			portISPV6:     portPerFamFinalISPV6,
			portProbeV6In: portPerFamFinalProbeV6In,
			portISPV6In:   portPerFamFinalISPV6In,
		}),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			sharedV4Target,
			sharedV6Target,
			perFamilyFailoverBasePort,
		),
		action:              perFamilyFailoverAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreISPAHealthCleanup,
		watchAfterAction:    false,
	})
}

func perFamilyFailoverAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := setISPAFamilyHealth(ctx, host, ispAHealthV6, false); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, true, false); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, reconcileSettle); err != nil {
		return err
	}

	v6FailedStreams := splitFamilyStreams(
		"v6-failed-",
		ispANamespace,
		ispAV4NATAddr,
		ispBNamespace,
		ispBV6Prefix48,
		portPerFamV6FailProbeV4,
		portPerFamV6FailISPV4,
		portPerFamV6FailProbeV6,
		portPerFamV6FailISPV6,
		portPerFamV6FailProbeV6In,
		portPerFamV6FailISPV6In,
	)
	if err := verifyPhaseStreams(ctx, host, v6FailedStreams); err != nil {
		slog.Error("ipv6-only failover verification failed", "err", err)

		return fmt.Errorf("ipv6-only failover verification: %w", err)
	}

	if err := setISPAFamilyHealth(ctx, host, ispAHealthV6, true); err != nil {
		return err
	}

	if err := setISPAFamilyHealth(ctx, host, ispAHealthV4, false); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, false, true); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, reconcileSettle); err != nil {
		return err
	}

	v4FailedStreams := splitFamilyStreams(
		"v4-failed-",
		ispBNamespace,
		ispBV4NATAddr,
		ispANamespace,
		ispAV6Prefix48,
		portPerFamV4FailProbeV4,
		portPerFamV4FailISPV4,
		portPerFamV4FailProbeV6,
		portPerFamV4FailISPV6,
		portPerFamV4FailProbeV6In,
		portPerFamV4FailISPV6In,
	)
	if err := verifyPhaseStreams(ctx, host, v4FailedStreams); err != nil {
		slog.Error("ipv4-only failover verification failed", "err", err)

		return fmt.Errorf("ipv4-only failover verification: %w", err)
	}

	if err := setISPAFamilyHealth(ctx, host, ispAHealthV4, true); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, true, true); err != nil {
		return err
	}

	return sleepWithContext(ctx, reconcileSettle)
}

func splitFamilyStreams(
	prefix string,
	v4NS string,
	v4NAT string,
	v6NS string,
	v6Prefix string,
	portProbeV4 uint16,
	portISPV4 uint16,
	portProbeV6 uint16,
	portISPV6 uint16,
	portProbeV6In uint16,
	portISPV6In uint16,
) []runner.Stream {
	probeV4 := netip.MustParseAddr(probeV4Addr)
	translatedV4 := netip.MustParseAddr(v4NAT)
	targetV4 := netip.MustParseAddr(sharedV4Target)
	innerV6 := netip.MustParseAddr(probeV6Addr)
	translatedV6 := translateNPTv648(
		innerV6,
		netip.MustParseAddr(innerV6Prefix48),
		netip.MustParseAddr(v6Prefix),
	)
	targetV6 := netip.MustParseAddr(sharedV6Target)
	v4Out := prefix + "ipv4-out"

	return []runner.Stream{
		udpStream(
			v4Out,
			probeNamespace,
			v4NS,
			netip.AddrPortFrom(probeV4, portProbeV4),
			netip.AddrPortFrom(targetV4, portISPV4),
			netip.AddrPortFrom(translatedV4, 0),
			netip.AddrPortFrom(targetV4, portISPV4),
			"",
		),
		udpStream(
			prefix+"ipv4-reply",
			v4NS,
			probeNamespace,
			netip.AddrPortFrom(targetV4, portISPV4),
			netip.AddrPortFrom(translatedV4, 0),
			netip.AddrPortFrom(targetV4, portISPV4),
			netip.AddrPortFrom(probeV4, portProbeV4),
			v4Out,
		),
		udpStream(
			prefix+"ipv6-out",
			probeNamespace,
			v6NS,
			netip.AddrPortFrom(innerV6, portProbeV6),
			netip.AddrPortFrom(targetV6, portISPV6),
			netip.AddrPortFrom(translatedV6, portProbeV6),
			netip.AddrPortFrom(targetV6, portISPV6),
			"",
		),
		udpStream(
			prefix+"ipv6-in",
			v6NS,
			probeNamespace,
			netip.AddrPortFrom(targetV6, portISPV6In),
			netip.AddrPortFrom(translatedV6, portProbeV6In),
			netip.AddrPortFrom(targetV6, portISPV6In),
			netip.AddrPortFrom(innerV6, portProbeV6In),
			"",
		),
	}
}
