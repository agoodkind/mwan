package kernel

// Multi-ISP failover and recovery scenario
// (MWAN-843) fails isp-a under load, verifies
// kernel policy routes shift flows to isp-b, and
// verifies clean failback to isp-a.
//
// Example:
//
//	Running kernel-multi-isp-failover-recovery
//	removes isp-a health targets, verifies traffic
//	on isp-b, restores isp-a, and measures uncapped
//	throughput.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	multiISPFailoverID       = "kernel-multi-isp-failover-recovery"
	multiISPFailoverBasePort = 6120
	portFailoverP1ProbeV4    = 51101
	portFailoverP1ISPV4      = 52101
	portFailoverP1ProbeV6    = 51102
	portFailoverP1ISPV6      = 52102
	portFailoverP1ProbeV6In  = 51103
	portFailoverP1ISPV6In    = 52103
	portFailoverP2ProbeV4    = 51111
	portFailoverP2ISPV4      = 52111
	portFailoverP2ProbeV6    = 51112
	portFailoverP2ISPV6      = 52112
	portFailoverP2ProbeV6In  = 51113
	portFailoverP2ISPV6In    = 52113
	portFailoverP3ProbeV4    = 51121
	portFailoverP3ISPV4      = 52121
	portFailoverP3ProbeV6    = 51122
	portFailoverP3ISPV6      = 52122
	portFailoverP3ProbeV6In  = 51123
	portFailoverP3ISPV6In    = 52123
)

// MultiISPFailoverRecovery returns the
// kernel-multi-isp-failover-recovery scenario
// definition (MWAN-843).
//
// Callstack: cli > tests > [kernel-failover]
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
//  1. Installs a two-ISP kernel config with isp-a
//     at tier 0 and isp-b at tier 1.
//  2. Fails isp-a health targets, verifies policy
//     routes shift dual-stack flows to isp-b, then
//     restores isp-a and verifies failback.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-multi-isp-failover-recovery and verifies
//	failover to isp-b and failback to isp-a.
func MultiISPFailoverRecovery() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          multiISPFailoverID,
		summary:     "Fail isp-a under load, shift kernel policy routes to isp-b, and verify clean failback",
		networkJSON: multiISPNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "failback-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(sharedV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(sharedV6Target),
			portProbeV4:   portFailoverP3ProbeV4,
			portISPV4:     portFailoverP3ISPV4,
			portProbeV6:   portFailoverP3ProbeV6,
			portISPV6:     portFailoverP3ISPV6,
			portProbeV6In: portFailoverP3ProbeV6In,
			portISPV6In:   portFailoverP3ISPV6In,
		}),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			sharedV4Target,
			sharedV6Target,
			multiISPFailoverBasePort,
		),
		action:              multiISPFailoverAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreISPAHealthCleanup,
		watchAfterAction:    false,
	})
}

func multiISPFailoverAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	phasePrimary := dualStackStreams(dualStackStreamSpec{
		namePrefix:    "primary-",
		sendNS:        probeNamespace,
		recvNS:        ispANamespace,
		probeV4:       netip.MustParseAddr(probeV4Addr),
		translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
		ispV4:         netip.MustParseAddr(sharedV4Target),
		innerV6:       netip.MustParseAddr(probeV6Addr),
		innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
		outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
		ispV6:         netip.MustParseAddr(sharedV6Target),
		portProbeV4:   portFailoverP1ProbeV4,
		portISPV4:     portFailoverP1ISPV4,
		portProbeV6:   portFailoverP1ProbeV6,
		portISPV6:     portFailoverP1ISPV6,
		portProbeV6In: portFailoverP1ProbeV6In,
		portISPV6In:   portFailoverP1ISPV6In,
	})
	if err := verifyPhaseStreams(ctx, host, phasePrimary); err != nil {
		slog.Error("primary isp-a verification failed", "err", err)

		return fmt.Errorf("primary isp-a verification: %w", err)
	}

	if err := setISPAHealth(ctx, host, false); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, false, false); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, reconcileSettle); err != nil {
		return err
	}

	phaseFailover := dualStackStreams(dualStackStreamSpec{
		namePrefix:    "failover-",
		sendNS:        probeNamespace,
		recvNS:        ispBNamespace,
		probeV4:       netip.MustParseAddr(probeV4Addr),
		translatedV4:  netip.MustParseAddr(ispBV4NATAddr),
		ispV4:         netip.MustParseAddr(sharedV4Target),
		innerV6:       netip.MustParseAddr(probeV6Addr),
		innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
		outerV6Prefix: netip.MustParseAddr(ispBV6Prefix48),
		ispV6:         netip.MustParseAddr(sharedV6Target),
		portProbeV4:   portFailoverP2ProbeV4,
		portISPV4:     portFailoverP2ISPV4,
		portProbeV6:   portFailoverP2ProbeV6,
		portISPV6:     portFailoverP2ISPV6,
		portProbeV6In: portFailoverP2ProbeV6In,
		portISPV6In:   portFailoverP2ISPV6In,
	})
	if err := verifyPhaseStreams(ctx, host, phaseFailover); err != nil {
		slog.Error("failover isp-b verification failed", "err", err)

		return fmt.Errorf("failover isp-b verification: %w", err)
	}

	if err := setISPAHealth(ctx, host, true); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, true, true); err != nil {
		return err
	}

	return sleepWithContext(ctx, reconcileSettle)
}

func restoreISPAHealthCleanup(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	return setISPAHealth(ctx, host, true)
}
