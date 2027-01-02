package kernel

// Steering disabled and multi-tier failover
// scenario (MWAN-851) verifies administrative
// exclusion (steering/enabled=false) and tier 0 to
// tier 1 failover on the Linux kernel dataplane.
//
// Example:
//
//	Running kernel-steering-disabled-and-tier first
//	excludes healthy isp-a with enabled=false, then
//	reloads to enable tier 0 isp-a and verifies
//	tier 0 to tier 1 failover.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/steering_disabled_network.json
var steeringDisabledNetworkJSON []byte

const (
	steeringDisabledTierID       = "kernel-steering-disabled-and-tier"
	steeringDisabledTierBasePort = 6280
	portTierDisabledProbeV4      = 51801
	portTierDisabledISPV4        = 52801
	portTierDisabledProbeV6      = 51802
	portTierDisabledISPV6        = 52802
	portTierDisabledProbeV6In    = 51803
	portTierDisabledISPV6In      = 52803
	portTierFinalProbeV4         = 51811
	portTierFinalISPV4           = 52811
	portTierFinalProbeV6         = 51812
	portTierFinalISPV6           = 52812
	portTierFinalProbeV6In       = 51813
	portTierFinalISPV6In         = 52813
)

// SteeringDisabledAndTier returns the
// kernel-steering-disabled-and-tier scenario
// definition (MWAN-851).
//
// Callstack: cli > tests > [kernel-steering-tier]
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
//  1. Starts with isp-a steering/enabled=false so
//     traffic uses tier-1 isp-b despite healthy
//     isp-a.
//  2. Reloads to multi_isp_network.json enabling
//     tier-0 isp-a and verifies traffic returns to
//     tier-0 isp-a.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-steering-disabled-and-tier and verifies
//	administrative exclusion and tier precedence.
func SteeringDisabledAndTier() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          steeringDisabledTierID,
		summary:     "Verify administrative exclusion (steering/enabled=false) and multi-tier failover",
		networkJSON: steeringDisabledNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "tier0-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(sharedV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(sharedV6Target),
			portProbeV4:   portTierFinalProbeV4,
			portISPV4:     portTierFinalISPV4,
			portProbeV6:   portTierFinalProbeV6,
			portISPV6:     portTierFinalISPV6,
			portProbeV6In: portTierFinalProbeV6In,
			portISPV6In:   portTierFinalISPV6In,
		}),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			sharedV4Target,
			sharedV6Target,
			steeringDisabledTierBasePort,
		),
		action:              steeringDisabledAndTierAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreSteeringDisabledCleanup,
		watchAfterAction:    false,
	})
}

func steeringDisabledAndTierAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	excludedStreams := dualStackStreams(dualStackStreamSpec{
		namePrefix:    "excluded-",
		sendNS:        probeNamespace,
		recvNS:        ispBNamespace,
		probeV4:       netip.MustParseAddr(probeV4Addr),
		translatedV4:  netip.MustParseAddr(ispBV4NATAddr),
		ispV4:         netip.MustParseAddr(sharedV4Target),
		innerV6:       netip.MustParseAddr(probeV6Addr),
		innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
		outerV6Prefix: netip.MustParseAddr(ispBV6Prefix48),
		ispV6:         netip.MustParseAddr(sharedV6Target),
		portProbeV4:   portTierDisabledProbeV4,
		portISPV4:     portTierDisabledISPV4,
		portProbeV6:   portTierDisabledProbeV6,
		portISPV6:     portTierDisabledISPV6,
		portProbeV6In: portTierDisabledProbeV6In,
		portISPV6In:   portTierDisabledISPV6In,
	})
	if err := verifyPhaseStreams(ctx, host, excludedStreams); err != nil {
		slog.Error("steering enabled=false exclusion verification failed", "err", err)

		return fmt.Errorf("steering enabled=false exclusion verification: %w", err)
	}

	enabledCfg := runner.GatewayConfig{
		NetworkJSON: multiISPNetworkJSON,
		ConfigTOML:  baseConfigTOML,
	}
	if err := gatewayClient.ReloadDaemon(ctx, &enabledCfg); err != nil {
		slog.Error("reload daemon to enable tier 0 failed", "err", err)

		return fmt.Errorf("reload daemon to enable tier 0: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after tier 0 reload failed", "err", err)

		return fmt.Errorf("wait healthy after tier 0 reload: %w", err)
	}

	return sleepWithContext(ctx, reconcileSettle)
}

func restoreSteeringDisabledCleanup(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	cfg := runner.GatewayConfig{
		NetworkJSON: steeringDisabledNetworkJSON,
		ConfigTOML:  baseConfigTOML,
	}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("restore steering disabled config failed", "err", err)

		return fmt.Errorf("restore steering disabled config: %w", err)
	}

	return nil
}
