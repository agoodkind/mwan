package kernel

// Clean daemon restart scenario (MWAN-848)
// verifies that restarting mwan-daemon leaves
// Linux kernel dataplane forwarding uninterrupted
// and preserves the downstream BGP default route.
//
// Example:
//
//	Running kernel-clean-daemon-restart restarts
//	mwan-daemon during active dual-stack traffic
//	and verifies zero packet loss and intact routes.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	cleanRestartID       = "kernel-clean-daemon-restart"
	cleanRestartBasePort = 6220
	portRestartProbeV4   = 51601
	portRestartISPV4     = 52601
	portRestartProbeV6   = 51602
	portRestartISPV6     = 52602
	portRestartProbeV6In = 51603
	portRestartISPV6In   = 52603
)

// CleanDaemonRestart returns the
// kernel-clean-daemon-restart scenario definition
// (MWAN-848).
//
// Callstack: cli > tests > [kernel-clean-restart]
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
//  1. Installs a single-ISP Linux kernel config
//     with static BGP neighbors for graceful
//     restart.
//  2. Restarts mwan-daemon during active dual-stack
//     UDP streams, waits for health, and verifies
//     zero lost packets and intact default routes.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-clean-daemon-restart and checks hitless
//	daemon restart on the kernel dataplane.
func CleanDaemonRestart() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          cleanRestartID,
		summary:     "Restart mwan-daemon cleanly on Linux kernel dataplane without losing packets or BGP routes",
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
			portProbeV4:   portRestartProbeV4,
			portISPV4:     portRestartISPV4,
			portProbeV6:   portRestartProbeV6,
			portISPV6:     portRestartISPV6,
			portProbeV6In: portRestartProbeV6In,
			portISPV6In:   portRestartISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			cleanRestartBasePort,
		),
		action:              restartDaemonAction,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func restartDaemonAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restart mwan-daemon failed", "err", err)

		return fmt.Errorf("restart mwan-daemon: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after restart failed", "err", err)

		return fmt.Errorf("wait healthy after restart: %w", err)
	}

	return nil
}
