package ovs

// Clean restart scenario verifies that restarting mwan-daemon leaves OVS-DOCA
// hardware-offloaded data plane traffic uninterrupted and preserves the
// downstream default route.
//
// Example:
//
//	Running bf2-clean-restart starts four dual-stack UDP streams between
//	probe (nic0) and isp (nic1) at MTU 1500 and 1600, restarts mwan-daemon
//	over SSH, waits for health recovery, and verifies zero lost packets.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	cleanRestartID          = "bf2-clean-restart"
	portCleanRestartProbeV4 = 41001
	portCleanRestartISPV4   = 42001
	portCleanRestartProbeV6 = 41002
	portCleanRestartISPV6   = 42002
	portCleanRestartProbeIn = 41003
	portCleanRestartISPIn   = 42003
)

// CleanRestart returns the bf2-clean-restart
// scenario definition.
//
// Callstack: cli > tests > [bf2-clean-restart]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//
// What it does:
//  1. Declares four RFC-verified UDP streams
//     (IPv4 out, IPv4 reply, IPv6 out, IPv6 in)
//     across the probe and isp namespaces.
//  2. Declares MTU 1500 and 1600 runs with an
//     mwan-daemon restart action over SSH.
//
// Example:
//
//	The returned Test has ID "bf2-clean-restart"
//	and verifies zero packet loss across restart.
func CleanRestart() runner.Test {
	return newDualStackTest(dualStackTestSpec{
		id:          cleanRestartID,
		summary:     "Restart mwan-daemon cleanly without losing packets or withdrawing the default route",
		networkJSON: speedNetworkJSON,
		configTOML:  slowDHCPRestartConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portCleanRestartProbeV4,
			portISPV4:     portCleanRestartISPV4,
			portProbeV6:   portCleanRestartProbeV6,
			portISPV6:     portCleanRestartISPV6,
			portProbeV6In: portCleanRestartProbeIn,
			portISPV6In:   portCleanRestartISPIn,
		},
		action: restartDaemonAction,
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
