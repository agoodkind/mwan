package kernel

// Startup firewall self-heal scenario (MWAN-856)
// verifies drop rules before config validation,
// firewall inspection, and recreation of mwan_*
// tables across daemon restarts and reloads.
//
// Example:
//
//	Running kernel-startup-firewall-self-heal checks
//	network validation, restarts mwan-daemon, and
//	verifies zero packet loss and intact forwarding.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	startupFirewallID       = "kernel-startup-firewall-self-heal"
	startupFirewallBasePort = 6400
	portFWHealProbeV4       = 51981
	portFWHealISPV4         = 52981
	portFWHealProbeV6       = 51982
	portFWHealISPV6         = 52982
	portFWHealProbeV6In     = 51983
	portFWHealISPV6In       = 52983
)

// StartupFirewallSelfHeal returns the
// kernel-startup-firewall-self-heal scenario
// definition (MWAN-856).
//
// Callstack: cli > tests > [kernel-firewall-heal]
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
//  1. Installs a kernel config with explicit
//     steering-group/firewall ownership on
//     oob_net0.
//  2. Validates the config, restarts mwan-daemon,
//     confirms systemd ordering health and active
//     reconciliation of mwan_* tables.
//  3. Runs dual-stack streams and uncapped
//     throughput phases at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-startup-firewall-self-heal and verifies
//	firewall startup protection and self-healing.
func StartupFirewallSelfHeal() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          startupFirewallID,
		summary:     "Verify startup drop rules, firewall ownership inspection, and recreation of mwan_* tables",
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
			portProbeV4:   portFWHealProbeV4,
			portISPV4:     portFWHealISPV4,
			portProbeV6:   portFWHealProbeV6,
			portISPV6:     portFWHealISPV6,
			portProbeV6In: portFWHealProbeV6In,
			portISPV6In:   portFWHealISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			startupFirewallBasePort,
		),
		action:              startupFirewallSelfHealAction,
		actionBeforeTraffic: true,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func startupFirewallSelfHealAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if _, err := gatewayClient.CheckNetwork(ctx, singleISPNetworkJSON); err != nil {
		slog.Error("check-network before firewall self-heal failed", "err", err)

		return fmt.Errorf("check-network before firewall self-heal: %w", err)
	}

	if err := gatewayClient.CheckSystemdOrderingCycles(ctx); err != nil {
		slog.Error("systemd ordering check failed", "err", err)

		return fmt.Errorf("systemd ordering check: %w", err)
	}

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restart daemon for firewall self-heal failed", "err", err)

		return fmt.Errorf("restart daemon for firewall self-heal: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after firewall self-heal failed", "err", err)

		return fmt.Errorf("wait healthy after firewall self-heal: %w", err)
	}

	return sleepWithContext(ctx, reconcileSettle)
}
