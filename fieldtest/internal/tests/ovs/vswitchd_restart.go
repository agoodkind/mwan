package ovs

// OVS vswitchd restart scenario (MWAN-746) verifies that mwan-daemon detects an
// ovs-vswitchd.service restart, reinstalls the br-mwan bridge and OpenFlow
// rules immediately, and resumes dual-stack NAT44 and NPTv6 forwarding with
// hardware offload and zero route withdrawal.
//
// Example:
//
//	Running ovs-vswitchd-restart restarts ovs-vswitchd.service on BlueField-2,
//	polls br-mwan until mwan-daemon reinstalls IPv4 NAT44 and IPv6 NPTv6
//	OpenFlow rules, and verifies four dual-stack UDP streams with >= 90%
//	OVS-DOCA hardware offload at MTU 1500 and 1600.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	ovsVSwitchdRestartID = "ovs-vswitchd-restart"
	portVSwitchdProbeV4  = 46701
	portVSwitchdISPV4    = 47701
	portVSwitchdProbeV6  = 46702
	portVSwitchdISPV6    = 47702
	portVSwitchdProbeIn  = 46703
	portVSwitchdISPIn    = 47703
)

// VSwitchdRestart returns the
// ovs-vswitchd-restart scenario definition
// (MWAN-746).
//
// Callstack: cli > tests > [ovs-vswitchd-restart]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newOVSVSwitchdRestartAction (vswitchd_restart.go)
//
// What it does:
//  1. Installs the single-ISP static-BGP OVS
//     config on BlueField-2 and starts BIRD in
//     probe.
//  2. Restarts ovs-vswitchd.service over SSH,
//     polls br-mwan until mwan-daemon reinstalls
//     IPv4 NAT44 and IPv6 NPTv6 OpenFlow rules,
//     and waits for gateway health recovery.
//  3. Runs simultaneous IPv4 NAT44 and IPv6
//     NPTv6 UDP streams at MTU 1500 and 1600 and
//     verifies zero packet loss, >= 90% hardware
//     offload, and zero default route withdrawal.
//
// Example:
//
//	The returned Test has ID
//	"ovs-vswitchd-restart" and verifies OpenFlow
//	rule reinstallation after ovs-vswitchd
//	restarts.
func VSwitchdRestart() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: ovsVSwitchdRestartID,
		summary: "Restart ovs-vswitchd and verify mwan-daemon reinstalls br-mwan flows " +
			"with zero loss and hardware offload",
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
			portProbeV4:   portVSwitchdProbeV4,
			portISPV4:     portVSwitchdISPV4,
			portProbeV6:   portVSwitchdProbeV6,
			portISPV6:     portVSwitchdISPV6,
			portProbeV6In: portVSwitchdProbeIn,
			portISPV6In:   portVSwitchdISPIn,
		},
		action: newOVSVSwitchdRestartAction(defaultBGPFlowTiming()),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func newOVSVSwitchdRestartAction(
	timing bgpFlowTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		if err := gatewayClient.RestartOVS(ctx); err != nil {
			slog.Error("restart ovs-vswitchd failed", "err", err)

			return fmt.Errorf("restart ovs-vswitchd: %w", err)
		}

		if err := waitOpenFlowCondition(
			ctx,
			gatewayClient,
			"br-mwan IPv4 NAT44 and IPv6 NPTv6 flows reinstalled after ovs-vswitchd restart",
			timing,
			hasSpeedNetworkOpenFlowRules,
		); err != nil {
			return err
		}

		if err := gatewayClient.WaitHealthy(ctx); err != nil {
			slog.Error("wait healthy after ovs-vswitchd restart failed", "err", err)

			return fmt.Errorf("wait healthy after ovs-vswitchd restart: %w", err)
		}

		if err := host.WaitRoute(
			ctx,
			probeNamespace,
			netip.MustParsePrefix("0.0.0.0/0"),
		); err != nil {
			slog.Error("wait IPv4 default route after ovs-vswitchd restart failed", "err", err)

			return fmt.Errorf("wait IPv4 default route after ovs-vswitchd restart: %w", err)
		}

		if err := host.WaitRoute(ctx, probeNamespace, netip.MustParsePrefix("::/0")); err != nil {
			slog.Error("wait IPv6 default route after ovs-vswitchd restart failed", "err", err)

			return fmt.Errorf("wait IPv6 default route after ovs-vswitchd restart: %w", err)
		}

		return nil
	}
}

func hasSpeedNetworkOpenFlowRules(dump string) bool {
	return hasOpenFlowRule(dump, "table=0,", "nw_src=10.0.0.0/24") &&
		hasOpenFlowRule(dump, "table=0,", "nw_dst=203.0.113.10") &&
		hasOpenFlowRule(dump, "table=0,", "ipv6_src=fd00:10::/48") &&
		hasOpenFlowRule(dump, "table=0,", "ipv6_dst=2001:db8:10::/48") &&
		hasOpenFlowRule(dump, "table=21,", "203.0.113.10") &&
		hasOpenFlowRule(dump, "table=23,", "ct_state=+est+trk")
}
