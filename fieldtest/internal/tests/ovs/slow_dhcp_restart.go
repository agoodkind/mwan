package ovs

// Slow-DHCP restart scenario (MWAN-713) verifies zero packet loss across an
// mwan-daemon restart when the ISP DHCPv4 responder delays replies beyond
// ovs.startup-timeout-millis.
//
// Example:
//
//	Running slow-dhcp-restart starts a DHCPv4 responder in isp on nic1 offering
//	203.0.113.10/24, raises the reply delay to 5s (exceeding the 3000ms
//	startup-timeout-millis), restarts mwan-daemon, and verifies zero lost
//	packets across dual-stack UDP streams.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/slow_dhcp_restart_network.json
var slowDHCPRestartNetworkJSON []byte

//go:embed configs/slow_dhcp_restart_config.toml
var slowDHCPRestartConfigTOML []byte

const (
	slowDHCPRestartID     = "slow-dhcp-restart"
	slowDHCPLeaseDuration = 5 * time.Minute
	slowDHCPReplyDelay    = 5 * time.Second
	slowDHCPPrefixLen     = 24
	portSlowDHCPProbeV4   = 41901
	portSlowDHCPISPV4     = 42901
	portSlowDHCPProbeV6   = 41902
	portSlowDHCPISPV6     = 42902
	portSlowDHCPProbeV6In = 41903
	portSlowDHCPISPV6In   = 42903
)

// SlowDHCPRestart returns the slow-dhcp-restart
// scenario definition (MWAN-713).
//
// Callstack: cli > tests > [slow-dhcp-restart]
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
//  1. Starts a pure-Go DHCPv4 responder in isp
//     on nic1 offering 203.0.113.10/24.
//  2. Installs OVS rules with startup-timeout-millis
//     set to 3000 and ${dhcpv4:isp} NAT bindings.
//  3. Sets the DHCPv4 reply delay to 5s, restarts
//     mwan-daemon, and waits for health recovery
//     while dual-stack UDP streams verify zero
//     packet loss.
//
// Example:
//
//	The returned Test has ID "slow-dhcp-restart"
//	and verifies restart continuity at MTU 1500
//	and 1600.
func SlowDHCPRestart() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          slowDHCPRestartID,
		summary:     "Restart mwan-daemon without packet loss when DHCPv4 replies exceed ovs.startup-timeout-millis",
		networkJSON: slowDHCPRestartNetworkJSON,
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
			portProbeV4:   portSlowDHCPProbeV4,
			portISPV4:     portSlowDHCPISPV4,
			portProbeV6:   portSlowDHCPProbeV6,
			portISPV6:     portSlowDHCPISPV6,
			portProbeV6In: portSlowDHCPProbeV6In,
			portISPV6In:   portSlowDHCPISPV6In,
		},
		action: slowDHCPRestartAction,
	})
	testCase.DHCPv4Server = &runner.DHCPv4ServerSpec{
		Namespace:     ispNamespace,
		Link:          linkISPNIC,
		ServerIP:      netip.MustParseAddr("203.0.113.1"),
		ClientIP:      netip.MustParseAddr("203.0.113.10"),
		PrefixLen:     slowDHCPPrefixLen,
		RouterIP:      netip.MustParseAddr("203.0.113.1"),
		LeaseDuration: slowDHCPLeaseDuration,
		InitialDelay:  0,
	}

	return testCase
}

func slowDHCPRestartAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	host.SetDHCPv4Delay(slowDHCPReplyDelay)
	defer host.SetDHCPv4Delay(0)

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restart mwan-daemon failed", "err", err)

		return fmt.Errorf("restart mwan-daemon: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after slow-DHCP restart failed", "err", err)

		return fmt.Errorf("wait healthy after slow-DHCP restart: %w", err)
	}

	return nil
}
