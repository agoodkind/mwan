package ovs

// Card alerts scenario (MWAN-713) verifies that real OVS connection tracking
// utilization triggers the conntrack-utilization alert in GetCardMetrics when
// tracked flows exceed the configured ovs.metrics.alerts threshold.
//
// Example:
//
//	Running card-alerts sets conntrack-limit to 10 and
//	conntrack-utilization-percent to 50, sends 20 distinct UDP tuples from
//	probe (10.0.0.2) to isp (198.51.100.2:42500) over 3 seconds, and requires
//	the "conntrack-utilization" alert in the post-traffic card metrics sample.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/card_alerts_network.json
var cardAlertsNetworkJSON []byte

const (
	cardAlertsID          = "card-alerts"
	cardAlertsAlertKey    = "conntrack-utilization"
	cardAlertsBaseSrcPort = 43000
	cardAlertsFlowCount   = 20
	cardAlertsRepeat      = 15
	cardAlertsInterval    = 200 * time.Millisecond
)

// CardAlerts returns the card-alerts scenario
// definition (MWAN-713).
//
// Callstack: cli > tests > [card-alerts]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - speedGatewayPorts (udp_both_ways.go)
//
// What it does:
//  1. Installs an OVS-DOCA config with
//     conntrack-limit 10 and
//     conntrack-utilization-percent 50.
//  2. Sends 20 distinct UDP 5-tuples from probe
//     to isp over 3 seconds.
//  3. Verifies GetCardMetrics reports active
//     alert "conntrack-utilization".
//
// Example:
//
//	The returned Test has ID "card-alerts" and
//	sets Offload.RequireAlerts to
//	["conntrack-utilization"].
func CardAlerts() runner.Test {
	return runner.Test{
		ID:          cardAlertsID,
		Summary:     "Verify OVS conntrack utilization triggers the conntrack-utilization alert in GetCardMetrics",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: cardAlertsNetworkJSON,
			ConfigTOML:  speedConfigTOML,
		},
		Ports:        speedGatewayPorts(),
		BIRDConfig:   speedBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               nil,
		Offload: &runner.OffloadCheck{
			RequireOffloadedFlows:   false,
			MinChipSharePercent:     0,
			MaxStuckDropFlows:       0,
			AllowAlerts:             nil,
			RequireAlerts:           []string{cardAlertsAlertKey},
			MinTable0RefreshDelta:   0,
			MaxTable0RefreshDelta:   nil,
			MaxChipInternalOOBDelta: nil,
			MaxHairpinOOBDelta:      nil,
		},
		Action:              cardAlertsAction,
		ActionBeforeTraffic: false,
		ActionCleanup:       nil,
		WatchAfterAction:    false,
	}
}

func cardAlertsAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	spec := runner.MultiTupleUDPSpec{
		SendNS:      probeNamespace,
		SrcIP:       netip.MustParseAddr("10.0.0.2"),
		Dst:         netip.MustParseAddrPort("198.51.100.2:42500"),
		BaseSrcPort: cardAlertsBaseSrcPort,
		FlowCount:   cardAlertsFlowCount,
		Repeat:      cardAlertsRepeat,
		Interval:    cardAlertsInterval,
	}

	if err := host.SendMultiTupleUDP(ctx, spec); err != nil {
		slog.Error("send multi-tuple UDP for card alerts failed", "err", err)

		return fmt.Errorf("send multi-tuple UDP: %w", err)
	}

	return nil
}
