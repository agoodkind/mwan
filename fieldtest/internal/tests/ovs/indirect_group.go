package ovs

// OpenFlow indirect group scenario (MWAN-793) verifies that single-bucket
// indirect groups (type "indirect") forward IPv4 NAT44 and IPv6 NPTv6
// traffic across isp-a (VLAN 101) and isp-b (VLAN 102) with zero packet loss
// and >= 90% OVS-DOCA hardware offload at MTU 1500 and MTU 1600.
//
// Example:
//
//	Running ovs-group-indirect confirms four type=indirect single-bucket
//	groups exist on br-mwan and sends eight dual-stack UDP streams across
//	both ISPs, checking zero loss and >= 90% hardware offload at MTU 1500
//	and MTU 1600.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ovs_group_indirect_network.json
var ovsGroupIndirectNetworkJSON []byte

const (
	ovsGroupIndirectID = "ovs-group-indirect"

	groupIndirectGroup1Token = "group_id=1836515329,type=indirect"
	groupIndirectGroup2Token = "group_id=1836515330,type=indirect"
	groupIndirectGroup3Token = "group_id=1836515331,type=indirect"
	groupIndirectGroup4Token = "group_id=1836515332,type=indirect"

	portIndirectISPAProbeV4   = 44301
	portIndirectISPAISPV4     = 45301
	portIndirectISPAProbeV6   = 44302
	portIndirectISPAISPV6     = 45302
	portIndirectISPAProbeV6In = 44303
	portIndirectISPAISPV6In   = 45303

	portIndirectISPBProbeV4   = 44311
	portIndirectISPBISPV4     = 45311
	portIndirectISPBProbeV6   = 44312
	portIndirectISPBISPV6     = 45312
	portIndirectISPBProbeV6In = 44313
	portIndirectISPBISPV6In   = 45313
)

var (
	errGroupIndirectMissing = errors.New(
		"br-mwan missing expected OpenFlow type=indirect group",
	)
	errGroupIndirectBucketCount = errors.New(
		"OpenFlow indirect group does not contain exactly one bucket",
	)
)

// GroupIndirect returns the ovs-group-indirect
// P0 scenario definition (MWAN-793).
//
// Callstack: cli > tests > [ovs-group-indirect]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - groupIndirectStreams (indirect_group.go)
//   - verifyGroupIndirectInstalled (indirect_group.go)
//   - defaultOffloadCheck (streams.go)
//
// What it does:
//  1. Installs a two-ISP OVS-DOCA config with
//     four OpenFlow type=indirect single-bucket
//     groups (IPv4 and IPv6 for isp-a and
//     isp-b).
//  2. Verifies all four type=indirect groups
//     exist on br-mwan with exactly one bucket
//     each.
//  3. Runs eight dual-stack UDP streams through
//     all four indirect groups and checks zero
//     packet loss, >= 90% hardware offload, and
//     zero BGP route withdrawal at MTU 1500 and
//     MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-group-indirect" and runs at MTU 1500 and
//	MTU 1600.
func GroupIndirect() runner.Test {
	return runner.Test{
		ID: ovsGroupIndirectID,
		Summary: "Verify OpenFlow indirect single-bucket groups forward dual-stack " +
			"IPv4 NAT44 and IPv6 NPTv6 traffic across isp-a and isp-b with >= 90% offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsGroupIndirectNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        multiISPPorts(),
		BIRDConfig:   dscpVLANSteeringBIRDConf,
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
		Streams:                  groupIndirectStreams(),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   verifyGroupIndirectAction,
		ActionBeforeTraffic:      true,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func groupIndirectStreams() []runner.Stream {
	ispAStreams := dualStackStreams(dualStackSpec{
		namePrefix:    "indirect-isp-a-",
		sendNS:        probeNamespace,
		recvNS:        ispANamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("203.0.113.10"),
		ispV4:         netip.MustParseAddr("198.51.100.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
		ispV6:         netip.MustParseAddr("2001:db8:20::2"),
		portProbeV4:   portIndirectISPAProbeV4,
		portISPV4:     portIndirectISPAISPV4,
		portProbeV6:   portIndirectISPAProbeV6,
		portISPV6:     portIndirectISPAISPV6,
		portProbeV6In: portIndirectISPAProbeV6In,
		portISPV6In:   portIndirectISPAISPV6In,
	})

	ispBStreams := dualStackStreams(dualStackSpec{
		namePrefix:    "indirect-isp-b-",
		sendNS:        probeNamespace,
		recvNS:        ispBNamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("198.51.101.10"),
		ispV4:         netip.MustParseAddr("198.51.102.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:11::"),
		ispV6:         netip.MustParseAddr("2001:db8:21::2"),
		portProbeV4:   portIndirectISPBProbeV4,
		portISPV4:     portIndirectISPBISPV4,
		portProbeV6:   portIndirectISPBProbeV6,
		portISPV6:     portIndirectISPBISPV6,
		portProbeV6In: portIndirectISPBProbeV6In,
		portISPV6In:   portIndirectISPBISPV6In,
	})

	return append(ispAStreams, ispBStreams...)
}

func verifyGroupIndirectAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	return verifyGroupIndirectInstalled(ctx, gatewayClient)
}

func verifyGroupIndirectInstalled(ctx context.Context, gatewayClient runner.Gateway) error {
	groups, err := gatewayClient.DumpGroups(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow groups on br-mwan failed", "err", err)

		return fmt.Errorf("dump OpenFlow groups on %s: %w", ovsBridgeNameMWAN, err)
	}

	wantTokens := []string{
		groupIndirectGroup1Token,
		groupIndirectGroup2Token,
		groupIndirectGroup3Token,
		groupIndirectGroup4Token,
	}

	lines := strings.Split(groups, "\n")

	for _, token := range wantTokens {
		matchedLine := ""

		for _, line := range lines {
			if strings.Contains(line, token) {
				matchedLine = line

				break
			}
		}

		if matchedLine == "" {
			slog.Error(
				"missing expected OpenFlow type=indirect group on br-mwan",
				"want",
				token,
				"err",
				errGroupIndirectMissing,
			)

			return fmt.Errorf("%w: %s", errGroupIndirectMissing, token)
		}

		if buckets := strings.Count(matchedLine, "bucket="); buckets != 1 {
			slog.Error(
				"OpenFlow indirect group has unexpected bucket count",
				"group",
				token,
				"buckets",
				buckets,
				"err",
				errGroupIndirectBucketCount,
			)

			return fmt.Errorf("%w: %s has %d buckets", errGroupIndirectBucketCount, token, buckets)
		}
	}

	slog.Info("verified four OpenFlow type=indirect single-bucket groups installed on br-mwan")

	return nil
}
