package ovs

// OpenFlow all group scenario (MWAN-792) verifies that OVS groups with type
// "all" duplicate every matching IPv4 and IPv6 packet across every healthy
// bucket (isp-a on VLAN 101 and isp-b on VLAN 102) with intact return paths
// and >= 90% OVS-DOCA hardware offload at MTU 1500 and MTU 1600.
//
// Example:
//
//	Running ovs-group-all sends 5,000 IPv4 UDP packets and 5,000 IPv6 UDP
//	packets from probe across 20 flows each, verifies both isp-a and isp-b
//	receive all 5,000 IPv4 and all 5,000 IPv6 copies with zero header errors,
//	and checks >= 90% hardware offload at MTU 1500 and MTU 1600.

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

//go:embed configs/ovs_group_all_network.json
var ovsGroupAllNetworkJSON []byte

const (
	ovsGroupAllID = "ovs-group-all"

	groupAllFlowCount      = 20
	groupAllPacketsPerFlow = 250
	groupAllRatePPSPerFlow = 100
	groupAllPayloadBytes   = 256
	groupAllV4BaseSrcPort  = 44100
	groupAllV4BaseDstPort  = 45100
	groupAllV6BaseSrcPort  = 44200
	groupAllV6BaseDstPort  = 45200
	groupAllGroup1Token    = "group_id=1836515329,type=all"
	groupAllGroup2Token    = "group_id=1836515330,type=all"
	groupAllBucketCount    = 2
)

var (
	errGroupAllMissingGroups = errors.New("br-mwan missing expected OpenFlow type=all groups")
	errGroupAllEmpty         = errors.New("all-group traffic check sent or received zero packets")
	errGroupAllDelivery      = errors.New(
		"all-group traffic check observed send errors or header mismatches",
	)
	errGroupAllDuplication = errors.New(
		"all-group bucket did not receive every duplicated packet",
	)
	errGroupAllReplies = errors.New("all-group did not receive replies from both buckets")
)

// GroupAll returns the ovs-group-all P0
// scenario definition (MWAN-792).
//
// Callstack: cli > tests > [ovs-group-all]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - defaultOffloadCheck (streams.go)
//   - ovsGroupAllAction (group_all.go)
//
// What it does:
//  1. Installs a two-ISP OVS-DOCA config with
//     OpenFlow type=all group 1 for IPv4 and
//     type=all group 2 for IPv6 duplicating
//     packets to isp-a (VLAN 101) and isp-b
//     (VLAN 102).
//  2. Verifies both type=all groups exist on
//     br-mwan via ovs-ofctl dump-groups.
//  3. Sends 5,000 IPv4 and 5,000 IPv6 UDP
//     packets across 20 flows each and confirms
//     both ISPs receive 100% of flows and
//     packets with replies and >= 90% offload at
//     MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID "ovs-group-all" and
//	runs at MTU 1500 and MTU 1600.
func GroupAll() runner.Test {
	return runner.Test{
		ID: ovsGroupAllID,
		Summary: "Verify OpenFlow all group duplicates IPv4 and IPv6 packets to all " +
			"buckets across isp-a and isp-b with >= 90% offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsGroupAllNetworkJSON,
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
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   ovsGroupAllAction,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func ovsGroupAllAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := verifyGroupAllInstalled(ctx, gatewayClient); err != nil {
		return err
	}

	v4Report, err := host.RunWeightedLB(ctx, groupAllIPv4Spec())
	if err != nil {
		slog.Error("run IPv4 all-group traffic failed", "err", err)

		return fmt.Errorf("run IPv4 all-group traffic: %w", err)
	}

	if err := validateGroupAllReport("ipv4", groupAllFlowCount, v4Report); err != nil {
		return err
	}

	v6Report, err := host.RunWeightedLB(ctx, groupAllIPv6Spec())
	if err != nil {
		slog.Error("run IPv6 all-group traffic failed", "err", err)

		return fmt.Errorf("run IPv6 all-group traffic: %w", err)
	}

	return validateGroupAllReport("ipv6", groupAllFlowCount, v6Report)
}

func verifyGroupAllInstalled(ctx context.Context, gatewayClient runner.Gateway) error {
	groups, err := gatewayClient.DumpGroups(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow groups on br-mwan failed", "err", err)

		return fmt.Errorf("dump OpenFlow groups on %s: %w", ovsBridgeNameMWAN, err)
	}

	if !strings.Contains(groups, groupAllGroup1Token) ||
		!strings.Contains(groups, groupAllGroup2Token) {
		slog.Error(
			"missing expected OpenFlow type=all groups on br-mwan",
			"want_v4",
			groupAllGroup1Token,
			"want_v6",
			groupAllGroup2Token,
			"err",
			errGroupAllMissingGroups,
		)

		return fmt.Errorf(
			"%w: expected %q and %q",
			errGroupAllMissingGroups,
			groupAllGroup1Token,
			groupAllGroup2Token,
		)
	}

	slog.Info("verified OpenFlow type=all groups installed on br-mwan")

	return nil
}

func groupAllIPv4Spec() runner.WeightedLBSpec {
	return runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          netip.MustParseAddr("10.0.0.2"),
		DstIP:          netip.MustParseAddr("198.51.103.2"),
		BaseSrcPort:    groupAllV4BaseSrcPort,
		BaseDstPort:    groupAllV4BaseDstPort,
		FlowCount:      groupAllFlowCount,
		PacketsPerFlow: groupAllPacketsPerFlow,
		RatePPSPerFlow: groupAllRatePPSPerFlow,
		PayloadBytes:   groupAllPayloadBytes,
		SendTTL:        defaultSendTTL,
		ExpectedTTL:    routedExpectTTL,
		SendReply:      true,
		Targets: []runner.WeightedLBTarget{
			{
				Namespace:     ispANamespace,
				ExpectedSrcIP: netip.MustParseAddr("203.0.113.10"),
			},
			{
				Namespace:     ispBNamespace,
				ExpectedSrcIP: netip.MustParseAddr("198.51.101.10"),
			},
		},
	}
}

func groupAllIPv6Spec() runner.WeightedLBSpec {
	innerV6 := netip.MustParseAddr("fd00:10::2")
	innerPrefix := netip.MustParseAddr("fd00:10::")
	ispAPrefix := netip.MustParseAddr("2001:db8:10::")
	ispBPrefix := netip.MustParseAddr("2001:db8:11::")

	return runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          innerV6,
		DstIP:          netip.MustParseAddr("2001:db8:22::2"),
		BaseSrcPort:    groupAllV6BaseSrcPort,
		BaseDstPort:    groupAllV6BaseDstPort,
		FlowCount:      groupAllFlowCount,
		PacketsPerFlow: groupAllPacketsPerFlow,
		RatePPSPerFlow: groupAllRatePPSPerFlow,
		PayloadBytes:   groupAllPayloadBytes,
		SendTTL:        defaultSendTTL,
		ExpectedTTL:    routedExpectTTL,
		SendReply:      true,
		Targets: []runner.WeightedLBTarget{
			{
				Namespace:     ispANamespace,
				ExpectedSrcIP: translateNPTv648(innerV6, innerPrefix, ispAPrefix),
			},
			{
				Namespace:     ispBNamespace,
				ExpectedSrcIP: translateNPTv648(innerV6, innerPrefix, ispBPrefix),
			},
		},
	}
}

func validateGroupAllReport(
	family string,
	wantFlows int,
	report runner.WeightedLBReport,
) error {
	if err := validateGroupAllDelivery(family, report); err != nil {
		return err
	}

	return validateGroupAllBuckets(family, wantFlows, report)
}

func validateGroupAllDelivery(family string, report runner.WeightedLBReport) error {
	if report.TotalSent == 0 || report.TotalReceived == 0 {
		slog.Error(
			"all-group measured zero packets",
			"family",
			family,
			"sent",
			report.TotalSent,
			"received",
			report.TotalReceived,
			"err",
			errGroupAllEmpty,
		)

		return fmt.Errorf(
			"%w (%s): sent=%d received=%d",
			errGroupAllEmpty,
			family,
			report.TotalSent,
			report.TotalReceived,
		)
	}

	if report.SendErrors > 0 ||
		report.WrongSrc > 0 || report.WrongDst > 0 || report.WrongTTL > 0 {
		slog.Error(
			"all-group delivery check failed",
			"family",
			family,
			"send_errors",
			report.SendErrors,
			"wrong_src",
			report.WrongSrc,
			"wrong_dst",
			report.WrongDst,
			"wrong_ttl",
			report.WrongTTL,
			"err",
			errGroupAllDelivery,
		)

		return fmt.Errorf(
			"%w (%s): send_err=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d",
			errGroupAllDelivery,
			family,
			report.SendErrors,
			report.WrongSrc,
			report.WrongDst,
			report.WrongTTL,
		)
	}

	return nil
}

func validateGroupAllBuckets(
	family string,
	wantFlows int,
	report runner.WeightedLBReport,
) error {
	ispA, hasA := findWeightedLBTarget(report.Targets, ispANamespace)
	ispB, hasB := findWeightedLBTarget(report.Targets, ispBNamespace)
	if !hasA || !hasB {
		slog.Error("all-group target report missing", "family", family, "err", errWeightedLBTarget)

		return fmt.Errorf("%w (%s)", errWeightedLBTarget, family)
	}

	if ispA.Flows != wantFlows || ispB.Flows != wantFlows ||
		ispA.Packets != report.TotalSent || ispB.Packets != report.TotalSent {
		slog.Error(
			"all-group did not duplicate every packet to all buckets",
			"family",
			family,
			"sent",
			report.TotalSent,
			"isp_a_flows",
			ispA.Flows,
			"isp_a_pkts",
			ispA.Packets,
			"isp_b_flows",
			ispB.Flows,
			"isp_b_pkts",
			ispB.Packets,
			"err",
			errGroupAllDuplication,
		)

		return fmt.Errorf(
			"%w (%s): sent=%d isp-a=%d/%d flows=%d isp-b=%d/%d flows=%d",
			errGroupAllDuplication,
			family,
			report.TotalSent,
			ispA.Packets,
			report.TotalSent,
			ispA.Flows,
			ispB.Packets,
			report.TotalSent,
			ispB.Flows,
		)
	}

	wantReplies := report.TotalSent * groupAllBucketCount
	if report.RepliesReceived != wantReplies {
		slog.Error(
			"all-group reply count mismatch",
			"family",
			family,
			"replies",
			report.RepliesReceived,
			"want",
			wantReplies,
			"err",
			errGroupAllReplies,
		)

		return fmt.Errorf(
			"%w (%s): got=%d want=%d",
			errGroupAllReplies,
			family,
			report.RepliesReceived,
			wantReplies,
		)
	}

	slog.Info(
		"verified OpenFlow all group duplicated all packets to both ISPs",
		"family",
		family,
		"sent",
		report.TotalSent,
		"isp_a_packets",
		ispA.Packets,
		"isp_b_packets",
		ispB.Packets,
		"replies",
		report.RepliesReceived,
	)

	return nil
}
