package ovs

// Multi-ISP weighted load-balancing scenario (MWAN-768) verifies that an OVS
// select group configured with 2:1 weights (isp-a weight 2, isp-b weight 1)
// spreads outbound IPv4 NAT44 flows across both healthy ISPs proportionally,
// with zero packet loss and >= 90% OVS-DOCA hardware offload at MTU 1500 and
// 1600.
//
// Example:
//
//	Running multi-isp-weighted-lb sends 30 distinct UDP 5-tuples from probe
//	to 198.51.103.2 and checks that isp-a receives 45%..85% of flows and
//	packets while isp-b receives at least 15%.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/multi_isp_weighted_lb_network.json
var multiISPWeightedLBNetworkJSON []byte

const (
	multiISPWeightedLBID      = "multi-isp-weighted-lb"
	weightedLBBaseSrcPort     = 44000
	weightedLBBaseDstPort     = 45000
	weightedLBFlowCount       = 30
	weightedLBPacketsPerFlow  = 200
	weightedLBRatePPSPerFlow  = 50
	weightedLBPayloadBytes    = 256
	weightedLBMinISPASharePct = 45.0
	weightedLBMaxISPASharePct = 85.0
	weightedLBMinISPBSharePct = 15.0
	weightedLBPercentScale    = 100.0
)

var (
	errWeightedLBEmpty      = errors.New("weighted LB sent or received zero packets")
	errWeightedLBDelivery   = errors.New("weighted LB had packet loss or header mismatch")
	errWeightedLBNoReplies  = errors.New("weighted LB received zero reply packets")
	errWeightedLBTarget     = errors.New("weighted LB missing expected ISP target report")
	errWeightedLBSkewedDist = errors.New("weighted LB distribution outside 2:1 weight bounds")
)

// MultiISPWeightedLB returns the
// multi-isp-weighted-lb scenario definition
// (MWAN-768).
//
// Callstack: cli > tests > [multi-isp-weighted-lb]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp_common.go)
//   - defaultOffloadCheck (streams.go)
//
// What it does:
//  1. Installs a two-ISP OVS-DOCA config with
//     select group 1 weighted 2:1 across isp-a
//     and isp-b.
//  2. Sends 30 distinct UDP 5-tuples with reply
//     echoes and checks 2:1 flow/packet share,
//     zero packet loss, and >= 90% offload at
//     MTU 1500 and 1600.
//
// Example:
//
//	The returned Test has ID
//	"multi-isp-weighted-lb" and validates 2:1
//	weighted load balancing over OVS-DOCA.
func MultiISPWeightedLB() runner.Test {
	return runner.Test{
		ID:          multiISPWeightedLBID,
		Summary:     "Distribute 30 UDP 5-tuples 2:1 across isp-a and isp-b via OVS select group with >= 90% offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPWeightedLBNetworkJSON,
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
		Action:                   multiISPWeightedLBAction,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func multiISPWeightedLBAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	spec := runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          netip.MustParseAddr("10.0.0.2"),
		DstIP:          netip.MustParseAddr("198.51.103.2"),
		BaseSrcPort:    weightedLBBaseSrcPort,
		BaseDstPort:    weightedLBBaseDstPort,
		FlowCount:      weightedLBFlowCount,
		PacketsPerFlow: weightedLBPacketsPerFlow,
		RatePPSPerFlow: weightedLBRatePPSPerFlow,
		PayloadBytes:   weightedLBPayloadBytes,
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

	report, err := host.RunWeightedLB(ctx, spec)
	if err != nil {
		slog.Error("run weighted LB traffic failed", "err", err)

		return fmt.Errorf("run weighted LB traffic: %w", err)
	}

	return ValidateWeightedLBReport(report)
}

// ValidateWeightedLBReport verifies zero packet
// loss, reply delivery, and 2:1 flow and packet
// distribution bounds across isp-a and isp-b.
//
// Callstack: cli > runner > tests > [multi-isp-weighted-lb]
//
// Called by:
//
//	multiISPWeightedLBAction (multi_isp_weighted_lb.go)
//
// What it does:
//  1. Rejects zero sent/received packets, lost
//     packets, header mismatches, or zero reply
//     packets.
//  2. Requires both isp-a and isp-b to receive
//     flows and packets, with isp-a in 45%..85%
//     and isp-b >= 15%.
//
// Example:
//
//	20 flows on isp-a (66.7%) and 10 flows on
//	isp-b (33.3%) with zero loss returns nil.
func ValidateWeightedLBReport(report runner.WeightedLBReport) error {
	if report.TotalSent == 0 || report.TotalReceived == 0 {
		slog.Error(
			"weighted LB measured zero traffic",
			"sent",
			report.TotalSent,
			"received",
			report.TotalReceived,
			"err",
			errWeightedLBEmpty,
		)

		return fmt.Errorf(
			"%w: sent=%d received=%d",
			errWeightedLBEmpty,
			report.TotalSent,
			report.TotalReceived,
		)
	}

	if report.SendErrors > 0 || report.Lost > 0 ||
		report.WrongSrc > 0 || report.WrongDst > 0 || report.WrongTTL > 0 {
		slog.Error(
			"weighted LB delivery check failed",
			"send_errors",
			report.SendErrors,
			"lost",
			report.Lost,
			"wrong_src",
			report.WrongSrc,
			"wrong_dst",
			report.WrongDst,
			"wrong_ttl",
			report.WrongTTL,
			"err",
			errWeightedLBDelivery,
		)

		return fmt.Errorf(
			"%w: send_err=%d lost=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d",
			errWeightedLBDelivery,
			report.SendErrors,
			report.Lost,
			report.WrongSrc,
			report.WrongDst,
			report.WrongTTL,
		)
	}

	if report.RepliesReceived == 0 {
		slog.Error("weighted LB received zero reply packets", "err", errWeightedLBNoReplies)

		return errWeightedLBNoReplies
	}

	ispA, hasA := findWeightedLBTarget(report.Targets, ispANamespace)
	ispB, hasB := findWeightedLBTarget(report.Targets, ispBNamespace)
	if !hasA || !hasB {
		slog.Error("weighted LB target report missing", "err", errWeightedLBTarget)

		return errWeightedLBTarget
	}

	return validateWeightedLBShare(ispA, ispB, report.TotalReceived)
}

func validateWeightedLBShare(
	ispA runner.WeightedLBTargetReport,
	ispB runner.WeightedLBTargetReport,
	totalReceived uint64,
) error {
	totalFlows := ispA.Flows + ispB.Flows
	if ispA.Flows == 0 || ispB.Flows == 0 || totalFlows == 0 {
		slog.Error(
			"weighted LB did not spread flows across both ISPs",
			"isp_a_flows",
			ispA.Flows,
			"isp_b_flows",
			ispB.Flows,
			"err",
			errWeightedLBSkewedDist,
		)

		return fmt.Errorf(
			"%w: isp-a flows=%d isp-b flows=%d",
			errWeightedLBSkewedDist,
			ispA.Flows,
			ispB.Flows,
		)
	}

	ispAFlowPct := (float64(ispA.Flows) * weightedLBPercentScale) / float64(totalFlows)
	ispBFlowPct := (float64(ispB.Flows) * weightedLBPercentScale) / float64(totalFlows)
	ispAPktPct := (float64(ispA.Packets) * weightedLBPercentScale) / float64(totalReceived)
	ispBPktPct := (float64(ispB.Packets) * weightedLBPercentScale) / float64(totalReceived)

	if ispAFlowPct < weightedLBMinISPASharePct || ispAFlowPct > weightedLBMaxISPASharePct ||
		ispBFlowPct < weightedLBMinISPBSharePct ||
		ispAPktPct < weightedLBMinISPASharePct || ispAPktPct > weightedLBMaxISPASharePct ||
		ispBPktPct < weightedLBMinISPBSharePct {
		slog.Error(
			"weighted LB share outside 2:1 bounds",
			"isp_a_flow_pct",
			ispAFlowPct,
			"isp_b_flow_pct",
			ispBFlowPct,
			"isp_a_pkt_pct",
			ispAPktPct,
			"isp_b_pkt_pct",
			ispBPktPct,
			"err",
			errWeightedLBSkewedDist,
		)

		return fmt.Errorf(
			"%w: flows isp-a=%.1f%% isp-b=%.1f%%, packets isp-a=%.1f%% isp-b=%.1f%%",
			errWeightedLBSkewedDist,
			ispAFlowPct,
			ispBFlowPct,
			ispAPktPct,
			ispBPktPct,
		)
	}

	return nil
}

func findWeightedLBTarget(
	targets []runner.WeightedLBTargetReport,
	namespace string,
) (runner.WeightedLBTargetReport, bool) {
	for _, target := range targets {
		if target.Namespace == namespace {
			return target, true
		}
	}

	return runner.WeightedLBTargetReport{
		Namespace: "",
		Flows:     0,
		Packets:   0,
		WrongSrc:  0,
		WrongDst:  0,
		WrongTTL:  0,
	}, false
}
