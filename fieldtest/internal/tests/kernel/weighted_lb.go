package kernel

// Weighted load balancing and exclusion scenario
// (MWAN-844) verifies 3:1 weighted distribution
// across healthy ISPs and automatic exclusion of
// unready ISPs on the Linux kernel dataplane.
//
// Example:
//
//	Running kernel-weighted-lb-exclusion spreads
//	multi-tuple flows across isp-a (weight 3) and
//	isp-b (weight 1), then fails isp-a to confirm
//	100% exclusion onto isp-b.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/weighted_lb_network.json
var weightedLBNetworkJSON []byte

const (
	weightedLBID          = "kernel-weighted-lb-exclusion"
	weightedLBBasePort    = 6140
	weightedLBFlowCount   = 128
	weightedLBPktsPerFlow = 4
	weightedLBRatePerFlow = 200
	weightedLBPayload     = 256
	weightedLBBaseSrcPort = 51200
	weightedLBBaseDstPort = 52200
	weightedLBMinISPA     = 64
	weightedLBMinISPB     = 12
	portWLBProbeV4        = 51251
	portWLBISPV4          = 52251
	portWLBProbeV6        = 51252
	portWLBISPV6          = 52252
	portWLBProbeV6In      = 51253
	portWLBISPV6In        = 52253
)

var (
	errWeightedLBDistribution = errors.New("weighted LB flow distribution outside bounds")
	errWeightedLBExclusion    = errors.New("unhealthy ISP still received flows")
)

// WeightedLBExclusion returns the
// kernel-weighted-lb-exclusion scenario
// definition (MWAN-844).
//
// Callstack: cli > tests > [kernel-weighted-lb]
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
//  1. Installs a two-ISP kernel config with isp-a
//     weight 3 and isp-b weight 1 in tier 0.
//  2. Runs 128-flow weighted distribution checks,
//     fails isp-a to verify automatic exclusion
//     onto isp-b, and restores isp-a.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-weighted-lb-exclusion and checks both
//	weighted distribution and unhealthy exclusion.
func WeightedLBExclusion() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          weightedLBID,
		summary:     "Verify 3:1 weighted distribution across healthy ISPs and exclusion of unready ISPs",
		networkJSON: weightedLBNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "wlb-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portWLBProbeV4,
			portISPV4:     portWLBISPV4,
			portProbeV6:   portWLBProbeV6,
			portISPV6:     portWLBISPV6,
			portProbeV6In: portWLBProbeV6In,
			portISPV6In:   portWLBISPV6In,
		}),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			ispAV4Target,
			ispAV6Target,
			weightedLBBasePort,
		),
		action:              weightedLBExclusionAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreISPAHealthCleanup,
		watchAfterAction:    false,
	})
}

func weightedLBSpec() runner.WeightedLBSpec {
	return runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          netip.MustParseAddr(probeV4Addr),
		DstIP:          netip.MustParseAddr(sharedV4Target),
		BaseSrcPort:    weightedLBBaseSrcPort,
		BaseDstPort:    weightedLBBaseDstPort,
		FlowCount:      weightedLBFlowCount,
		PacketsPerFlow: weightedLBPktsPerFlow,
		RatePPSPerFlow: weightedLBRatePerFlow,
		PayloadBytes:   weightedLBPayload,
		SendTTL:        defaultSendTTL,
		ExpectedTTL:    routedExpectTTL,
		SendReply:      true,
		Targets: []runner.WeightedLBTarget{
			{
				Namespace:     ispANamespace,
				ExpectedSrcIP: netip.MustParseAddr(ispAV4NATAddr),
			},
			{
				Namespace:     ispBNamespace,
				ExpectedSrcIP: netip.MustParseAddr(ispBV4NATAddr),
			},
		},
	}
}

func weightedLBExclusionAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	lbSpec := weightedLBSpec()

	rep, err := host.RunWeightedLB(ctx, lbSpec)
	if err != nil {
		slog.Error("healthy weighted LB run failed", "err", err)

		return fmt.Errorf("healthy weighted LB run: %w", err)
	}

	flowsA, flowsB := targetFlowCounts(rep.Targets)
	if rep.Lost > 0 || flowsA < weightedLBMinISPA ||
		flowsB < weightedLBMinISPB || flowsA <= flowsB {
		slog.Error(
			"weighted LB distribution check failed",
			"flows_a",
			flowsA,
			"flows_b",
			flowsB,
			"lost",
			rep.Lost,
			"err",
			errWeightedLBDistribution,
		)

		return fmt.Errorf(
			"%w: isp-a=%d isp-b=%d lost=%d",
			errWeightedLBDistribution,
			flowsA,
			flowsB,
			rep.Lost,
		)
	}

	if err := setISPAHealth(ctx, host, false); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, false, false); err != nil {
		return err
	}

	if err := sleepWithContext(ctx, reconcileSettle); err != nil {
		return err
	}

	degradedRep, err := host.RunWeightedLB(ctx, lbSpec)
	if err != nil {
		slog.Error("degraded weighted LB run failed", "err", err)

		return fmt.Errorf("degraded weighted LB run: %w", err)
	}

	degradedA, degradedB := targetFlowCounts(degradedRep.Targets)
	if degradedRep.Lost > 0 || degradedA != 0 || degradedB == 0 {
		slog.Error(
			"unhealthy ISP exclusion check failed",
			"flows_a",
			degradedA,
			"flows_b",
			degradedB,
			"lost",
			degradedRep.Lost,
			"err",
			errWeightedLBExclusion,
		)

		return fmt.Errorf(
			"%w: isp-a=%d isp-b=%d lost=%d",
			errWeightedLBExclusion,
			degradedA,
			degradedB,
			degradedRep.Lost,
		)
	}

	if err := setISPAHealth(ctx, host, true); err != nil {
		return err
	}

	if err := waitProviderFamilyHealth(ctx, gatewayClient, true, true); err != nil {
		return err
	}

	return sleepWithContext(ctx, reconcileSettle)
}

func targetFlowCounts(targets []runner.WeightedLBTargetReport) (int, int) {
	var flowsA, flowsB int

	for _, target := range targets {
		switch target.Namespace {
		case ispANamespace:
			flowsA = target.Flows
		case ispBNamespace:
			flowsB = target.Flows
		}
	}

	return flowsA, flowsB
}
