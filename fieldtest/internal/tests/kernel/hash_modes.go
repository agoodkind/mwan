package kernel

// Steering hash modes scenario (MWAN-852) verifies
// steering-group/hash-mode values random, source,
// and source-destination across equal-weight ISPs.
//
// Example:
//
//	Running kernel-hash-modes reloads each hash-mode
//	value, verifies multi-flow delivery with zero
//	loss, and measures uncapped throughput.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/hash_mode_source_network.json
var hashModeSourceNetworkJSON []byte

//go:embed configs/hash_mode_src_dst_network.json
var hashModeSrcDstNetworkJSON []byte

const (
	hashModesID          = "kernel-hash-modes"
	hashModesBasePort    = 6300
	hashModeFlowCount    = 64
	hashModePktsPerFlow  = 4
	hashModeRatePerFlow  = 200
	hashModePayload      = 256
	hashModeBaseSrcPort  = 51850
	hashModeBaseDstPort  = 52850
	portHashModeProbeV4  = 51891
	portHashModeISPV4    = 52891
	portHashModeProbeV6  = 51892
	portHashModeISPV6    = 52892
	portHashModeProbe6In = 51893
	portHashModeISP6In   = 52893
)

var (
	errHashModeLoss    = errors.New("hash-mode flow run had loss")
	errHashModeNoSplit = errors.New("random hash-mode did not distribute across both ISPs")
	errHashModeSticky  = errors.New("source hash-mode split single-source flows across ISPs")
)

// HashModes returns the kernel-hash-modes scenario
// definition (MWAN-852).
//
// Callstack: cli > tests > [kernel-hash-modes]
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
//  1. Starts with hash-mode random and verifies
//     flows distribute across isp-a and isp-b.
//  2. Reloads to hash-mode source and verifies a
//     single source IP pins consistently to one
//     ISP, then reloads to source-destination and
//     verifies lossless delivery.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID kernel-hash-modes and
//	tests random, source, and source-destination.
func HashModes() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          hashModesID,
		summary:     "Verify steering-group/hash-mode values random, source, and source-destination",
		networkJSON: weightedLBNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       multiISPPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "hash-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portHashModeProbeV4,
			portISPV4:     portHashModeISPV4,
			portProbeV6:   portHashModeProbeV6,
			portISPV6:     portHashModeISPV6,
			portProbeV6In: portHashModeProbe6In,
			portISPV6In:   portHashModeISP6In,
		}),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			ispAV4Target,
			ispAV6Target,
			hashModesBasePort,
		),
		action:              hashModesAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreHashModesCleanup,
		watchAfterAction:    false,
	})
}

func hashModeLBSpec() runner.WeightedLBSpec {
	return runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          netip.MustParseAddr(probeV4Addr),
		DstIP:          netip.MustParseAddr(sharedV4Target),
		BaseSrcPort:    hashModeBaseSrcPort,
		BaseDstPort:    hashModeBaseDstPort,
		FlowCount:      hashModeFlowCount,
		PacketsPerFlow: hashModePktsPerFlow,
		RatePPSPerFlow: hashModeRatePerFlow,
		PayloadBytes:   hashModePayload,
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

func reloadHashMode(
	ctx context.Context,
	gatewayClient runner.Gateway,
	networkJSON []byte,
	mode string,
) error {
	cfg := runner.GatewayConfig{
		NetworkJSON: networkJSON,
		ConfigTOML:  baseConfigTOML,
	}
	if err := gatewayClient.ReloadDaemon(ctx, &cfg); err != nil {
		slog.Error("reload hash-mode config failed", "mode", mode, "err", err)

		return fmt.Errorf("reload hash-mode %s: %w", mode, err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after hash-mode reload failed", "mode", mode, "err", err)

		return fmt.Errorf("wait healthy after hash-mode %s: %w", mode, err)
	}

	return sleepWithContext(ctx, reconcileSettle)
}

func verifyRandomHashMode(ctx context.Context, host runner.Host, spec runner.WeightedLBSpec) error {
	rep, err := host.RunWeightedLB(ctx, spec)
	if err != nil {
		slog.Error("random hash-mode run failed", "err", err)

		return fmt.Errorf("random hash-mode run: %w", err)
	}

	randA, randB := targetFlowCounts(rep.Targets)
	if rep.Lost > 0 || randA == 0 || randB == 0 {
		slog.Error(
			"random hash-mode distribution failed",
			"a",
			randA,
			"b",
			randB,
			"err",
			errHashModeNoSplit,
		)

		return fmt.Errorf(
			"%w: isp-a=%d isp-b=%d lost=%d",
			errHashModeNoSplit,
			randA,
			randB,
			rep.Lost,
		)
	}

	return nil
}

func verifySourceHashMode(ctx context.Context, host runner.Host, spec runner.WeightedLBSpec) error {
	rep, err := host.RunWeightedLB(ctx, spec)
	if err != nil {
		slog.Error("source hash-mode run failed", "err", err)

		return fmt.Errorf("source hash-mode run: %w", err)
	}

	srcA, srcB := targetFlowCounts(rep.Targets)
	if rep.Lost > 0 || (srcA > 0 && srcB > 0) {
		slog.Error(
			"source hash-mode stickiness failed",
			"a",
			srcA,
			"b",
			srcB,
			"err",
			errHashModeSticky,
		)

		return fmt.Errorf("%w: isp-a=%d isp-b=%d lost=%d", errHashModeSticky, srcA, srcB, rep.Lost)
	}

	return nil
}

func hashModesAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	spec := hashModeLBSpec()
	if err := verifyRandomHashMode(ctx, host, spec); err != nil {
		return err
	}

	if err := reloadHashMode(ctx, gatewayClient, hashModeSourceNetworkJSON, "source"); err != nil {
		return err
	}

	if err := verifySourceHashMode(ctx, host, spec); err != nil {
		return err
	}

	if err := reloadHashMode(
		ctx,
		gatewayClient,
		hashModeSrcDstNetworkJSON,
		"source-destination",
	); err != nil {
		return err
	}

	sdRep, err := host.RunWeightedLB(ctx, spec)
	if err != nil {
		slog.Error("source-destination hash-mode run failed", "err", err)

		return fmt.Errorf("source-destination hash-mode run: %w", err)
	}

	if sdRep.Lost > 0 || sdRep.TotalReceived == 0 {
		slog.Error(
			"source-destination hash-mode lost packets",
			"lost",
			sdRep.Lost,
			"err",
			errHashModeLoss,
		)

		return fmt.Errorf(
			"%w: lost=%d received=%d",
			errHashModeLoss,
			sdRep.Lost,
			sdRep.TotalReceived,
		)
	}

	return nil
}

func restoreHashModesCleanup(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	return reloadHashMode(ctx, gatewayClient, weightedLBNetworkJSON, "random-restore")
}
