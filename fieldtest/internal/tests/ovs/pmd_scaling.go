package ovs

// OVS-DOCA Poll Mode Driver (PMD) core scaling benchmark (MWAN-778) sweeps 1,
// 2, 3, and 4 PMD cores on the 8-core Arm Cortex-A72 BlueField-2 card
// (0x80, 0xc0, 0xe0, and 0xf0 with matching DPDK RX queues n_rxq=1..4). For
// each core count it measures TCP connection churn, bounded bidirectional IPv4
// UDP throughput, bounded multi-stream reverse IPv4 UDP CPU fallback
// throughput, control-plane gRPC p99 latency and WAN provider health under
// load, BGP route stability, and per-core CPU headroom, then restores the
// original pmd-cpu-mask and n_rxq=1 on exit.
//
// Example:
//
//	Running pmd-core-scaling records the existing pmd-cpu-mask, tests 1..4
//	PMD cores with 1,024 TCP churn connections, 15-second bidirectional UDP
//	iperf3, and 15-second 4-stream reverse UDP fallback iperf3 per core
//	count, logs per-core-count comparison metrics, and restores the
//	original baseline mask before steady-state dual-stack streams.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	pmdCoreScalingID       = "pmd-core-scaling"
	ovsKeyPMDCPUMask       = "pmd-cpu-mask"
	pmdBaselineRXQ         = 1
	pmdCoresOne            = 1
	pmdCoresTwo            = 2
	pmdCoresThree          = 3
	pmdCoresFour           = 4
	pmdRestoreTimeout      = 30 * time.Second
	pmdConvergeTimeout     = 15 * time.Second
	pmdPollInterval        = 500 * time.Millisecond
	pmdConvergeMaxPolls    = 30
	pmdProbeInterval       = 500 * time.Millisecond
	pmdChurnConnections    = 1024
	pmdChurnConcurrency    = 32
	pmdChurnMinUniquePorts = 32
	pmdChurnDialTimeout    = 5 * time.Second
	pmdChurnPayloadBytes   = 32
	pmdChurnDstPort        = 48200
	pmdUDPDuration         = 15 * time.Second
	pmdUDPPort             = 5202
	pmdFallbackUDPPort     = 5203
	pmdFallbackUDPStreams  = 4
	portPMDProbeV4         = 46801
	portPMDISPV4           = 47801
	portPMDProbeV6         = 46802
	portPMDISPV6           = 47802
	portPMDProbeIn         = 46803
	portPMDISPIn           = 47803
	p99Numerator           = 99
	p99Denominator         = 100
)

var (
	errPMDCardResourcesMissing = errors.New("card metrics did not report card_resources")
	errPMDUDPNoTraffic         = errors.New("PMD scaling UDP throughput phase recorded zero Mbps")
	errPMDFallbackUDPNoTraffic = errors.New(
		"PMD scaling reverse UDP fallback phase recorded zero Mbps",
	)
)

type pmdCoreConfig struct {
	cores int
	mask  string
	rxq   int
}

type pmdCoreMetrics struct {
	cores                int
	mask                 string
	rxq                  int
	churnCPS             float64
	udpMbps              float64
	udpPPS               float64
	fallbackMbps         float64
	fallbackPPS          float64
	fallbackChipSharePct uint32
	fallbackSWPPS        uint64
	fallbackPMDProcPct   float64
	pmdCoreCount         int
	pmdProcessingPct     float64
	nonPMDCPUAvgPct      float64
	realWorkCPUPct       float64
	grpcP99Ms            float64
	routeOK              bool
}

type pmdScalingTiming struct {
	convergeTimeout time.Duration
	pollInterval    time.Duration
	probeInterval   time.Duration
	maxPolls        int
	after           func(ctx context.Context, dur time.Duration) error
	now             func() time.Time
}

type controlPlaneProbeResult struct {
	latencies []time.Duration
	latest    runner.CardMetricsSample
	hasSample bool
	err       error
}

func defaultPMDScalingTiming() pmdScalingTiming {
	return pmdScalingTiming{
		convergeTimeout: pmdConvergeTimeout,
		pollInterval:    pmdPollInterval,
		probeInterval:   pmdProbeInterval,
		maxPolls:        pmdConvergeMaxPolls,
		after:           sleepWithContext,
		now:             time.Now,
	}
}

func pmdCoreConfigs() []pmdCoreConfig {
	return []pmdCoreConfig{
		{cores: pmdCoresOne, mask: "0x80", rxq: pmdCoresOne},
		{cores: pmdCoresTwo, mask: "0xc0", rxq: pmdCoresTwo},
		{cores: pmdCoresThree, mask: "0xe0", rxq: pmdCoresThree},
		{cores: pmdCoresFour, mask: "0xf0", rxq: pmdCoresFour},
	}
}

// PMDCoreScaling returns the pmd-core-scaling
// benchmark scenario definition (MWAN-778).
//
// Callstack: cli > tests > [pmd-core-scaling]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newPMDCoreScalingAction (pmd_scaling.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA NAT44 and
//     NPTv6 speed config on BlueField-2 and
//     starts BIRD in probe.
//  2. Sweeps 1, 2, 3, and 4 OVS-DOCA PMD cores
//     (0x80, 0xc0, 0xe0, 0xf0 with n_rxq 1..4),
//     measuring TCP churn, bidirectional IPv4 UDP
//     throughput, multi-stream reverse IPv4 UDP
//     CPU fallback throughput, control-plane gRPC
//     latency, WAN provider health, CPU headroom,
//     and BGP route stability, and restores the
//     baseline mask in defer.
//  3. Runs steady-state dual-stack UDP streams at
//     MTU 1500 and 1600 to verify clean baseline
//     recovery and >= 90% hardware offload.
//
// Example:
//
//	The returned Test has ID "pmd-core-scaling"
//	and evaluates 1..4 PMD cores across MTU 1500
//	and 1600 with zero BGP route withdrawal.
func PMDCoreScaling() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: pmdCoreScalingID,
		summary: "Benchmark 1, 2, 3, and 4 OVS-DOCA PMD cores for control-plane stability, " +
			"TCP connection churn, UDP throughput, software fallback scaling, " +
			"and non-PMD CPU headroom",
		networkJSON: speedNetworkJSON,
		configTOML:  speedConfigTOML,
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
			portProbeV4:   portPMDProbeV4,
			portISPV4:     portPMDISPV4,
			portProbeV6:   portPMDProbeV6,
			portISPV6:     portPMDISPV6,
			portProbeV6In: portPMDProbeIn,
			portISPV6In:   portPMDISPIn,
		},
		action: newPMDCoreScalingAction(defaultPMDScalingTiming()),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func newPMDCoreScalingAction(
	timing pmdScalingTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		origMask, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyPMDCPUMask)
		if err != nil {
			slog.Error("read original pmd-cpu-mask failed", "err", err)

			return fmt.Errorf("read original pmd-cpu-mask: %w", err)
		}

		defer restorePMDBaseline(ctx, host, gatewayClient, origMask)

		for _, cfg := range pmdCoreConfigs() {
			metrics, err := runPMDCorePoint(ctx, cfg, host, gatewayClient, timing)
			if err != nil {
				return err
			}

			logPMDCoreMetrics(metrics)
		}

		return nil
	}
}

func logPMDCoreMetrics(metrics pmdCoreMetrics) {
	slog.Info(
		"pmd core scaling sample",
		"cores",
		metrics.cores,
		"mask",
		metrics.mask,
		"rxq",
		metrics.rxq,
		"churn_cps",
		metrics.churnCPS,
		"udp_mbps",
		metrics.udpMbps,
		"udp_pps",
		metrics.udpPPS,
		"fallback_mbps",
		metrics.fallbackMbps,
		"fallback_pps",
		metrics.fallbackPPS,
		"fallback_chip_share_pct",
		metrics.fallbackChipSharePct,
		"fallback_sw_pps",
		metrics.fallbackSWPPS,
		"fallback_pmd_processing_pct",
		metrics.fallbackPMDProcPct,
		"pmd_core_count",
		metrics.pmdCoreCount,
		"pmd_processing_pct",
		metrics.pmdProcessingPct,
		"non_pmd_cpu_avg_pct",
		metrics.nonPMDCPUAvgPct,
		"real_work_cpu_pct",
		metrics.realWorkCPUPct,
		"grpc_p99_ms",
		metrics.grpcP99Ms,
		"route_ok",
		metrics.routeOK,
	)
}

func restorePMDBaseline(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	origMask string,
) {
	slog.Info("restoring PMD baseline", "orig_mask", origMask, "rxq", pmdBaselineRXQ)

	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pmdRestoreTimeout)
	defer cancel()

	if err := gatewayClient.SetPMDCores(restoreCtx, origMask, pmdBaselineRXQ); err != nil {
		slog.Error(
			"restore original pmd-cpu-mask failed",
			"orig_mask",
			origMask,
			"rxq",
			pmdBaselineRXQ,
			"err",
			err,
		)

		return
	}

	if err := gatewayClient.RestartOVS(restoreCtx); err != nil {
		slog.Error("restart ovs-vswitchd during PMD baseline restore failed", "err", err)

		return
	}

	if err := gatewayClient.WaitHealthy(restoreCtx); err != nil {
		slog.Error("wait healthy during PMD baseline restore failed", "err", err)

		return
	}

	if err := waitPMDRoutes(restoreCtx, host, pmdBaselineRXQ); err != nil {
		slog.Error("wait routes during PMD baseline restore failed", "err", err)

		return
	}

	slog.Info("restored PMD baseline", "orig_mask", origMask, "rxq", pmdBaselineRXQ)
}

func runPMDCorePoint(
	ctx context.Context,
	cfg pmdCoreConfig,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) (pmdCoreMetrics, error) {
	slog.Info("starting PMD core point", "cores", cfg.cores, "mask", cfg.mask, "rxq", cfg.rxq)

	if err := applyAndConvergePMDCores(ctx, cfg, host, gatewayClient, timing); err != nil {
		return pmdCoreMetrics{}, err
	}

	slog.Info("PMD core count converged", "cores", cfg.cores, "mask", cfg.mask)

	churnCPS, err := runPMDChurnPhase(ctx, cfg, host, timing)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	bidirRes, err := runPMDThroughputWithProbes(
		ctx,
		"UDP throughput",
		pmdUDPThroughputSpec(),
		host,
		gatewayClient,
		timing,
	)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	fallbackRes, err := runPMDThroughputWithProbes(
		ctx,
		"reverse UDP fallback",
		pmdFallbackUDPThroughputSpec(),
		host,
		gatewayClient,
		timing,
	)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	if err := waitPMDRoutes(ctx, host, cfg.cores); err != nil {
		return pmdCoreMetrics{}, err
	}

	metrics, err := buildPMDCoreMetrics(cfg, churnCPS, bidirRes, fallbackRes)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("post-load wait healthy failed", "cores", cfg.cores, "err", err)

		return pmdCoreMetrics{}, fmt.Errorf(
			"post-load wait healthy (%d PMD cores): %w",
			cfg.cores,
			err,
		)
	}

	if err := waitPMDRoutes(ctx, host, cfg.cores); err != nil {
		return pmdCoreMetrics{}, err
	}

	slog.Info("finished PMD core point", "cores", cfg.cores, "mask", cfg.mask)

	return metrics, nil
}

func applyAndConvergePMDCores(
	ctx context.Context,
	cfg pmdCoreConfig,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) error {
	if err := gatewayClient.SetPMDCores(ctx, cfg.mask, cfg.rxq); err != nil {
		slog.Error("set PMD cores failed", "cores", cfg.cores, "mask", cfg.mask, "err", err)

		return fmt.Errorf("set PMD cores (%d, %s): %w", cfg.cores, cfg.mask, err)
	}

	if err := gatewayClient.RestartOVS(ctx); err != nil {
		slog.Error("restart ovs-vswitchd after PMD change failed", "cores", cfg.cores, "err", err)

		return fmt.Errorf("restart ovs-vswitchd (%d PMD cores): %w", cfg.cores, err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after PMD change failed", "cores", cfg.cores, "err", err)

		return fmt.Errorf("wait healthy (%d PMD cores): %w", cfg.cores, err)
	}

	if err := waitPMDRoutes(ctx, host, cfg.cores); err != nil {
		return err
	}

	if _, err := waitPMDCoreCount(ctx, gatewayClient, cfg.cores, timing); err != nil {
		return err
	}

	return nil
}

func buildPMDCoreMetrics(
	cfg pmdCoreConfig,
	churnCPS float64,
	bidir pmdPhaseResult,
	fallback pmdPhaseResult,
) (pmdCoreMetrics, error) {
	if bidir.report.TotalMbps <= 0 {
		slog.Error(
			"PMD UDP phase recorded zero throughput",
			"cores",
			cfg.cores,
			"err",
			errPMDUDPNoTraffic,
		)

		return pmdCoreMetrics{}, fmt.Errorf("%w (%d PMD cores)", errPMDUDPNoTraffic, cfg.cores)
	}

	if fallback.report.TotalMbps <= 0 {
		slog.Error(
			"PMD reverse UDP fallback phase recorded zero throughput",
			"cores",
			cfg.cores,
			"err",
			errPMDFallbackUDPNoTraffic,
		)

		return pmdCoreMetrics{}, fmt.Errorf(
			"%w (%d PMD cores)",
			errPMDFallbackUDPNoTraffic,
			cfg.cores,
		)
	}

	bidirRes, err := validatePMDCardResources(cfg.cores, bidir.probe.latest)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	fallbackRes, err := validatePMDCardResources(cfg.cores, fallback.probe.latest)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	latencies := append(slices.Clone(bidir.probe.latencies), fallback.probe.latencies...)

	return pmdCoreMetrics{
		cores:                cfg.cores,
		mask:                 cfg.mask,
		rxq:                  cfg.rxq,
		churnCPS:             churnCPS,
		udpMbps:              bidir.report.TotalMbps,
		udpPPS:               bidir.report.TotalPPS,
		fallbackMbps:         fallback.report.TotalMbps,
		fallbackPPS:          fallback.report.TotalPPS,
		fallbackChipSharePct: fallback.probe.latest.ChipSharePercent,
		fallbackSWPPS:        fallback.probe.latest.SWPacketsPerSec,
		fallbackPMDProcPct:   fallbackRes.PMDProcessingPercent,
		pmdCoreCount:         bidirRes.PMDCoreCount,
		pmdProcessingPct:     bidirRes.PMDProcessingPercent,
		nonPMDCPUAvgPct:      bidirRes.NonPMDCPUAveragePercent,
		realWorkCPUPct:       bidirRes.RealWorkCPUPercent,
		grpcP99Ms:            percentile99Millis(latencies),
		routeOK:              true,
	}, nil
}

func validatePMDCardResources(
	wantCores int,
	sample runner.CardMetricsSample,
) (*runner.CardResourceReport, error) {
	if sample.CardResources == nil {
		slog.Error(
			"card_resources missing after PMD load",
			"cores",
			wantCores,
			"err",
			errPMDCardResourcesMissing,
		)

		return nil, fmt.Errorf("%w (%d PMD cores)", errPMDCardResourcesMissing, wantCores)
	}

	if sample.CardResources.PMDCoreCount != wantCores {
		slog.Error(
			"PMD core count drifted under load",
			"want",
			wantCores,
			"got",
			sample.CardResources.PMDCoreCount,
			"err",
			errPMDCoreCountMismatch,
		)

		return nil, fmt.Errorf(
			"%w: got %d want %d",
			errPMDCoreCountMismatch,
			sample.CardResources.PMDCoreCount,
			wantCores,
		)
	}

	return sample.CardResources, nil
}

func pmdTCPChurnSpec() runner.TCPChurnSpec {
	return runner.TCPChurnSpec{
		SendNS:        probeNamespace,
		RecvNS:        ispNamespace,
		SrcIP:         netip.MustParseAddr("10.0.0.2"),
		Dst:           netip.AddrPortFrom(netip.MustParseAddr(speedServerIP), pmdChurnDstPort),
		ExpectedSrcIP: netip.MustParseAddr("203.0.113.10"),
		Connections:   pmdChurnConnections,
		Concurrency:   pmdChurnConcurrency,
		DialTimeout:   pmdChurnDialTimeout,
		PayloadBytes:  pmdChurnPayloadBytes,
	}
}

func pmdUDPThroughputSpec() runner.ThroughputSpec {
	return runner.ThroughputSpec{
		Protocol:        protocolNameUDP,
		Bidirectional:   true,
		Reverse:         false,
		ParallelStreams: 0,
		Duration:        pmdUDPDuration,
		Bitrate:         udpUncappedBit,
		PayloadBytes:    0,
		ServerNS:        ispNamespace,
		ServerBind:      speedServerIP,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      speedServerIP,
		Port:            pmdUDPPort,
		MTUPortStride:   0,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPNIC,
		Phases:          nil,
	}
}

func pmdFallbackUDPThroughputSpec() runner.ThroughputSpec {
	return runner.ThroughputSpec{
		Protocol:        protocolNameUDP,
		Bidirectional:   false,
		Reverse:         true,
		ParallelStreams: pmdFallbackUDPStreams,
		Duration:        pmdUDPDuration,
		Bitrate:         udpUncappedBit,
		PayloadBytes:    0,
		ServerNS:        ispNamespace,
		ServerBind:      speedServerIP,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      speedServerIP,
		Port:            pmdFallbackUDPPort,
		MTUPortStride:   0,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPNIC,
		Phases:          nil,
	}
}
