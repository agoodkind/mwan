package ovs

// OVS-DOCA Poll Mode Driver (PMD) core scaling benchmark (MWAN-778) sweeps 1,
// 2, 3, and 4 PMD cores on the 8-core Arm Cortex-A72 BlueField-2 card
// (0x80, 0xc0, 0xe0, and 0xf0 with matching DPDK RX queues n_rxq=1..4). For
// each core count it measures TCP connection churn, bounded bidirectional IPv4
// UDP throughput, control-plane gRPC p99 latency under load, BGP route
// stability, and per-core CPU headroom, then restores the original
// pmd-cpu-mask and n_rxq=1 on exit.
//
// Example:
//
//	Running pmd-core-scaling records the existing pmd-cpu-mask, tests 1..4
//	PMD cores with 1,024 TCP churn connections and 15-second bidirectional
//	UDP iperf3 per core count, logs per-core-count comparison metrics, and
//	restores the original baseline mask before steady-state dual-stack streams.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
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
	errPMDCoreCountMismatch    = errors.New("OVS PMD core count did not match requested mask")
	errPMDCardResourcesMissing = errors.New("card metrics did not report card_resources")
	errPMDControlPlaneProbe    = errors.New("control-plane gRPC probe failed under load")
	errPMDUDPNoTraffic         = errors.New("PMD scaling UDP throughput phase recorded zero Mbps")
)

type pmdCoreConfig struct {
	cores int
	mask  string
	rxq   int
}

type pmdCoreMetrics struct {
	cores            int
	mask             string
	rxq              int
	churnCPS         float64
	udpMbps          float64
	udpPPS           float64
	pmdCoreCount     int
	pmdProcessingPct float64
	nonPMDCPUAvgPct  float64
	realWorkCPUPct   float64
	grpcP99Ms        float64
	routeOK          bool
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
//     throughput, control-plane gRPC latency,
//     CPU headroom, and BGP route stability, and
//     restores the baseline mask in defer.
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
			"TCP connection churn, UDP throughput, and non-PMD CPU headroom",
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
	testCase.WatchAfterAction = false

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

		defer restorePMDBaseline(ctx, gatewayClient, origMask)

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
	gatewayClient runner.Gateway,
	origMask string,
) {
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
	}
}

func runPMDCorePoint(
	ctx context.Context,
	cfg pmdCoreConfig,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) (pmdCoreMetrics, error) {
	if err := gatewayClient.SetPMDCores(ctx, cfg.mask, cfg.rxq); err != nil {
		slog.Error("set PMD cores failed", "cores", cfg.cores, "mask", cfg.mask, "err", err)

		return pmdCoreMetrics{}, fmt.Errorf("set PMD cores (%d, %s): %w", cfg.cores, cfg.mask, err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after PMD change failed", "cores", cfg.cores, "err", err)

		return pmdCoreMetrics{}, fmt.Errorf("wait healthy (%d PMD cores): %w", cfg.cores, err)
	}

	if err := waitPMDRoutes(ctx, host, cfg.cores); err != nil {
		return pmdCoreMetrics{}, err
	}

	if _, err := waitPMDCoreCount(ctx, gatewayClient, cfg.cores, timing); err != nil {
		return pmdCoreMetrics{}, err
	}

	churnCPS, err := runPMDChurnPhase(ctx, cfg, host, timing)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	udpReport, probeRes, err := runPMDUDPWithControlPlaneProbes(ctx, host, gatewayClient, timing)
	if err != nil {
		return pmdCoreMetrics{}, err
	}

	metrics, err := buildPMDCoreMetrics(cfg, churnCPS, udpReport, probeRes)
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

	return metrics, nil
}

func buildPMDCoreMetrics(
	cfg pmdCoreConfig,
	churnCPS float64,
	udpReport runner.ThroughputReport,
	probeRes controlPlaneProbeResult,
) (pmdCoreMetrics, error) {
	if udpReport.TotalMbps <= 0 {
		slog.Error(
			"PMD UDP phase recorded zero throughput",
			"cores",
			cfg.cores,
			"err",
			errPMDUDPNoTraffic,
		)

		return pmdCoreMetrics{}, fmt.Errorf("%w (%d PMD cores)", errPMDUDPNoTraffic, cfg.cores)
	}

	if probeRes.latest.CardResources == nil {
		slog.Error(
			"card_resources missing after PMD load",
			"cores",
			cfg.cores,
			"err",
			errPMDCardResourcesMissing,
		)

		return pmdCoreMetrics{}, fmt.Errorf(
			"%w (%d PMD cores)",
			errPMDCardResourcesMissing,
			cfg.cores,
		)
	}

	resources := probeRes.latest.CardResources
	if resources.PMDCoreCount != cfg.cores {
		slog.Error(
			"PMD core count drifted under load",
			"want",
			cfg.cores,
			"got",
			resources.PMDCoreCount,
			"err",
			errPMDCoreCountMismatch,
		)

		return pmdCoreMetrics{}, fmt.Errorf(
			"%w: got %d want %d",
			errPMDCoreCountMismatch,
			resources.PMDCoreCount,
			cfg.cores,
		)
	}

	return pmdCoreMetrics{
		cores:            cfg.cores,
		mask:             cfg.mask,
		rxq:              cfg.rxq,
		churnCPS:         churnCPS,
		udpMbps:          udpReport.TotalMbps,
		udpPPS:           udpReport.TotalPPS,
		pmdCoreCount:     resources.PMDCoreCount,
		pmdProcessingPct: resources.PMDProcessingPercent,
		nonPMDCPUAvgPct:  resources.NonPMDCPUAveragePercent,
		realWorkCPUPct:   resources.RealWorkCPUPercent,
		grpcP99Ms:        percentile99Millis(probeRes.latencies),
		routeOK:          true,
	}, nil
}

func waitPMDRoutes(ctx context.Context, host runner.Host, cores int) error {
	for _, prefix := range []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	} {
		if err := host.WaitRoute(ctx, probeNamespace, prefix); err != nil {
			slog.Error(
				"wait route failed during PMD scaling",
				"cores",
				cores,
				"prefix",
				prefix,
				"err",
				err,
			)

			return fmt.Errorf("wait route %s (%d PMD cores): %w", prefix, cores, err)
		}
	}

	return nil
}

func waitPMDCoreCount(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantCores int,
	timing pmdScalingTiming,
) (runner.CardMetricsSample, error) {
	pollCtx, cancel := context.WithTimeout(ctx, timing.convergeTimeout)
	defer cancel()

	var lastCount int
	var lastErr error

	for attempt := range timing.maxPolls {
		sample, err := gatewayClient.CardMetrics(pollCtx)
		if err == nil && sample.CardResources != nil {
			lastCount = sample.CardResources.PMDCoreCount
			if lastCount == wantCores {
				return sample, nil
			}
		} else if err != nil {
			lastErr = err
		}

		if attempt+1 < timing.maxPolls {
			if err := timing.after(pollCtx, timing.pollInterval); err != nil {
				break
			}
		}
	}

	slog.Error(
		"PMD core count did not converge",
		"want",
		wantCores,
		"last_count",
		lastCount,
		"last_err",
		lastErr,
		"err",
		errPMDCoreCountMismatch,
	)

	return runner.CardMetricsSample{}, fmt.Errorf(
		"%w: got %d want %d",
		errPMDCoreCountMismatch,
		lastCount,
		wantCores,
	)
}

func runPMDChurnPhase(
	ctx context.Context,
	cfg pmdCoreConfig,
	host runner.Host,
	timing pmdScalingTiming,
) (float64, error) {
	start := timing.now()
	report, err := host.RunTCPChurn(ctx, pmdTCPChurnSpec())
	if err != nil {
		slog.Error("PMD TCP churn failed", "cores", cfg.cores, "err", err)

		return 0, fmt.Errorf("TCP churn (%d PMD cores): %w", cfg.cores, err)
	}

	phaseLabel := "pmd-" + strconv.Itoa(cfg.cores) + "-cores"
	if err := ValidateTCPChurnReport(
		phaseLabel,
		report,
		pmdChurnConnections,
		pmdChurnMinUniquePorts,
	); err != nil {
		return 0, err
	}

	return computeChurnCPS(report.Succeeded, timing.now().Sub(start)), nil
}

func runPMDUDPWithControlPlaneProbes(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) (runner.ThroughputReport, controlPlaneProbeResult, error) {
	probeCtx, cancelProbe := context.WithCancel(ctx)
	probeDone := make(chan controlPlaneProbeResult, 1)

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error(
					"control-plane probe panicked",
					"panic",
					rec,
					"err",
					errPMDControlPlaneProbe,
				)

				var panicked controlPlaneProbeResult
				panicked.err = errPMDControlPlaneProbe
				probeDone <- panicked
			}
		}()

		probeDone <- runControlPlaneProbeLoop(probeCtx, gatewayClient, timing)
	}()

	udpReport, udpErr := host.RunThroughput(ctx, pmdUDPThroughputSpec(), mtuStandard)

	cancelProbe()
	probeRes := <-probeDone

	if udpErr != nil {
		slog.Error("PMD UDP throughput phase failed", "err", udpErr)

		return runner.ThroughputReport{}, controlPlaneProbeResult{}, fmt.Errorf(
			"UDP throughput: %w",
			udpErr,
		)
	}

	if probeRes.err != nil {
		slog.Error("control-plane gRPC probe failed under load", "err", probeRes.err)

		return runner.ThroughputReport{}, controlPlaneProbeResult{}, fmt.Errorf(
			"%w: %w",
			errPMDControlPlaneProbe,
			probeRes.err,
		)
	}

	if !probeRes.hasSample {
		latencies, sample, err := measureControlPlaneOnce(ctx, gatewayClient, timing)
		if err != nil {
			slog.Error("control-plane gRPC probe failed", "err", err)

			return runner.ThroughputReport{}, controlPlaneProbeResult{}, fmt.Errorf(
				"%w: %w",
				errPMDControlPlaneProbe,
				err,
			)
		}

		probeRes.latencies = append(probeRes.latencies, latencies...)
		probeRes.latest = sample
		probeRes.hasSample = true
	}

	return udpReport, probeRes, nil
}

func runControlPlaneProbeLoop(
	ctx context.Context,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) controlPlaneProbeResult {
	var res controlPlaneProbeResult

	for {
		if ctx.Err() != nil {
			return res
		}

		latencies, sample, err := measureControlPlaneOnce(ctx, gatewayClient, timing)
		if err != nil {
			if ctx.Err() != nil {
				return res
			}

			res.err = err

			return res
		}

		res.latencies = append(res.latencies, latencies...)
		res.latest = sample
		res.hasSample = true

		if err := timing.after(ctx, timing.probeInterval); err != nil {
			return res
		}
	}
}

func measureControlPlaneOnce(
	ctx context.Context,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) ([]time.Duration, runner.CardMetricsSample, error) {
	metricsStart := timing.now()
	sample, err := gatewayClient.CardMetrics(ctx)
	metricsElapsed := max(timing.now().Sub(metricsStart), 0)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("card metrics probe failed", "err", err)
		}

		return nil, runner.CardMetricsSample{}, fmt.Errorf("card metrics probe: %w", err)
	}

	statusStart := timing.now()
	if _, err := gatewayClient.ProviderStatuses(ctx); err != nil {
		if ctx.Err() == nil {
			slog.Warn("provider statuses probe failed", "err", err)
		}

		return nil, runner.CardMetricsSample{}, fmt.Errorf("provider statuses probe: %w", err)
	}

	statusElapsed := max(timing.now().Sub(statusStart), 0)

	return []time.Duration{metricsElapsed, statusElapsed}, sample, nil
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
		ServerNS:        ispNamespace,
		ServerBind:      speedServerIP,
		ClientNS:        probeNamespace,
		TargetAddr:      speedServerIP,
		Port:            pmdUDPPort,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPNIC,
		Phases:          nil,
	}
}

func computeChurnCPS(succeeded int, elapsed time.Duration) float64 {
	if succeeded <= 0 || elapsed <= 0 {
		return 0
	}

	return float64(succeeded) / elapsed.Seconds()
}

func percentile99Millis(durations []time.Duration) float64 {
	if len(durations) == 0 {
		return 0
	}

	sorted := slices.Clone(durations)
	slices.Sort(sorted)

	idx := (len(sorted)*p99Numerator + p99Denominator - 1) / p99Denominator
	idx = min(max(idx-1, 0), len(sorted)-1)

	return float64(sorted[idx]) / float64(time.Millisecond)
}
