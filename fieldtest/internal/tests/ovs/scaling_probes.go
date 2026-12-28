package ovs

// Probe, convergence, and validation helpers for pmd-core-scaling (MWAN-778).
// Each PMD core count point verifies default BGP routes in probe, polls
// GetCardMetrics until OVS-DOCA reports the requested PMD core count, runs
// concurrent GetCardMetrics and GetStatus probes during each iperf3 phase, and
// fails if any WAN provider loses link or IPv4/IPv6 health under load.
//
// Example:
//
//	Running runPMDThroughputWithProbes during a 15-second reverse UDP
//	fallback phase samples GetCardMetrics and GetStatus every 500 ms,
//	verifies isp LinkUp, IPv4Healthy, and IPv6Healthy on every sample, and
//	returns the throughput report with p99 gRPC probe latencies.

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

const pmdWANProviderName = "isp"

var (
	errPMDCoreCountMismatch = errors.New("OVS PMD core count did not match requested mask")
	errPMDControlPlaneProbe = errors.New("control-plane gRPC probe failed under load")
	errPMDProviderUnhealthy = errors.New("WAN provider lost health under PMD scaling load")
)

type pmdPhaseResult struct {
	report runner.ThroughputReport
	probe  controlPlaneProbeResult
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

func runPMDThroughputWithProbes(
	ctx context.Context,
	phaseName string,
	spec runner.ThroughputSpec,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) (pmdPhaseResult, error) {
	return runPMDThroughputWithProbesMTU(
		ctx,
		phaseName,
		spec,
		mtuStandard,
		host,
		gatewayClient,
		timing,
	)
}

func runPMDThroughputWithProbesMTU(
	ctx context.Context,
	phaseName string,
	spec runner.ThroughputSpec,
	mtu int,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) (pmdPhaseResult, error) {
	probeCtx, cancelProbe := context.WithCancel(ctx)
	probeDone := make(chan controlPlaneProbeResult, 1)

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error(
					"control-plane probe panicked",
					"phase",
					phaseName,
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

	udpReport, udpErr := host.RunThroughput(ctx, spec, mtu)

	cancelProbe()
	probeRes := <-probeDone

	if udpErr != nil {
		slog.Error("PMD throughput phase failed", "phase", phaseName, "err", udpErr)

		return pmdPhaseResult{}, fmt.Errorf("%s: %w", phaseName, udpErr)
	}

	if probeRes.err != nil {
		slog.Error(
			"control-plane gRPC probe failed under load",
			"phase",
			phaseName,
			"err",
			probeRes.err,
		)

		return pmdPhaseResult{}, fmt.Errorf(
			"%w (%s): %w",
			errPMDControlPlaneProbe,
			phaseName,
			probeRes.err,
		)
	}

	if !probeRes.hasSample {
		latencies, sample, err := measureControlPlaneOnce(ctx, gatewayClient, timing)
		if err != nil {
			slog.Error("control-plane gRPC probe failed", "phase", phaseName, "err", err)

			return pmdPhaseResult{}, fmt.Errorf(
				"%w (%s): %w",
				errPMDControlPlaneProbe,
				phaseName,
				err,
			)
		}

		probeRes.latencies = append(probeRes.latencies, latencies...)
		probeRes.latest = sample
		probeRes.hasSample = true
	}

	return pmdPhaseResult{report: udpReport, probe: probeRes}, nil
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
			if ctx.Err() != nil && !errors.Is(err, errPMDProviderUnhealthy) {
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
	statuses, err := gatewayClient.ProviderStatuses(ctx)
	statusElapsed := max(timing.now().Sub(statusStart), 0)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("provider statuses probe failed", "err", err)
		}

		return nil, runner.CardMetricsSample{}, fmt.Errorf("provider statuses probe: %w", err)
	}

	if err := validateProviderStatusesUnderLoad(statuses); err != nil {
		return nil, runner.CardMetricsSample{}, err
	}

	return []time.Duration{metricsElapsed, statusElapsed}, sample, nil
}

func validateProviderStatusesUnderLoad(statuses []runner.ProviderStatus) error {
	for _, status := range statuses {
		if status.Name != pmdWANProviderName {
			continue
		}

		if !status.LinkUp || !status.IPv4Healthy || !status.IPv6Healthy {
			slog.Warn(
				"WAN provider unhealthy under PMD load",
				"provider",
				status.Name,
				"link_up",
				status.LinkUp,
				"ipv4_healthy",
				status.IPv4Healthy,
				"ipv6_healthy",
				status.IPv6Healthy,
				"err",
				errPMDProviderUnhealthy,
			)

			return fmt.Errorf(
				"%w: provider %s link_up=%t ipv4_healthy=%t ipv6_healthy=%t",
				errPMDProviderUnhealthy,
				status.Name,
				status.LinkUp,
				status.IPv4Healthy,
				status.IPv6Healthy,
			)
		}

		return nil
	}

	slog.Warn(
		"configured WAN provider missing from provider statuses",
		"provider",
		pmdWANProviderName,
		"reported_count",
		len(statuses),
		"err",
		errPMDProviderUnhealthy,
	)

	return fmt.Errorf(
		"%w: provider %s missing from %d reported statuses",
		errPMDProviderUnhealthy,
		pmdWANProviderName,
		len(statuses),
	)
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
