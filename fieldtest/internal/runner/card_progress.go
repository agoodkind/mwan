package runner

// Periodic BlueField-2 card metrics progress logging during an MTU traffic run.
// Samples gatewayClient.CardMetrics every 5 seconds, computes per-interval
// offload packet deltas and resource usage, records each point in a timeline,
// and emits structured slog.Info lines on stderr.
//
// Example:
//
//	During a 30-second throughput test at MTU 1500, startCardMetricsProgress
//	logs "card metrics progress" every 5 seconds with chip_share_pct, hw_pps,
//	sw_pps, PMD processing percent, non-PMD CPU percent, real-work CPU percent,
//	and memory used percent, and returns the recorded timeline when stopped.

import (
	"context"
	"log/slog"
	"math"
	"sync"
	"time"
)

const (
	cardProgressLogInterval = 5 * time.Second
	cardProgressCallTimeout = 3 * time.Second
)

func runMTUTrafficWithProgress(
	ctx context.Context,
	testCase Test,
	mtu int,
	settle time.Duration,
	mon *mtuMonitor,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) ([]StreamReport, *ThroughputReport, time.Time, []CardMetricsTimelinePoint, error) {
	stopCardProgress := startCardMetricsProgress(
		ctx,
		testCase,
		mtu,
		mon.beforeMetrics,
		gatewayClient,
		logger,
	)

	reports, throughput, origin, err := executeMTUTraffic(
		ctx,
		testCase,
		mtu,
		settle,
		mon,
		host,
		gatewayClient,
		logger,
	)
	cardTimeline := stopCardProgress()

	return reports, throughput, origin, cardTimeline, err
}

func startCardMetricsProgress(
	ctx context.Context,
	testCase Test,
	mtu int,
	initial CardMetricsSample,
	gatewayClient Gateway,
	logger *slog.Logger,
) func() []CardMetricsTimelinePoint {
	if testCase.SkipGateway || gatewayClient == nil || logger == nil {
		return func() []CardMetricsTimelinePoint { return nil }
	}

	progressCtx, cancelProgress := context.WithCancel(ctx)
	done := make(chan struct{})

	var progressWG sync.WaitGroup
	var timeline []CardMetricsTimelinePoint

	progressWG.Go(func() {
		ticker := time.NewTicker(cardProgressLogInterval)
		defer ticker.Stop()

		startTime := time.Now()
		prevTime := startTime
		prev := initial

		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				point, nextSample, nextTime := sampleCardMetricsTick(
					progressCtx,
					testCase.ID,
					mtu,
					startTime,
					prevTime,
					prev,
					gatewayClient,
					logger,
				)
				if point != nil {
					prev = nextSample
					prevTime = nextTime
					timeline = append(timeline, *point)
				}
			}
		}
	})

	return func() []CardMetricsTimelinePoint {
		cancelProgress()
		close(done)
		progressWG.Wait()

		return timeline
	}
}

func sampleCardMetricsTick(
	ctx context.Context,
	testID string,
	mtu int,
	startTime time.Time,
	prevTime time.Time,
	prev CardMetricsSample,
	gatewayClient Gateway,
	logger *slog.Logger,
) (*CardMetricsTimelinePoint, CardMetricsSample, time.Time) {
	sampleCtx, cancelSample := context.WithTimeout(ctx, cardProgressCallTimeout)
	cur, err := gatewayClient.CardMetrics(sampleCtx)
	cancelSample()

	if err != nil {
		logger.Debug("card metrics progress sample failed", "test", testID, "mtu", mtu, "err", err)

		return nil, prev, prevTime
	}

	now := time.Now()
	tickSec := now.Sub(prevTime).Seconds()
	delta := buildCardMetricsReport(prev, cur)

	var hwPPS uint64
	var swPPS uint64
	if tickSec > 0 {
		hwPPS = roundedUint64(float64(delta.OffloadedPacketsDelta) / tickSec)
		swPPS = roundedUint64(float64(delta.SoftwarePacketsDelta) / tickSec)
	}

	pmdProcessingPct, nonPMDCPUAvgPct, realWorkCPUPct, memoryUsedPct := cardResourceProgressFields(
		cur.CardResources,
	)

	point := CardMetricsTimelinePoint{
		ElapsedSeconds:   now.Sub(startTime).Round(time.Millisecond).Seconds(),
		ChipSharePct:     roundedPercentUint32(delta.OffloadedPacketsPercent),
		HWPPS:            hwPPS,
		SWPPS:            swPPS,
		PMDProcessingPct: pmdProcessingPct,
		NonPMDCPUAvgPct:  nonPMDCPUAvgPct,
		RealWorkCPUPct:   realWorkCPUPct,
		MemoryUsedPct:    memoryUsedPct,
	}

	logger.Info(
		"card metrics progress",
		"test",
		testID,
		"mtu",
		mtu,
		"elapsed_s",
		point.ElapsedSeconds,
		"chip_share_pct",
		point.ChipSharePct,
		"hw_pps",
		point.HWPPS,
		"sw_pps",
		point.SWPPS,
		"pmd_processing_pct",
		point.PMDProcessingPct,
		"non_pmd_cpu_avg_pct",
		point.NonPMDCPUAvgPct,
		"real_work_cpu_pct",
		point.RealWorkCPUPct,
		"memory_used_pct",
		point.MemoryUsedPct,
	)

	return &point, cur, now
}

func cardResourceProgressFields(
	res *CardResourceReport,
) (float64, float64, float64, float64) {
	if res == nil {
		return 0, 0, 0, 0
	}

	var memoryUsedPct float64
	if res.MemTotalMiB > 0 {
		memoryUsedPct = (float64(res.MemUsedMiB) * float64(percentScale)) / float64(res.MemTotalMiB)
	}

	return res.PMDProcessingPercent,
		res.NonPMDCPUAveragePercent,
		res.RealWorkCPUPercent,
		memoryUsedPct
}

func roundedUint64(val float64) uint64 {
	if val <= 0 || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0
	}

	return uint64(math.Round(val))
}

func roundedPercentUint32(val float64) uint32 {
	if val <= 0 || math.IsNaN(val) || math.IsInf(val, 0) {
		return 0
	}

	if val >= float64(percentScale) {
		return uint32(percentScale)
	}

	return uint32(math.Round(val))
}
