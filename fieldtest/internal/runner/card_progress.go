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

type quietCardMetricsContextKey struct{}

// WithQuietCardMetrics marks ctx for best-effort background card metrics
// polling so gateway RPC failures during intentional daemon stops log at
// Debug instead of Error.
//
// Example:
//
//	A context returned by WithQuietCardMetrics causes IsQuietCardMetrics to
//	return true during periodic 5-second card metrics polling.
func WithQuietCardMetrics(ctx context.Context) context.Context {
	return context.WithValue(ctx, quietCardMetricsContextKey{}, true)
}

// IsQuietCardMetrics reports whether ctx was tagged by WithQuietCardMetrics.
//
// Example:
//
//	Returns true for a background polling context and false for a standard
//	request context.
func IsQuietCardMetrics(ctx context.Context) bool {
	if ctx == nil {
		return false
	}

	quiet, ok := ctx.Value(quietCardMetricsContextKey{}).(bool)

	return ok && quiet
}

type cardProgressTracker struct {
	testID        string
	mtu           int
	startTime     time.Time
	prevTime      time.Time
	prev          CardMetricsSample
	unavailable   bool
	gatewayClient Gateway
	logger        *slog.Logger
	timeline      []CardMetricsTimelinePoint
	samples       []CardMetricsSample
}

func runMTUTrafficWithProgress(
	ctx context.Context,
	testCase Test,
	mtu int,
	mtuIdx int,
	settle time.Duration,
	mon *mtuMonitor,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) (
	[]StreamReport,
	*ThroughputReport,
	time.Time,
	[]CardMetricsTimelinePoint,
	[]CardMetricsSample,
	error,
) {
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
		mtuIdx,
		settle,
		mon,
		host,
		gatewayClient,
		logger,
	)
	cardTimeline, cardSamples := stopCardProgress()

	return reports, throughput, origin, cardTimeline, cardSamples, err
}

func startCardMetricsProgress(
	ctx context.Context,
	testCase Test,
	mtu int,
	initial CardMetricsSample,
	gatewayClient Gateway,
	logger *slog.Logger,
) func() ([]CardMetricsTimelinePoint, []CardMetricsSample) {
	if testCase.SkipGateway || gatewayClient == nil || logger == nil {
		return func() ([]CardMetricsTimelinePoint, []CardMetricsSample) { return nil, nil }
	}

	progressCtx, cancelProgress := context.WithCancel(ctx)
	done := make(chan struct{})

	var progressWG sync.WaitGroup
	startTime := time.Now()
	tracker := &cardProgressTracker{
		testID:        testCase.ID,
		mtu:           mtu,
		startTime:     startTime,
		prevTime:      startTime,
		prev:          initial,
		unavailable:   false,
		gatewayClient: gatewayClient,
		logger:        logger,
		timeline:      nil,
		samples:       nil,
	}

	progressWG.Go(func() {
		ticker := time.NewTicker(cardProgressLogInterval)
		defer ticker.Stop()

		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				tracker.sample(progressCtx)
			}
		}
	})

	return func() ([]CardMetricsTimelinePoint, []CardMetricsSample) {
		cancelProgress()
		close(done)
		progressWG.Wait()

		return tracker.timeline, tracker.samples
	}
}

func (t *cardProgressTracker) sample(ctx context.Context) {
	sampleCtx, cancelSample := context.WithTimeout(
		WithQuietCardMetrics(ctx),
		cardProgressCallTimeout,
	)
	cur, err := t.gatewayClient.CardMetrics(sampleCtx)
	cancelSample()

	if err != nil {
		if ctx.Err() == nil && !t.unavailable {
			t.unavailable = true
			t.logger.Info(
				"card metrics polling paused while mwan-daemon is unavailable",
				"test",
				t.testID,
				"mtu",
				t.mtu,
			)
		}

		t.logger.Debug(
			"card metrics progress sample failed",
			"test",
			t.testID,
			"mtu",
			t.mtu,
			"err",
			err,
		)

		return
	}

	if t.unavailable {
		t.unavailable = false
		t.logger.Info("card metrics polling resumed", "test", t.testID, "mtu", t.mtu)
	}

	now := time.Now()
	tickSec := now.Sub(t.prevTime).Seconds()
	delta := buildCardMetricsReport(t.prev, cur)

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
		ElapsedSeconds:   now.Sub(t.startTime).Round(time.Millisecond).Seconds(),
		ChipSharePct:     roundedPercentUint32(delta.OffloadedPacketsPercent),
		HWPPS:            hwPPS,
		SWPPS:            swPPS,
		PMDProcessingPct: pmdProcessingPct,
		NonPMDCPUAvgPct:  nonPMDCPUAvgPct,
		RealWorkCPUPct:   realWorkCPUPct,
		MemoryUsedPct:    memoryUsedPct,
	}

	t.logger.Info(
		"card metrics progress",
		"test",
		t.testID,
		"mtu",
		t.mtu,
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

	t.prev = cur
	t.prevTime = now
	t.timeline = append(t.timeline, point)
	t.samples = append(t.samples, cur)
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
