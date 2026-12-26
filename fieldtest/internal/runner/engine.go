package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

const (
	defaultSettleDuration = 5 * time.Second
	restoreTimeout        = 2 * time.Minute
	hashWaitTimeout       = 30 * time.Second
	metricsWaitTimeout    = 15 * time.Second
	pollInterval          = 250 * time.Millisecond
)

var (
	errLoadedHashMismatch = errors.New("loaded network hash mismatch")
	errZeroLinkSpeed      = errors.New("link speed is zero")
	errStreamPanic        = errors.New("stream worker panicked")
	errMetricsStalled     = errors.New("card metrics sample sequence did not advance")
)

// Run executes tc across its configured MTUs
// using four steps: set network.json, start
// monitoring, send traffic, and report.
//
// Callstack: cli > [runner] > host + gateway
//
// Called by:
//
//	newRunCommand (internal/cli/command_tree.go)
//
// Calls:
//   - prepare (engine.go)
//   - runSingleMTU (engine.go)
//
// What it does:
//  1. Sets up the load-host network and BIRD, and
//     installs the gateway config. Each step has
//     a deferred undo.
//  2. Runs each MTU in order, stopping before the
//     next MTU if ctx is canceled.
//  3. Returns one Result per attempted MTU.
//
// Example:
//
//	Running bf2-clean-restart returns two Result
//	entries, one for MTU 1500 and one for 1600.
func Run(
	ctx context.Context,
	testCase Test,
	opts RunOptions,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) []Result {
	mtus := selectMTUs(testCase.MTUs, opts.MTUOverride)
	if len(mtus) == 0 {
		return []Result{NotMeasured(testCase.ID, 0, "no MTUs configured")}
	}

	cleanup, err := prepare(ctx, testCase, opts, host, gatewayClient, logger)
	if err != nil {
		return []Result{NotMeasured(testCase.ID, mtus[0], err.Error())}
	}
	defer cleanup()

	results := make([]Result, 0, len(mtus))
	for _, mtu := range mtus {
		if ctx.Err() != nil {
			results = append(results, NotMeasured(testCase.ID, mtu, "canceled before start"))

			break
		}

		res := runSingleMTU(ctx, testCase, mtu, opts, host, gatewayClient, logger)
		results = append(results, res)
	}

	return results
}

func selectMTUs(configured []int, override int) []int {
	if override > 0 {
		return []int{override}
	}

	return configured
}

// prepare configures the load host and gateway.
// The returned cleanup function undoes each step
// in reverse order after completion, failure, or
// cancellation.
func prepare(
	ctx context.Context,
	testCase Test,
	opts RunOptions,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) (func(), error) {
	var undos []Undo

	addUndo := func(undo Undo) {
		if undo != nil {
			undos = append(undos, undo)
		}
	}
	cleanup := func() {
		for _, undo := range slices.Backward(undos) {
			undoCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
			if err := undo(undoCtx); err != nil {
				logger.Error("undo setup step failed", "test", testCase.ID, "err", err)
			}

			cancel()
		}
	}

	if err := prepareSteps(ctx, testCase, opts, host, gatewayClient, logger, addUndo); err != nil {
		cleanup()

		return nil, err
	}

	return cleanup, nil
}

func prepareSteps(
	ctx context.Context,
	testCase Test,
	opts RunOptions,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
	addUndo func(Undo),
) error {
	forbidden := make([]string, 0, len(testCase.Ports))
	for _, port := range testCase.Ports {
		if err := ValidateHostPort(port); err != nil {
			logger.Error("invalid host port", "test", testCase.ID, "link", port.Link, "err", err)

			return fmt.Errorf("validate host port %s: %w", port.Link, err)
		}

		physLink := port.Link
		if port.ParentLink != "" {
			physLink = port.ParentLink
		}

		if !slices.Contains(forbidden, physLink) {
			forbidden = append(forbidden, physLink)
		}
	}

	for _, stream := range testCase.Streams {
		if _, err := DSCPToTrafficClass(stream.Packet.DSCP); err != nil {
			logger.Error(
				"invalid stream DSCP",
				"test",
				testCase.ID,
				"stream",
				stream.Name,
				"err",
				err,
			)

			return fmt.Errorf("validate stream %s DSCP: %w", stream.Name, err)
		}
	}

	// Verify the management route before SetupNetwork
	// moves test ports. Moving the management port
	// disconnects SSH and gRPC.
	if !testCase.SkipGateway || opts.GatewayHost != "" {
		if err := host.VerifyMgmtRoute(opts.GatewayHost, forbidden); err != nil {
			logger.Error("verify management route failed", "test", testCase.ID, "err", err)

			return fmt.Errorf("verify management route: %w", err)
		}
	}

	undo, err := host.SetupNetwork(ctx, testCase.Ports)
	addUndo(undo)

	if err != nil {
		logger.Error("set up load-host network failed", "test", testCase.ID, "err", err)

		return fmt.Errorf("set up load-host network: %w", err)
	}

	if testCase.SkipGateway {
		return nil
	}

	undo, err = host.StartBIRD(ctx, testCase.WatchNS, testCase.BIRDConfig)
	addUndo(undo)

	if err != nil {
		logger.Error("start BIRD failed", "test", testCase.ID, "err", err)

		return fmt.Errorf("start BIRD: %w", err)
	}

	undo, err = gatewayClient.InstallConfig(ctx, testCase.Gateway)
	addUndo(undo)

	if err != nil {
		logger.Error("install gateway config failed", "test", testCase.ID, "err", err)

		return fmt.Errorf("install gateway config: %w", err)
	}

	if err := verifyLoadedHash(
		ctx,
		testCase.Gateway.NetworkJSON,
		gatewayClient,
		logger,
	); err != nil {
		return err
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		logger.Error("wait gateway healthy failed", "test", testCase.ID, "err", err)

		return fmt.Errorf("wait gateway healthy: %w", err)
	}

	return nil
}

func verifyLoadedHash(
	ctx context.Context,
	networkJSON []byte,
	gatewayClient Gateway,
	logger *slog.Logger,
) error {
	sum := sha256.Sum256(networkJSON)
	want := hex.EncodeToString(sum[:])

	waitCtx, cancel := context.WithTimeout(ctx, hashWaitTimeout)
	defer cancel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var lastHash string

	for {
		got, err := gatewayClient.LoadedNetworkHash(waitCtx)
		if err == nil {
			lastHash = got
			if got == want {
				return nil
			}
		}

		select {
		case <-waitCtx.Done():
			logger.Error(
				"loaded network hash did not converge",
				"got",
				lastHash,
				"want",
				want,
				"err",
				errLoadedHashMismatch,
			)

			return fmt.Errorf("%w: got %q want %q", errLoadedHashMismatch, lastHash, want)
		case <-ticker.C:
		}
	}
}

func waitMetricsAdvance(
	ctx context.Context,
	gatewayClient Gateway,
	logger *slog.Logger,
) (uint64, CardMetricsSample, error) {
	waitCtx, cancel := context.WithTimeout(ctx, metricsWaitTimeout)
	defer cancel()

	first, err := gatewayClient.CardMetrics(waitCtx)
	if err != nil {
		logger.Error("read card metrics failed", "err", err)

		return 0, CardMetricsSample{}, fmt.Errorf("read card metrics: %w", err)
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-waitCtx.Done():
			logger.Error(
				"card metrics stalled",
				"seq",
				first.SampleSequence,
				"err",
				errMetricsStalled,
			)

			return 0, CardMetricsSample{}, errMetricsStalled
		case <-ticker.C:
			next, pollErr := gatewayClient.CardMetrics(waitCtx)
			if pollErr != nil {
				continue
			}

			if next.SampleSequence > first.SampleSequence {
				return next.SampleSequence - first.SampleSequence, next, nil
			}
		}
	}
}

type mtuMonitor struct {
	preSamples    uint64
	beforeMetrics CardMetricsSample
	cancelWatch   context.CancelFunc
	routeEvents   <-chan RouteEvent
}

func startMTUMonitor(
	ctx context.Context,
	testCase Test,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) (mtuMonitor, error) {
	var emptySample CardMetricsSample
	empty := mtuMonitor{
		preSamples:    0,
		beforeMetrics: emptySample,
		cancelWatch:   func() {},
		routeEvents:   nil,
	}

	if testCase.SkipGateway {
		return empty, nil
	}

	preSamples, beforeMetrics, err := waitMetricsAdvance(ctx, gatewayClient, logger)
	if err != nil {
		return empty, err
	}

	for _, route := range testCase.RequiredRoutes {
		if err := host.WaitRoute(ctx, testCase.WatchNS, route); err != nil {
			return empty, fmt.Errorf("wait route %s: %w", route, err)
		}
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	routeEvents, err := host.WatchRoute(watchCtx, testCase.WatchNS, testCase.WatchedRoute)
	if err != nil {
		cancelWatch()
		logger.Error("watch route failed", "route", testCase.WatchedRoute, "err", err)

		return empty, fmt.Errorf("watch route %s: %w", testCase.WatchedRoute, err)
	}

	return mtuMonitor{
		preSamples:    preSamples,
		beforeMetrics: beforeMetrics,
		cancelWatch:   cancelWatch,
		routeEvents:   routeEvents,
	}, nil
}

func finishMTUMonitor(
	ctx context.Context,
	testCase Test,
	mon mtuMonitor,
	gatewayClient Gateway,
	logger *slog.Logger,
) (uint64, bool, *CardMetricsReport, error) {
	if testCase.SkipGateway {
		return 0, false, nil, nil
	}

	postSamples, afterMetrics, err := waitMetricsAdvance(ctx, gatewayClient, logger)
	if err != nil {
		return 0, false, nil, err
	}

	mon.cancelWatch()
	routeRemoved, routeErr := drainRouteEvents(mon.routeEvents)
	if routeErr != nil {
		logger.Error("route watcher stopped unexpectedly", "err", routeErr)

		return 0, false, nil, routeErr
	}

	cardMetrics := buildCardMetricsReport(mon.beforeMetrics, afterMetrics)

	return mon.preSamples + postSamples, routeRemoved, cardMetrics, nil
}

func buildCardMetricsReport(
	before CardMetricsSample,
	after CardMetricsSample,
) *CardMetricsReport {
	offloadedDelta := subU64(after.OffloadedPackets, before.OffloadedPackets)
	softwareDelta := subU64(after.SoftwarePackets, before.SoftwarePackets)

	var offloadedPct float64
	var softwarePct float64
	if totalPkts := offloadedDelta + softwareDelta; totalPkts > 0 {
		offloadedPct = (float64(offloadedDelta) * float64(percentScale)) / float64(totalPkts)
		softwarePct = (float64(softwareDelta) * float64(percentScale)) / float64(totalPkts)
	}

	return &CardMetricsReport{
		Before:                  before,
		After:                   after,
		DeltaChipInternalOOB:    subU64(after.ChipInternalOOBTotal, before.ChipInternalOOBTotal),
		DeltaHairpinOOB:         subU64(after.HairpinOOBTotal, before.HairpinOOBTotal),
		OffloadedPacketsDelta:   offloadedDelta,
		SoftwarePacketsDelta:    softwareDelta,
		OffloadedPacketsPercent: offloadedPct,
		SoftwarePacketsPercent:  softwarePct,
		OffloadVerified:         false,
		FailureReason:           "",
	}
}

func runSingleMTU(
	ctx context.Context,
	testCase Test,
	mtu int,
	opts RunOptions,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) Result {
	restoreMTUs, err := applyLinkMTUs(testCase.Ports, mtu, host, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}
	defer restoreMTUs()

	if err := verifyLinkSpeeds(testCase.Ports, host, logger); err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	startCounters, err := readLinkCounters(testCase.Ports, host, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	startResources, err := host.ResourceSnapshot()
	if err != nil {
		logger.Error("read start host resources failed", "test", testCase.ID, "err", err)

		return NotMeasured(testCase.ID, mtu, fmt.Sprintf("read start host resources: %v", err))
	}

	mon, err := startMTUMonitor(ctx, testCase, host, gatewayClient, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}
	defer mon.cancelWatch()

	reports, throughput, err := executeMTUTraffic(
		ctx,
		testCase,
		mtu,
		opts.Settle,
		host,
		gatewayClient,
		logger,
	)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	endCounters, err := readLinkCounters(testCase.Ports, host, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	endResources, err := host.ResourceSnapshot()
	if err != nil {
		logger.Error("read end host resources failed", "test", testCase.ID, "err", err)

		return NotMeasured(testCase.ID, mtu, fmt.Sprintf("read end host resources: %v", err))
	}

	totalSamples, routeRemoved, cardMetrics, err := finishMTUMonitor(
		ctx,
		testCase,
		mon,
		gatewayClient,
		logger,
	)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	deltas := diffLinkCounters(testCase.Ports, startCounters, endCounters)
	hostResources := ComputeHostResourceReport(startResources, endResources)

	var res Result
	if testCase.Throughput != nil {
		res = EvaluateThroughput(
			testCase,
			mtu,
			throughput,
			routeRemoved,
			totalSamples,
			deltas,
			cardMetrics,
		)
	} else {
		res = Evaluate(testCase, mtu, reports, routeRemoved, totalSamples, deltas, cardMetrics)
	}

	res.HostResources = &hostResources

	return res
}

func executeMTUTraffic(
	ctx context.Context,
	testCase Test,
	mtu int,
	settle time.Duration,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) ([]StreamReport, *ThroughputReport, error) {
	if testCase.Throughput != nil {
		throughput, err := host.RunThroughput(ctx, *testCase.Throughput, mtu)
		if err != nil {
			logger.Error("run throughput failed", "test", testCase.ID, "err", err)

			return nil, nil, fmt.Errorf("run throughput: %w", err)
		}

		return nil, &throughput, nil
	}

	reports, err := runTrafficAndAction(ctx, testCase, mtu, settle, host, gatewayClient, logger)
	if err != nil {
		return nil, nil, err
	}

	return reports, nil, nil
}

func applyLinkMTUs(
	links []HostPort,
	mtu int,
	host Host,
	logger *slog.Logger,
) (func(), error) {
	type savedMTU struct {
		target HostPort
		prev   int
	}

	saved := make([]savedMTU, 0, len(links))
	restore := func() {
		for _, item := range slices.Backward(saved) {
			if _, err := host.SetMTU(
				item.target.Namespace,
				item.target.Link,
				item.prev,
			); err != nil {
				logger.Error(
					"restore link MTU failed",
					"ns",
					item.target.Namespace,
					"link",
					item.target.Link,
					"err",
					err,
				)
			}
		}
	}

	for _, link := range links {
		prev, err := host.SetMTU(link.Namespace, link.Link, mtu)
		if err != nil {
			logger.Error("set link MTU failed", "ns", link.Namespace, "link", link.Link, "err", err)
			restore()

			return nil, fmt.Errorf("set MTU on %s/%s: %w", link.Namespace, link.Link, err)
		}

		saved = append(saved, savedMTU{target: link, prev: prev})
	}

	return restore, nil
}

func verifyLinkSpeeds(links []HostPort, host Host, logger *slog.Logger) error {
	for _, link := range links {
		if link.VLANID > 0 {
			continue
		}

		speed, err := host.LinkSpeedMbps(link.Namespace, link.Link)
		if err != nil {
			logger.Error(
				"read link speed failed",
				"ns",
				link.Namespace,
				"link",
				link.Link,
				"err",
				err,
			)

			return fmt.Errorf("read link speed on %s/%s: %w", link.Namespace, link.Link, err)
		}

		if speed == 0 {
			logger.Error(
				"link speed is zero",
				"ns",
				link.Namespace,
				"link",
				link.Link,
				"err",
				errZeroLinkSpeed,
			)

			return fmt.Errorf("%w on %s/%s", errZeroLinkSpeed, link.Namespace, link.Link)
		}
	}

	return nil
}

func readLinkCounters(
	links []HostPort,
	host Host,
	logger *slog.Logger,
) ([]LinkStats, error) {
	stats := make([]LinkStats, 0, len(links))
	for _, link := range links {
		linkStats, err := host.LinkCounters(link.Namespace, link.Link)
		if err != nil {
			logger.Error(
				"read link counters failed",
				"ns",
				link.Namespace,
				"link",
				link.Link,
				"err",
				err,
			)

			return nil, fmt.Errorf("read counters on %s/%s: %w", link.Namespace, link.Link, err)
		}

		stats = append(stats, linkStats)
	}

	return stats, nil
}

func diffLinkCounters(
	links []HostPort,
	start []LinkStats,
	end []LinkStats,
) []LinkDelta {
	deltas := make([]LinkDelta, 0, len(links))
	for idx, link := range links {
		deltas = append(
			deltas,
			LinkDelta{
				Namespace: link.Namespace,
				Link:      link.Link,
				Delta: LinkStats{
					TxPackets: subU64(end[idx].TxPackets, start[idx].TxPackets),
					RxPackets: subU64(end[idx].RxPackets, start[idx].RxPackets),
					TxBytes:   subU64(end[idx].TxBytes, start[idx].TxBytes),
					RxBytes:   subU64(end[idx].RxBytes, start[idx].RxBytes),
					TxDrops:   subU64(end[idx].TxDrops, start[idx].TxDrops),
					RxDrops:   subU64(end[idx].RxDrops, start[idx].RxDrops),
				},
			},
		)
	}

	return deltas
}

func subU64(after uint64, before uint64) uint64 {
	if after < before {
		return 0
	}

	return after - before
}

func runTrafficAndAction(
	ctx context.Context,
	testCase Test,
	mtu int,
	settle time.Duration,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) ([]StreamReport, error) {
	if settle <= 0 {
		settle = defaultSettleDuration
	}

	ready := make(chan struct{})
	stop := make(chan struct{})

	type streamOutcome struct {
		reports []StreamReport
		err     error
	}

	done := make(chan streamOutcome, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("stream worker panicked", "panic", rec, "err", errStreamPanic)
				done <- streamOutcome{reports: nil, err: fmt.Errorf("%w: %v", errStreamPanic, rec)}
			}
		}()

		reports, err := host.RunStreams(ctx, testCase.Streams, mtu, ready, stop)
		done <- streamOutcome{reports: reports, err: err}
	}()

	select {
	case <-ready:
	case outcome := <-done:
		return nil, outcome.err
	case <-ctx.Done():
		close(stop)
		<-done
		logger.Error("context canceled waiting for streams", "err", ctx.Err())

		return nil, fmt.Errorf("wait for streams ready: %w", ctx.Err())
	}

	if err := waitDuration(ctx, settle); err != nil {
		close(stop)
		<-done

		return nil, err
	}

	if testCase.Action != nil {
		if err := testCase.Action(ctx, gatewayClient); err != nil {
			logger.Error("test action failed", "test", testCase.ID, "err", err)
			close(stop)
			<-done

			return nil, fmt.Errorf("test action: %w", err)
		}
	}

	if err := waitDuration(ctx, settle); err != nil {
		close(stop)
		<-done

		return nil, err
	}

	close(stop)
	outcome := <-done
	if outcome.err != nil {
		logger.Error("traffic streams failed", "test", testCase.ID, "err", outcome.err)

		return nil, fmt.Errorf("run streams: %w", outcome.err)
	}

	return outcome.reports, nil
}

func waitDuration(ctx context.Context, dur time.Duration) error {
	timer := time.NewTimer(dur)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		slog.Error("settle wait canceled", "err", ctx.Err())

		return fmt.Errorf("settle wait canceled: %w", ctx.Err())
	}
}

func drainRouteEvents(events <-chan RouteEvent) (bool, error) {
	removed := false

	for evt := range events {
		if evt.Err != nil {
			return removed, evt.Err
		}

		if evt.Removed {
			removed = true
		}
	}

	return removed, nil
}

// Evaluate computes the final Result for one
// MTU run from measured stream counts, route
// events, card metric samples, and offload
// verification criteria.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	runSingleMTU (engine.go)
//
// Calls:
//   - Pass, Fail, NotMeasured (types.go)
//   - evaluateOffload (engine.go)
//
// What it does:
//  1. Returns NotMeasured if streams are empty,
//     any stream sent zero packets, or card
//     metrics did not advance.
//  2. Returns Fail if the watched route disappeared
//     or any stream lost or mismatched packets.
//  3. Evaluates testCase.Offload against
//     cardMetrics when configured.
//  4. Returns Pass when every check succeeds.
//
// Example:
//
//	Zero lost packets, matching headers, intact
//	route, advancing card metrics, and verified
//	offload yield pass.
func Evaluate(
	testCase Test,
	mtu int,
	reports []StreamReport,
	routeRemoved bool,
	metricsSamples uint64,
	counters []LinkDelta,
	cardMetrics *CardMetricsReport,
) Result {
	if len(reports) == 0 {
		return NotMeasured(testCase.ID, mtu, "no stream reports collected")
	}

	if !testCase.SkipGateway && metricsSamples == 0 {
		return NotMeasured(testCase.ID, mtu, "card metrics sample sequence did not advance")
	}

	for _, rep := range reports {
		if rep.Sent == 0 {
			return NotMeasured(
				testCase.ID,
				mtu,
				fmt.Sprintf("stream %s sent zero packets", rep.Name),
			)
		}
	}

	reportCopy := cloneCardMetricsReport(cardMetrics)
	cardResCopy := cardResourcesFromReport(reportCopy)

	if routeRemoved {
		res := Fail(
			testCase.ID,
			mtu,
			"watched route disappeared during test",
			reports,
			true,
			metricsSamples,
			counters,
		)
		res.CardMetrics = reportCopy
		res.CardResources = cardResCopy

		return res
	}

	if reason := firstStreamFailure(reports); reason != "" {
		res := Fail(testCase.ID, mtu, reason, reports, false, metricsSamples, counters)
		res.CardMetrics = reportCopy
		res.CardResources = cardResCopy

		return res
	}

	if testCase.Offload != nil {
		if reportCopy == nil {
			return NotMeasured(
				testCase.ID,
				mtu,
				"card metrics report unavailable for offload check",
			)
		}

		status, reason := evaluateOffload(testCase.Offload, reportCopy)
		switch status {
		case StatusNotMeasured:
			res := NotMeasured(testCase.ID, mtu, reason)
			res.Streams = reports
			res.MetricsSamples = metricsSamples
			res.HostCounters = counters
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy

			return res
		case StatusFail:
			res := Fail(testCase.ID, mtu, reason, reports, false, metricsSamples, counters)
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy

			return res
		case StatusPass:
		}
	}

	res := Pass(testCase.ID, mtu, reports, metricsSamples, counters)
	res.CardMetrics = reportCopy
	res.CardResources = cardResCopy

	return res
}

// EvaluateThroughput computes the final Result
// for one throughput MTU run from measured
// iperf3 rates, route events, card metrics, and
// offload criteria.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	runSingleMTU (engine.go)
//
// Calls:
//   - Fail, NotMeasured (types.go)
//   - evaluateOffload (engine.go)
//
// What it does:
//  1. Returns NotMeasured if throughput is nil,
//     DurationSeconds <= 0, TotalMbps <= 0, or
//     card metrics did not advance when gateway
//     checks are active.
//  2. Returns Fail if the watched route
//     disappeared during the run.
//  3. Evaluates testCase.Offload against
//     cardMetrics when configured.
//  4. Returns StatusPass with the throughput
//     report attached.
//
// Example:
//
//	A SkipGateway bridge-ceiling run measuring
//	36900 Mbps returns StatusPass even with
//	metricsSamples == 0.
func EvaluateThroughput(
	testCase Test,
	mtu int,
	throughput *ThroughputReport,
	routeRemoved bool,
	metricsSamples uint64,
	counters []LinkDelta,
	cardMetrics *CardMetricsReport,
) Result {
	if throughput == nil || throughput.DurationSeconds <= 0 || throughput.TotalMbps <= 0 {
		return NotMeasured(testCase.ID, mtu, "no throughput measurements recorded")
	}

	if !testCase.SkipGateway && metricsSamples == 0 {
		return NotMeasured(testCase.ID, mtu, "card metrics sample sequence did not advance")
	}

	tpCopy := *throughput
	reportCopy := cloneCardMetricsReport(cardMetrics)
	cardResCopy := cardResourcesFromReport(reportCopy)

	if routeRemoved {
		res := Fail(
			testCase.ID,
			mtu,
			"watched route disappeared during test",
			nil,
			true,
			metricsSamples,
			counters,
		)
		res.CardMetrics = reportCopy
		res.CardResources = cardResCopy
		res.Throughput = &tpCopy

		return res
	}

	if testCase.Offload != nil {
		if reportCopy == nil {
			return NotMeasured(
				testCase.ID,
				mtu,
				"card metrics report unavailable for offload check",
			)
		}

		status, reason := evaluateOffload(testCase.Offload, reportCopy)
		switch status {
		case StatusNotMeasured:
			res := NotMeasured(testCase.ID, mtu, reason)
			res.MetricsSamples = metricsSamples
			res.HostCounters = counters
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy
			res.Throughput = &tpCopy

			return res
		case StatusFail:
			res := Fail(testCase.ID, mtu, reason, nil, false, metricsSamples, counters)
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy
			res.Throughput = &tpCopy

			return res
		case StatusPass:
		}
	}

	return Result{
		TestID:         testCase.ID,
		MTU:            mtu,
		Status:         StatusPass,
		Reason:         "",
		Streams:        nil,
		RouteRemoved:   false,
		MetricsSamples: metricsSamples,
		HostCounters:   counters,
		CardMetrics:    reportCopy,
		Throughput:     &tpCopy,
		HostResources:  nil,
		CardResources:  cardResCopy,
	}
}

func cardResourcesFromReport(report *CardMetricsReport) *CardResourceReport {
	if report == nil || report.After.CardResources == nil {
		return nil
	}

	copied := *report.After.CardResources
	copied.CPUCores = slices.Clone(report.After.CardResources.CPUCores)
	copied.PMDThreads = slices.Clone(report.After.CardResources.PMDThreads)

	return &copied
}

func cloneCardMetricsReport(cardMetrics *CardMetricsReport) *CardMetricsReport {
	if cardMetrics == nil {
		return nil
	}

	copied := buildCardMetricsReport(cardMetrics.Before, cardMetrics.After)
	copied.OffloadVerified = cardMetrics.OffloadVerified
	copied.FailureReason = cardMetrics.FailureReason

	return copied
}

func firstStreamFailure(reports []StreamReport) string {
	for _, rep := range reports {
		if rep.SendErrors > 0 || rep.Lost > 0 || rep.WrongSrc > 0 ||
			rep.WrongDst > 0 || rep.WrongTTL > 0 || rep.PortChanged > 0 {
			return fmt.Sprintf(
				"stream %s: send_err=%d lost=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d port_chg=%d",
				rep.Name,
				rep.SendErrors,
				rep.Lost,
				rep.WrongSrc,
				rep.WrongDst,
				rep.WrongTTL,
				rep.PortChanged,
			)
		}
	}

	return ""
}

func evaluateOffload(check *OffloadCheck, report *CardMetricsReport) (Status, string) {
	after := report.After

	if check.RequireOffloadedFlows && !after.DPFlowsOffloadedMeasured {
		report.OffloadVerified = false
		report.FailureReason = "dp_flows_offloaded not measured"

		return StatusNotMeasured, report.FailureReason
	}

	if check.MinChipSharePercent > 0 && !after.ChipShareMeasured {
		report.OffloadVerified = false
		report.FailureReason = "chip_share_percent not measured"

		return StatusNotMeasured, report.FailureReason
	}

	if check.RequireOffloadedFlows && after.DPFlowsOffloaded == 0 {
		report.OffloadVerified = false
		report.FailureReason = fmt.Sprintf(
			"offloaded datapath flows = 0 (total=%d software=%d)",
			after.DPFlowsTotal,
			after.DPFlowsSoftware,
		)

		return StatusFail, report.FailureReason
	}

	if check.MinChipSharePercent > 0 && after.ChipSharePercent < check.MinChipSharePercent {
		report.OffloadVerified = false
		report.FailureReason = fmt.Sprintf(
			"chip_share_percent = %d, below minimum %d",
			after.ChipSharePercent,
			check.MinChipSharePercent,
		)

		return StatusFail, report.FailureReason
	}

	if after.StuckDropFlowsMeasured && after.StuckDropFlows > check.MaxStuckDropFlows {
		report.OffloadVerified = false
		report.FailureReason = fmt.Sprintf(
			"stuck_drop_flows = %d, exceeds maximum %d",
			after.StuckDropFlows,
			check.MaxStuckDropFlows,
		)

		return StatusFail, report.FailureReason
	}

	unexpected := unexpectedAlerts(after.ActiveAlerts, check.AllowAlerts)
	if len(unexpected) > 0 {
		report.OffloadVerified = false
		report.FailureReason = "unexpected active alerts: " + strings.Join(unexpected, ", ")

		return StatusFail, report.FailureReason
	}

	report.OffloadVerified = true
	report.FailureReason = ""

	return StatusPass, ""
}

func unexpectedAlerts(active []string, allowed []string) []string {
	var unexpected []string

	for _, alert := range active {
		if !slices.Contains(allowed, alert) {
			unexpected = append(unexpected, alert)
		}
	}

	return unexpected
}
