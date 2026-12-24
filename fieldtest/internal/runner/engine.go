package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

const (
	defaultSettleDuration = 5 * time.Second
	restoreTimeout        = 30 * time.Second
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
//   - prepareGateway (engine.go)
//   - runSingleMTU (engine.go)
//
// What it does:
//  1. Verifies the management route avoids test
//     interfaces and installs tc.NetworkJSON with
//     a deferred restore.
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

	cleanup, err := prepareGateway(ctx, testCase, opts, host, gatewayClient, logger)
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

func prepareGateway(
	ctx context.Context,
	testCase Test,
	opts RunOptions,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) (func(), error) {
	forbidden := make([]string, 0, len(opts.Links))
	for _, link := range opts.Links {
		forbidden = append(forbidden, link.Link)
	}

	if err := host.VerifyMgmtRoute(opts.GatewayHost, forbidden); err != nil {
		logger.Error("management route check failed", "host", opts.GatewayHost, "err", err)

		return nil, fmt.Errorf("verify management route: %w", err)
	}

	previous, err := gatewayClient.InstallNetwork(ctx, testCase.NetworkJSON)
	if err != nil {
		logger.Error("install network.json failed", "err", err)

		return nil, fmt.Errorf("install network.json: %w", err)
	}

	restore := func() {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
		defer cancel()

		if restoreErr := gatewayClient.RestoreNetwork(restoreCtx, previous); restoreErr != nil {
			logger.Error("restore network.json failed", "err", restoreErr)
		}
	}

	if err := verifyLoadedHash(ctx, testCase.NetworkJSON, gatewayClient, logger); err != nil {
		restore()

		return nil, err
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		logger.Error("gateway health check failed", "err", err)
		restore()

		return nil, fmt.Errorf("wait gateway healthy: %w", err)
	}

	return restore, nil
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
) (uint64, error) {
	waitCtx, cancel := context.WithTimeout(ctx, metricsWaitTimeout)
	defer cancel()

	firstSeq, err := gatewayClient.CardMetricsSeq(waitCtx)
	if err != nil {
		logger.Error("read card metrics sequence failed", "err", err)

		return 0, fmt.Errorf("read card metrics: %w", err)
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-waitCtx.Done():
			logger.Error("card metrics stalled", "seq", firstSeq, "err", errMetricsStalled)

			return 0, errMetricsStalled
		case <-ticker.C:
			nextSeq, pollErr := gatewayClient.CardMetricsSeq(waitCtx)
			if pollErr != nil {
				continue
			}

			if nextSeq > firstSeq {
				return nextSeq - firstSeq, nil
			}
		}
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
	restoreMTUs, err := applyLinkMTUs(opts.Links, mtu, host, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}
	defer restoreMTUs()

	if err := verifyLinkSpeeds(opts.Links, host, logger); err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	startCounters, err := readLinkCounters(opts.Links, host, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	preSamples, err := waitMetricsAdvance(ctx, gatewayClient, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	routeEvents, err := host.WatchRoute(watchCtx, testCase.WatchNS, testCase.WatchedRoute)
	if err != nil {
		logger.Error("watch route failed", "route", testCase.WatchedRoute, "err", err)

		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	reports, err := runTrafficAndAction(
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

	endCounters, err := readLinkCounters(opts.Links, host, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	postSamples, err := waitMetricsAdvance(ctx, gatewayClient, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	cancelWatch()
	routeRemoved, routeErr := drainRouteEvents(routeEvents)
	if routeErr != nil {
		logger.Error("route watcher stopped unexpectedly", "err", routeErr)

		return NotMeasured(testCase.ID, mtu, routeErr.Error())
	}

	deltas := diffLinkCounters(opts.Links, startCounters, endCounters)

	return Evaluate(testCase, mtu, reports, routeRemoved, preSamples+postSamples, deltas)
}

func applyLinkMTUs(
	links []LinkTarget,
	mtu int,
	host Host,
	logger *slog.Logger,
) (func(), error) {
	type savedMTU struct {
		target LinkTarget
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

func verifyLinkSpeeds(links []LinkTarget, host Host, logger *slog.Logger) error {
	for _, link := range links {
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
	links []LinkTarget,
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
	links []LinkTarget,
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
// events, and card metric samples.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	runSingleMTU (engine.go)
//
// Calls:
//   - Pass, Fail, NotMeasured (types.go)
//
// What it does:
//  1. Returns NotMeasured if streams are empty,
//     any stream sent zero packets, or card
//     metrics did not advance.
//  2. Returns Fail if the watched route disappeared
//     or any stream lost or mismatched packets.
//  3. Returns Pass when every check succeeds.
//
// Example:
//
//	Zero lost packets, matching headers, intact
//	route, and advancing card metrics yield pass.
func Evaluate(
	testCase Test,
	mtu int,
	reports []StreamReport,
	routeRemoved bool,
	metricsSamples uint64,
	counters []LinkDelta,
) Result {
	if len(reports) == 0 {
		return NotMeasured(testCase.ID, mtu, "no stream reports collected")
	}

	if metricsSamples == 0 {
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

	if routeRemoved {
		return Fail(
			testCase.ID,
			mtu,
			"watched route disappeared during test",
			reports,
			true,
			metricsSamples,
			counters,
		)
	}

	for _, rep := range reports {
		if rep.SendErrors > 0 || rep.Lost > 0 || rep.WrongSrc > 0 ||
			rep.WrongDst > 0 || rep.WrongTTL > 0 || rep.PortChanged > 0 {
			reason := fmt.Sprintf(
				"stream %s: send_err=%d lost=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d port_chg=%d",
				rep.Name,
				rep.SendErrors,
				rep.Lost,
				rep.WrongSrc,
				rep.WrongDst,
				rep.WrongTTL,
				rep.PortChanged,
			)

			return Fail(testCase.ID, mtu, reason, reports, false, metricsSamples, counters)
		}
	}

	return Pass(testCase.ID, mtu, reports, metricsSamples, counters)
}
