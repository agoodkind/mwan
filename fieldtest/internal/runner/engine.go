package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

const (
	defaultSettleDuration = 5 * time.Second
	restoreTimeout        = 2 * time.Minute
	hashWaitTimeout       = 30 * time.Second
	metricsWaitTimeout    = 15 * time.Second
	pollInterval          = 250 * time.Millisecond
	vxlanHeaderOverhead   = 50
)

var (
	errLoadedHashMismatch = errors.New("loaded network hash mismatch")
	errZeroLinkSpeed      = errors.New("link speed is zero")
	errStreamPanic        = errors.New("stream worker panicked")
	errRouteWatcherPanic  = errors.New("route watcher panicked")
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
	for mtuIdx, mtu := range mtus {
		if ctx.Err() != nil {
			results = append(results, NotMeasured(testCase.ID, mtu, "canceled before start"))

			break
		}

		if setup := testCase.prepareMTU; setup != nil {
			if err := setup(ctx, gatewayClient, testCase.Gateway, mtu); err != nil {
				logger.Error("MTU setup failed", "test", testCase.ID, "mtu", mtu, "err", err)
				results = append(results, NotMeasured(testCase.ID, mtu, err.Error()))

				continue
			}
		}

		res := runSingleMTU(ctx, testCase, mtu, mtuIdx, opts, host, gatewayClient, logger)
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
		logger.Info("restoring test baseline", "test", testCase.ID)

		for _, undo := range slices.Backward(undos) {
			undoCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
			if err := undo(undoCtx); err != nil {
				logger.Error("undo setup step failed", "test", testCase.ID, "err", err)
			}

			cancel()
		}

		logger.Info("restored test baseline", "test", testCase.ID)
	}

	if err := prepareSteps(ctx, testCase, opts, host, gatewayClient, logger, addUndo); err != nil {
		cleanup()

		return nil, err
	}

	return cleanup, nil
}

func validateTestCase(testCase Test, logger *slog.Logger) ([]string, error) {
	forbidden := make([]string, 0, len(testCase.Ports))
	for _, port := range testCase.Ports {
		if err := ValidateHostPort(port); err != nil {
			logger.Error("invalid host port", "test", testCase.ID, "link", port.Link, "err", err)

			return nil, fmt.Errorf("validate host port %s: %w", port.Link, err)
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

			return nil, fmt.Errorf("validate stream %s DSCP: %w", stream.Name, err)
		}
	}

	return forbidden, nil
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
	forbidden, err := validateTestCase(testCase, logger)
	if err != nil {
		return err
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

	if testCase.DHCPv4Server != nil {
		undo, err = host.StartDHCPv4Server(ctx, *testCase.DHCPv4Server)
		addUndo(undo)

		if err != nil {
			logger.Error("start DHCPv4 server failed", "test", testCase.ID, "err", err)

			return fmt.Errorf("start DHCPv4 server: %w", err)
		}
	}

	if testCase.DHCPv6Server != nil {
		undo, err = host.StartDHCPv6Server(ctx, *testCase.DHCPv6Server)
		addUndo(undo)

		if err != nil {
			logger.Error("start DHCPv6 server failed", "test", testCase.ID, "err", err)

			return fmt.Errorf("start DHCPv6 server: %w", err)
		}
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

	logger.Info("gateway config installed and healthy", "test", testCase.ID)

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

type routeWatcher struct {
	mu        sync.Mutex
	removed   bool
	removedAt time.Time
	err       error
	done      chan struct{}
}

func startRouteWatcher(events <-chan RouteEvent) *routeWatcher {
	watcher := &routeWatcher{
		mu:        sync.Mutex{},
		removed:   false,
		removedAt: time.Time{},
		err:       nil,
		done:      make(chan struct{}),
	}

	go func() {
		defer close(watcher.done)
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("route watcher panicked", "panic", rec, "err", errRouteWatcherPanic)
			}
		}()

		for evt := range events {
			if evt.Err != nil {
				watcher.mu.Lock()
				if watcher.err == nil {
					watcher.err = evt.Err
				}

				watcher.mu.Unlock()

				continue
			}

			if evt.Removed {
				now := time.Now()
				watcher.mu.Lock()
				if !watcher.removed {
					watcher.removed = true
					watcher.removedAt = now
				}

				watcher.mu.Unlock()
			}
		}
	}()

	return watcher
}

func (w *routeWatcher) wait() (bool, time.Time, error) {
	if w == nil {
		return false, time.Time{}, nil
	}

	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()

	return w.removed, w.removedAt, w.err
}

type mtuMonitor struct {
	preSamples    uint64
	beforeMetrics CardMetricsSample
	cancelWatch   context.CancelFunc
	routeWatcher  *routeWatcher
}

func shouldDeferRouteWatch(testCase Test) bool {
	return !testCase.SkipGateway &&
		len(testCase.Streams) > 0 &&
		testCase.Action != nil &&
		testCase.ActionBeforeTraffic &&
		testCase.WatchAfterAction
}

func waitRequiredRoutes(
	ctx context.Context,
	testCase Test,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) error {
	if !testCase.SkipGateway && len(testCase.RequiredRoutes) > 0 {
		if err := waitBGPEstablished(
			ctx,
			testCase.RequiredRoutes,
			gatewayClient,
			logger,
		); err != nil {
			return err
		}
	}

	for _, route := range testCase.RequiredRoutes {
		if err := host.WaitRoute(ctx, testCase.WatchNS, route); err != nil {
			logger.Error("wait required route failed", "route", route, "err", err)

			return fmt.Errorf("wait route %s: %w", route, err)
		}
	}

	return nil
}

func (m *mtuMonitor) startRouteWatch(
	ctx context.Context,
	testCase Test,
	host Host,
	logger *slog.Logger,
) error {
	watchCtx, cancelWatch := context.WithCancel(ctx)
	routeEvents, err := host.WatchRoute(watchCtx, testCase.WatchNS, testCase.WatchedRoute)
	if err != nil {
		cancelWatch()
		logger.Error("watch route failed", "route", testCase.WatchedRoute, "err", err)

		return fmt.Errorf("watch route %s: %w", testCase.WatchedRoute, err)
	}

	m.cancelWatch = cancelWatch
	m.routeWatcher = startRouteWatcher(routeEvents)

	return nil
}

func (m *mtuMonitor) stopWatch() {
	if m != nil && m.cancelWatch != nil {
		m.cancelWatch()
	}
}

func startMTUMonitor(
	ctx context.Context,
	testCase Test,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) (*mtuMonitor, error) {
	var emptySample CardMetricsSample
	mon := &mtuMonitor{
		preSamples:    0,
		beforeMetrics: emptySample,
		cancelWatch:   func() {},
		routeWatcher:  nil,
	}

	if testCase.SkipGateway {
		return mon, nil
	}

	if err := gatewayClient.FlushDatapathFlows(ctx); err != nil {
		logger.Error("flush stale datapath flows failed", "test", testCase.ID, "err", err)

		return nil, fmt.Errorf("flush stale datapath flows: %w", err)
	}

	preSamples, beforeMetrics, err := waitMetricsAdvance(ctx, gatewayClient, logger)
	if err != nil {
		return nil, err
	}

	mon.preSamples = preSamples
	mon.beforeMetrics = beforeMetrics

	if err := waitRequiredRoutes(ctx, testCase, host, gatewayClient, logger); err != nil {
		return nil, err
	}

	logger.Info("BGP routes ready", "test", testCase.ID, "routes", len(testCase.RequiredRoutes))

	if shouldDeferRouteWatch(testCase) {
		return mon, nil
	}

	if err := mon.startRouteWatch(ctx, testCase, host, logger); err != nil {
		return nil, err
	}

	return mon, nil
}

// A test that requires proof of hardware forwarding needs one inspection
// after traffic. Periodic samples report totals without listing each flow.
type offloadInspector interface {
	InspectOffload(ctx context.Context, sample *CardMetricsSample) error
}

func finishMTUMonitor(
	ctx context.Context,
	testCase Test,
	mon *mtuMonitor,
	origin time.Time,
	intermediateSamples []CardMetricsSample,
	gatewayClient Gateway,
	logger *slog.Logger,
) (uint64, bool, time.Duration, *CardMetricsReport, error) {
	if testCase.SkipGateway {
		return 0, false, 0, nil, nil
	}

	postSamples, afterMetrics, err := waitMetricsAdvance(ctx, gatewayClient, logger)
	if err != nil {
		return 0, false, 0, nil, err
	}

	inspector, canInspect := gatewayClient.(offloadInspector)
	if canInspect && testCase.Offload != nil && testCase.Offload.RequireOffloadedFlows &&
		!afterMetrics.DPFlowsOffloadedMeasured {
		if err := inspector.InspectOffload(ctx, &afterMetrics); err != nil {
			logger.Error("Inspect hardware forwarding after traffic", "err", err)

			return 0, false, 0, nil, fmt.Errorf("inspect hardware forwarding: %w", err)
		}
	}

	mon.stopWatch()
	routeRemoved, removedAt, routeErr := mon.routeWatcher.wait()
	if routeErr != nil {
		logger.Error("route watcher stopped unexpectedly", "err", routeErr)

		return 0, false, 0, nil, routeErr
	}

	var routeRemovedAfter time.Duration
	if routeRemoved && !removedAt.IsZero() && !origin.IsZero() {
		routeRemovedAfter = max(removedAt.Sub(origin), 0)
	}

	cardMetrics := buildCardMetricsReportFromSamples(
		mon.beforeMetrics,
		intermediateSamples,
		afterMetrics,
	)

	return mon.preSamples + postSamples, routeRemoved, routeRemovedAfter, cardMetrics, nil
}

func runSingleMTU(
	ctx context.Context,
	testCase Test,
	mtu int,
	mtuIdx int,
	opts RunOptions,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) Result {
	logger.Info("starting MTU run", "test", testCase.ID, "mtu", mtu)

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

	startResources, err := readHostResourceSnapshot(host, testCase.ID, "start", logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	mon, err := startMTUMonitor(ctx, testCase, host, gatewayClient, logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}
	defer mon.stopWatch()

	if testCase.ActionCleanup != nil {
		defer runActionCleanup(ctx, testCase, host, gatewayClient, logger)
	}

	reports, throughput, origin, cardTimeline, cardSamples, err := runMTUTrafficWithProgress(
		ctx,
		testCase,
		mtu,
		mtuIdx,
		opts.Settle,
		mon,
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

	endResources, err := readHostResourceSnapshot(host, testCase.ID, "end", logger)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	totalSamples, routeRemoved, routeRemovedAfter, cardMetrics, err := finishMTUMonitor(
		ctx,
		testCase,
		mon,
		origin,
		cardSamples,
		gatewayClient,
		logger,
	)
	if err != nil {
		return NotMeasured(testCase.ID, mtu, err.Error())
	}

	deltas := diffLinkCounters(testCase.Ports, startCounters, endCounters)
	hostResources := ComputeHostResourceReport(startResources, endResources)

	res := buildMTUResult(
		testCase,
		mtu,
		reports,
		throughput,
		routeRemoved,
		routeRemovedAfter,
		totalSamples,
		deltas,
		cardMetrics,
	)
	res.HostResources = &hostResources
	res.CardMetricsTimeline = cardTimeline

	logger.Info("finished MTU run", "test", testCase.ID, "mtu", mtu, "status", res.Status)

	return res
}

func buildMTUResult(
	testCase Test,
	mtu int,
	reports []StreamReport,
	throughput *ThroughputReport,
	routeRemoved bool,
	routeRemovedAfter time.Duration,
	totalSamples uint64,
	deltas []LinkDelta,
	cardMetrics *CardMetricsReport,
) Result {
	if testCase.Throughput != nil {
		res := EvaluateThroughput(
			testCase,
			mtu,
			throughput,
			routeRemoved,
			totalSamples,
			deltas,
			cardMetrics,
		)
		res.RouteRemovedAfter = routeRemovedAfter

		return res
	}

	return Evaluate(
		testCase,
		mtu,
		reports,
		routeRemoved,
		routeRemovedAfter,
		totalSamples,
		deltas,
		cardMetrics,
	)
}

func executeMTUTraffic(
	ctx context.Context,
	testCase Test,
	mtu int,
	mtuIdx int,
	settle time.Duration,
	mon *mtuMonitor,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) ([]StreamReport, *ThroughputReport, time.Time, error) {
	if testCase.Throughput != nil {
		return runThroughputWithPreAction(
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
	}

	if len(testCase.Streams) == 0 && testCase.Action != nil {
		logger.Info("starting test action", "test", testCase.ID)

		origin := time.Now()
		if err := testCase.Action(ctx, host, gatewayClient); err != nil {
			logger.Error("test action failed", "test", testCase.ID, "err", err)

			return nil, nil, time.Time{}, fmt.Errorf("test action: %w", err)
		}

		logger.Info("finished test action", "test", testCase.ID)

		return nil, nil, origin, nil
	}

	reports, origin, err := runTrafficAndAction(
		ctx,
		testCase,
		mtu,
		settle,
		mon,
		host,
		gatewayClient,
		logger,
	)
	if err != nil {
		return nil, nil, time.Time{}, err
	}

	return reports, nil, origin, nil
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
		setTo  int
	}

	saved := make([]savedMTU, 0, len(links))
	restoreItem := func(item savedMTU) {
		if _, err := host.SetMTU(item.target.Namespace, item.target.Link, item.prev); err != nil {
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
	restore := func() {
		// Lower child (tunnel and VLAN) MTUs before lowering parent MTUs, then
		// restore parent MTUs before raising child MTUs so Linux never rejects
		// a child link MTU that exceeds its parent link MTU.
		isChild := func(port HostPort) bool {
			return port.Tunnel != nil || port.VLANID > 0
		}

		for _, item := range slices.Backward(saved) {
			if isChild(item.target) && item.prev < item.setTo {
				restoreItem(item)
			}
		}

		for _, item := range slices.Backward(saved) {
			if !isChild(item.target) {
				restoreItem(item)
			}
		}

		for _, item := range slices.Backward(saved) {
			if isChild(item.target) && item.prev >= item.setTo {
				restoreItem(item)
			}
		}
	}

	for _, link := range links {
		targetMTU := mtu
		if link.Tunnel != nil {
			if link.Tunnel.Type != "vxlan" || mtu <= vxlanHeaderOverhead {
				continue
			}

			targetMTU = mtu - vxlanHeaderOverhead
		}

		prev, err := host.SetMTU(link.Namespace, link.Link, targetMTU)
		if err != nil {
			logger.Error(
				"set link MTU failed",
				"ns",
				link.Namespace,
				"link",
				link.Link,
				"mtu",
				targetMTU,
				"err",
				err,
			)
			restore()

			return nil, fmt.Errorf("set MTU on %s/%s: %w", link.Namespace, link.Link, err)
		}

		saved = append(saved, savedMTU{target: link, prev: prev, setTo: targetMTU})
	}

	return restore, nil
}

func verifyLinkSpeeds(links []HostPort, host Host, logger *slog.Logger) error {
	for _, link := range links {
		if link.VLANID > 0 || link.Tunnel != nil {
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

func runThroughputWithPreAction(
	ctx context.Context,
	testCase Test,
	mtu int,
	mtuIdx int,
	settle time.Duration,
	mon *mtuMonitor,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) ([]StreamReport, *ThroughputReport, time.Time, error) {
	if testCase.Action != nil && testCase.ActionBeforeTraffic {
		if settle <= 0 {
			settle = defaultSettleDuration
		}

		if _, err := runPreTrafficAction(
			ctx,
			testCase,
			settle,
			mon,
			host,
			gatewayClient,
			logger,
		); err != nil {
			return nil, nil, time.Time{}, err
		}
	}

	origin := time.Now()
	throughput, err := runThroughputSpec(ctx, *testCase.Throughput, mtu, mtuIdx, host, logger)
	if err != nil {
		logger.Error("run throughput failed", "test", testCase.ID, "err", err)

		return nil, nil, time.Time{}, fmt.Errorf("run throughput: %w", err)
	}

	return nil, &throughput, origin, nil
}

func runActionCleanup(
	ctx context.Context,
	testCase Test,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
	defer cancel()

	logger.Info("starting test action cleanup", "test", testCase.ID)

	if err := testCase.ActionCleanup(cleanupCtx, host, gatewayClient); err != nil {
		logger.Error("test action cleanup failed", "test", testCase.ID, "err", err)

		return
	}

	logger.Info("finished test action cleanup", "test", testCase.ID)
}

func runPreTrafficAction(
	ctx context.Context,
	testCase Test,
	settle time.Duration,
	mon *mtuMonitor,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) (time.Time, error) {
	if testCase.Action == nil || !testCase.ActionBeforeTraffic {
		return time.Time{}, nil
	}

	logger.Info("starting test action", "test", testCase.ID)

	preOrigin := time.Now()
	if err := testCase.Action(ctx, host, gatewayClient); err != nil {
		logger.Error("test action failed", "test", testCase.ID, "err", err)

		return time.Time{}, fmt.Errorf("test action: %w", err)
	}

	logger.Info("finished test action", "test", testCase.ID)

	if err := waitDuration(ctx, settle); err != nil {
		return time.Time{}, err
	}

	if !shouldDeferRouteWatch(testCase) {
		return preOrigin, nil
	}

	if err := waitRequiredRoutes(ctx, testCase, host, gatewayClient, logger); err != nil {
		return time.Time{}, err
	}

	if err := mon.startRouteWatch(ctx, testCase, host, logger); err != nil {
		return time.Time{}, err
	}

	return preOrigin, nil
}

func runTrafficAndAction(
	ctx context.Context,
	testCase Test,
	mtu int,
	settle time.Duration,
	mon *mtuMonitor,
	host Host,
	gatewayClient Gateway,
	logger *slog.Logger,
) ([]StreamReport, time.Time, error) {
	if settle <= 0 {
		settle = defaultSettleDuration
	}

	preOrigin, err := runPreTrafficAction(ctx, testCase, settle, mon, host, gatewayClient, logger)
	if err != nil {
		return nil, time.Time{}, err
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
		return nil, time.Time{}, outcome.err
	case <-ctx.Done():
		close(stop)
		<-done
		logger.Error("context canceled waiting for streams", "err", ctx.Err())

		return nil, time.Time{}, fmt.Errorf("wait for streams ready: %w", ctx.Err())
	}

	origin := preOrigin
	if origin.IsZero() {
		origin = time.Now()
	}

	if !testCase.ActionBeforeTraffic {
		if err := waitDuration(ctx, settle); err != nil {
			close(stop)
			<-done

			return nil, time.Time{}, err
		}

		if testCase.Action != nil {
			logger.Info("starting test action", "test", testCase.ID)

			origin = time.Now()
			if err := testCase.Action(ctx, host, gatewayClient); err != nil {
				logger.Error("test action failed", "test", testCase.ID, "err", err)
				close(stop)
				<-done

				return nil, time.Time{}, fmt.Errorf("test action: %w", err)
			}

			logger.Info("finished test action", "test", testCase.ID)
		}
	}

	if err := waitDuration(ctx, settle); err != nil {
		close(stop)
		<-done

		return nil, time.Time{}, err
	}

	close(stop)
	outcome := <-done
	if outcome.err != nil {
		logger.Error("traffic streams failed", "test", testCase.ID, "err", outcome.err)

		return nil, time.Time{}, fmt.Errorf("run streams: %w", outcome.err)
	}

	return outcome.reports, origin, nil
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

func readHostResourceSnapshot(
	host Host,
	testID string,
	phase string,
	logger *slog.Logger,
) (HostResourceSnapshot, error) {
	snapshot, err := host.ResourceSnapshot()
	if err != nil {
		logger.Error(
			fmt.Sprintf("read %s host resources failed", phase),
			"test",
			testID,
			"err",
			err,
		)

		return HostResourceSnapshot{}, fmt.Errorf("read %s host resources: %w", phase, err)
	}

	return snapshot, nil
}
