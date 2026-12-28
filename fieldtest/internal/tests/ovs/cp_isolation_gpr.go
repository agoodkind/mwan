package ovs

// OVS-DOCA control-plane isolation test (MWAN-779) verifies that host
// isolation settings (max-idle >= 60000, pmd-cpu-mask=0xc0,
// gpr-mode=all-ports, and n_rxq=2 on p0 and p1) keep ARP/NDP neighbor state,
// BGP sessions, gRPC health, and OVS-DOCA hardware offload healthy across a
// 45-second uncapped reverse IPv4 UDP flood from isp to probe at MTU 1500 and
// MTU 1600. The 45-second flood crosses Linux's 15-to-45-second neighbor
// refresh window while offsetting iperf3 ports per MTU pass to avoid
// TIME_WAIT collisions.
//
// Example:
//
//	Running ovs-control-plane-isolation-max-idle-gpr reads max-idle,
//	pmd-cpu-mask, gpr-mode, and p0/p1 n_rxq from the card, runs a 45-second
//	uncapped reverse IPv4 UDP flood on port 5260 at MTU 1500 and port 5270
//	at MTU 1600, continuously probes BGP, provider health, route stability,
//	and card metrics, checks zero CQE ERR or ovs_rcu blocked warnings, and
//	verifies steady-state dual-stack hardware offload.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/cp_isolation_network.json
var cpIsolationNetworkJSON []byte

const (
	cpIsolationID               = "ovs-control-plane-isolation-max-idle-gpr"
	ovsKeyMaxIdle               = "max-idle"
	ovsKeyGPRMode               = "gpr-mode"
	ovsKeyNRXQ                  = "n_rxq"
	ovsPortP0                   = "p0"
	ovsPortP1                   = "p1"
	cpIsolationMinMaxIdle       = 60000
	cpIsolationWantPMDMask      = "0xc0"
	cpIsolationWantGPRMode      = "all-ports"
	cpIsolationWantNRXQ         = 2
	cpIsolationFloodDuration    = 45 * time.Second
	cpIsolationFloodGrace       = 30 * time.Second
	cpIsolationFloodTimeout     = cpIsolationFloodDuration + cpIsolationFloodGrace
	cpIsolationProbeInterval    = 1 * time.Second
	cpIsolationProgressInterval = 5 * time.Second
	cpIsolationBaseUDPPort      = 5260
	cpIsolationPassPortStride   = 10
	portCPIsolationProbeV4      = 46841
	portCPIsolationISPV4        = 47841
	portCPIsolationProbeV6      = 46842
	portCPIsolationISPV6        = 47842
	portCPIsolationProbeV6In    = 46843
	portCPIsolationISPV6In      = 47843
)

var (
	errCPIsolationSettingInvalid = errors.New(
		"host OVS-DOCA control-plane isolation setting missing or misconfigured",
	)
	errCPIsolationNoTraffic = errors.New(
		"control-plane isolation reverse UDP flood recorded zero Mbps or PPS",
	)
	errCPIsolationBGPUnhealthy = errors.New(
		"BGP lost announcing or established state during reverse UDP flood",
	)
	errCPIsolationRouteRemoved = errors.New("default route disappeared during reverse UDP flood")
	errCPIsolationNeighborMiss = errors.New(
		"gateway neighbor or table-0 MAC refresh occurred during reverse UDP flood",
	)
	errCPIsolationOVSStallSignals = errors.New(
		"OVS-DOCA logged CQE ERR or ovs_rcu blocked warnings during reverse UDP flood",
	)
	errCPIsolationOffloadFailed = errors.New(
		"hardware offload check failed during reverse UDP flood",
	)
	errCPIsolationProbeFailed = errors.New(
		"control-plane probe failed during reverse UDP flood",
	)
)

type cpIsolationSettings struct {
	maxIdle int
	pmdMask string
	gprMode string
	rxqP0   int
	rxqP1   int
}

type cpIsolationTiming struct {
	probeInterval    time.Duration
	progressInterval time.Duration
	after            func(ctx context.Context, dur time.Duration) error
	now              func() time.Time
}

type cpIsolationProbeState struct {
	passIdx      int
	mtu          int
	port         int
	startTime    time.Time
	lastProgress time.Time
	baseline     runner.CardMetricsSample
	routeEvents  <-chan runner.RouteEvent
}

type cpIsolationProbeResult struct {
	latencies    []time.Duration
	samples      int
	latest       runner.CardMetricsSample
	hasSample    bool
	lastBGP      runner.BGPStatus
	routeRemoved bool
	err          error
}

func defaultCPIsolationTiming() cpIsolationTiming {
	return cpIsolationTiming{
		probeInterval:    cpIsolationProbeInterval,
		progressInterval: cpIsolationProgressInterval,
		after:            sleepWithContext,
		now:              time.Now,
	}
}

func cpIsolationPassMTU(passIdx int) int {
	if passIdx == 0 {
		return mtuStandard
	}

	return mtuJumbo
}

func cpIsolationUDPPort(passIdx int) int {
	return cpIsolationBaseUDPPort + passIdx*cpIsolationPassPortStride
}

// ControlPlaneIsolationMaxIdleGPR returns the
// ovs-control-plane-isolation-max-idle-gpr P0 scenario definition (MWAN-779).
//
// Callstack: cli > tests > [ovs-control-plane-isolation-max-idle-gpr]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newCPIsolationAction (cp_isolation_gpr.go)
//
// Example:
//
//	The returned Test has ID "ovs-control-plane-isolation-max-idle-gpr" and
//	verifies OVS-DOCA control-plane isolation across a 45-second reverse IPv4
//	UDP flood at MTU 1500 and MTU 1600.
func ControlPlaneIsolationMaxIdleGPR() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: cpIsolationID,
		summary: "Verify OVS-DOCA control-plane isolation (max-idle >= 60000, " +
			"pmd-cpu-mask=0xc0, gpr-mode=all-ports, n_rxq=2) under a 45-second " +
			"uncapped reverse IPv4 UDP flood at MTU 1500 and 1600",
		networkJSON: cpIsolationNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "cp-iso-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portCPIsolationProbeV4,
			portISPV4:     portCPIsolationISPV4,
			portProbeV6:   portCPIsolationProbeV6,
			portISPV6:     portCPIsolationISPV6,
			portProbeV6In: portCPIsolationProbeV6In,
			portISPV6In:   portCPIsolationISPV6In,
		},
		action: newCPIsolationAction(defaultCPIsolationTiming()),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = false

	return testCase
}

func newCPIsolationAction(
	timing cpIsolationTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	passIdx := 0

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		curPass := passIdx
		passIdx++
		mtu := cpIsolationPassMTU(curPass)
		port := cpIsolationUDPPort(curPass)

		settings, err := verifyCPIsolationSettings(ctx, gatewayClient)
		if err != nil {
			return err
		}

		slog.Info(
			"verified OVS-DOCA control-plane isolation settings",
			"pass",
			curPass,
			"mtu",
			mtu,
			"port",
			port,
			"max_idle",
			settings.maxIdle,
			"pmd_cpu_mask",
			settings.pmdMask,
			"gpr_mode",
			settings.gprMode,
			"p0_n_rxq",
			settings.rxqP0,
			"p1_n_rxq",
			settings.rxqP1,
		)

		beforeCQE, beforeRCU, err := readOVSFreezeLogBaseline(ctx, gatewayClient)
		if err != nil {
			return err
		}

		beforeMetrics, err := gatewayClient.CardMetrics(ctx)
		if err != nil {
			slog.Error("read baseline card metrics failed", "err", err)

			return fmt.Errorf("read baseline card metrics: %w", err)
		}

		report, probeRes, err := runCPIsolationFlood(
			ctx,
			curPass,
			mtu,
			port,
			beforeMetrics,
			host,
			gatewayClient,
			timing,
		)
		if err != nil {
			return err
		}

		return verifyCPIsolationPostFlood(
			ctx,
			curPass,
			mtu,
			port,
			report,
			probeRes,
			beforeCQE,
			beforeRCU,
			host,
			gatewayClient,
		)
	}
}

func verifyCPIsolationSettings(
	ctx context.Context,
	gatewayClient runner.Gateway,
) (cpIsolationSettings, error) {
	maxIdleRaw, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyMaxIdle)
	if err != nil {
		slog.Error("read OVS other_config:max-idle failed", "err", err)

		return cpIsolationSettings{}, fmt.Errorf("read other_config:%s: %w", ovsKeyMaxIdle, err)
	}

	maxIdle, err := parseMinIntSetting(ovsKeyMaxIdle, maxIdleRaw, cpIsolationMinMaxIdle)
	if err != nil {
		return cpIsolationSettings{}, err
	}

	pmdMask, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyPMDCPUMask)
	if err != nil {
		slog.Error("read OVS other_config:pmd-cpu-mask failed", "err", err)

		return cpIsolationSettings{}, fmt.Errorf("read other_config:%s: %w", ovsKeyPMDCPUMask, err)
	}

	if !strings.EqualFold(strings.TrimSpace(pmdMask), cpIsolationWantPMDMask) {
		slog.Error(
			"OVS pmd-cpu-mask mismatch",
			"got",
			pmdMask,
			"want",
			cpIsolationWantPMDMask,
			"err",
			errCPIsolationSettingInvalid,
		)

		return cpIsolationSettings{}, fmt.Errorf(
			"%w: other_config:%s=%q, want %q",
			errCPIsolationSettingInvalid,
			ovsKeyPMDCPUMask,
			pmdMask,
			cpIsolationWantPMDMask,
		)
	}

	gprMode, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyGPRMode)
	if err != nil {
		slog.Error("read OVS other_config:gpr-mode failed", "err", err)

		return cpIsolationSettings{}, fmt.Errorf("read other_config:%s: %w", ovsKeyGPRMode, err)
	}

	if strings.TrimSpace(gprMode) != cpIsolationWantGPRMode {
		slog.Error(
			"OVS gpr-mode mismatch",
			"got",
			gprMode,
			"want",
			cpIsolationWantGPRMode,
			"err",
			errCPIsolationSettingInvalid,
		)

		return cpIsolationSettings{}, fmt.Errorf(
			"%w: other_config:%s=%q, want %q",
			errCPIsolationSettingInvalid,
			ovsKeyGPRMode,
			gprMode,
			cpIsolationWantGPRMode,
		)
	}

	rxqP0, err := verifyInterfaceRXQ(ctx, gatewayClient, ovsPortP0, cpIsolationWantNRXQ)
	if err != nil {
		return cpIsolationSettings{}, err
	}

	rxqP1, err := verifyInterfaceRXQ(ctx, gatewayClient, ovsPortP1, cpIsolationWantNRXQ)
	if err != nil {
		return cpIsolationSettings{}, err
	}

	return cpIsolationSettings{
		maxIdle: maxIdle,
		pmdMask: strings.ToLower(strings.TrimSpace(pmdMask)),
		gprMode: strings.TrimSpace(gprMode),
		rxqP0:   rxqP0,
		rxqP1:   rxqP1,
	}, nil
}

func parseMinIntSetting(key string, raw string, minVal int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		slog.Error(
			"required OVS other_config setting missing",
			"key",
			key,
			"err",
			errCPIsolationSettingInvalid,
		)

		return 0, fmt.Errorf(
			"%w: other_config:%s is unset, want >= %d",
			errCPIsolationSettingInvalid,
			key,
			minVal,
		)
	}

	val, err := strconv.Atoi(trimmed)
	if err != nil || val < minVal {
		slog.Error(
			"OVS other_config setting below minimum or non-numeric",
			"key",
			key,
			"got",
			trimmed,
			"min",
			minVal,
			"err",
			errCPIsolationSettingInvalid,
		)

		return 0, fmt.Errorf(
			"%w: other_config:%s=%q, want >= %d",
			errCPIsolationSettingInvalid,
			key,
			trimmed,
			minVal,
		)
	}

	return val, nil
}

func verifyInterfaceRXQ(
	ctx context.Context,
	gatewayClient runner.Gateway,
	iface string,
	want int,
) (int, error) {
	raw, err := gatewayClient.GetOVSInterfaceOption(ctx, iface, ovsKeyNRXQ)
	if err != nil {
		slog.Error("read OVS interface n_rxq failed", "iface", iface, "err", err)

		return 0, fmt.Errorf("read Interface %s options:%s: %w", iface, ovsKeyNRXQ, err)
	}

	trimmed := strings.TrimSpace(raw)
	val, parseErr := strconv.Atoi(trimmed)
	if trimmed == "" || parseErr != nil || val != want {
		slog.Error(
			"OVS interface n_rxq missing or mismatched",
			"iface",
			iface,
			"got",
			trimmed,
			"want",
			want,
			"err",
			errCPIsolationSettingInvalid,
		)

		return 0, fmt.Errorf(
			"%w: Interface %s options:%s=%q, want %d",
			errCPIsolationSettingInvalid,
			iface,
			ovsKeyNRXQ,
			trimmed,
			want,
		)
	}

	return val, nil
}

func runCPIsolationFlood(
	ctx context.Context,
	passIdx int,
	mtu int,
	port int,
	beforeMetrics runner.CardMetricsSample,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing cpIsolationTiming,
) (runner.ThroughputReport, cpIsolationProbeResult, error) {
	probeCtx, cancelProbe := context.WithCancel(ctx)
	defer cancelProbe()

	routeEvents, err := host.WatchRoute(
		probeCtx,
		probeNamespace,
		netip.MustParsePrefix("0.0.0.0/0"),
	)
	if err != nil {
		slog.Error("start route watch for reverse UDP flood failed", "err", err)

		return runner.ThroughputReport{}, cpIsolationProbeResult{}, fmt.Errorf(
			"watch default route during reverse UDP flood: %w",
			err,
		)
	}

	probeDone := startCPIsolationProbeGoroutine(
		probeCtx,
		gatewayClient,
		cpIsolationProbeState{
			passIdx:      passIdx,
			mtu:          mtu,
			port:         port,
			startTime:    timing.now(),
			lastProgress: time.Time{},
			baseline:     beforeMetrics,
			routeEvents:  routeEvents,
		},
		timing,
	)

	slog.Info(
		"starting 45-second reverse IPv4 UDP flood",
		"pass",
		passIdx,
		"mtu",
		mtu,
		"port",
		port,
		"duration",
		cpIsolationFloodDuration,
	)

	floodCtx, cancelFlood := context.WithTimeout(ctx, cpIsolationFloodTimeout)
	defer cancelFlood()

	report, floodErr := host.RunThroughput(floodCtx, cpIsolationFloodSpec(port), mtu)

	cancelProbe()
	probeRes := <-probeDone

	if floodErr != nil {
		slog.Error(
			"control-plane isolation reverse UDP flood failed",
			"pass",
			passIdx,
			"mtu",
			mtu,
			"err",
			floodErr,
		)

		return runner.ThroughputReport{}, probeRes, fmt.Errorf(
			"reverse UDP flood (mtu=%d): %w",
			mtu,
			floodErr,
		)
	}

	probeRes, err = finalizeCPIsolationProbe(
		ctx,
		probeRes,
		routeEvents,
		beforeMetrics,
		gatewayClient,
		timing,
	)
	if err != nil {
		return runner.ThroughputReport{}, probeRes, err
	}

	return report, probeRes, nil
}

func startCPIsolationProbeGoroutine(
	probeCtx context.Context,
	gatewayClient runner.Gateway,
	state cpIsolationProbeState,
	timing cpIsolationTiming,
) <-chan cpIsolationProbeResult {
	probeDone := make(chan cpIsolationProbeResult, 1)

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error(
					"control-plane isolation probe panicked",
					"panic",
					rec,
					"err",
					errCPIsolationProbeFailed,
				)

				var panicked cpIsolationProbeResult
				panicked.err = errCPIsolationProbeFailed
				probeDone <- panicked
			}
		}()

		probeDone <- runCPIsolationProbeLoop(probeCtx, gatewayClient, state, timing)
	}()

	return probeDone
}

func finalizeCPIsolationProbe(
	ctx context.Context,
	probeRes cpIsolationProbeResult,
	routeEvents <-chan runner.RouteEvent,
	beforeMetrics runner.CardMetricsSample,
	gatewayClient runner.Gateway,
	timing cpIsolationTiming,
) (cpIsolationProbeResult, error) {
	if probeRes.err != nil {
		return probeRes, probeRes.err
	}

	if routeErr := drainRouteEvents(routeEvents); routeErr != nil {
		probeRes.routeRemoved = errors.Is(routeErr, errCPIsolationRouteRemoved)
		probeRes.err = routeErr

		return probeRes, routeErr
	}

	if !probeRes.hasSample {
		latencies, sample, bgp, onceErr := measureCPIsolationOnce(
			ctx,
			gatewayClient,
			beforeMetrics,
			timing,
		)
		if onceErr != nil {
			return probeRes, onceErr
		}

		probeRes.latencies = append(probeRes.latencies, latencies...)
		probeRes.latest = sample
		probeRes.lastBGP = bgp
		probeRes.hasSample = true
		probeRes.samples++
	}

	return probeRes, nil
}

func runCPIsolationProbeLoop(
	ctx context.Context,
	gatewayClient runner.Gateway,
	state cpIsolationProbeState,
	timing cpIsolationTiming,
) cpIsolationProbeResult {
	var res cpIsolationProbeResult

	for {
		if routeErr := drainRouteEvents(state.routeEvents); routeErr != nil {
			res.routeRemoved = errors.Is(routeErr, errCPIsolationRouteRemoved)
			res.err = routeErr

			return res
		}

		if ctx.Err() != nil {
			return res
		}

		latencies, sample, bgp, err := measureCPIsolationOnce(
			ctx,
			gatewayClient,
			state.baseline,
			timing,
		)
		if err != nil {
			if ctx.Err() != nil && isContextCancelError(err) {
				return res
			}

			res.err = err

			return res
		}

		res.latencies = append(res.latencies, latencies...)
		res.latest = sample
		res.lastBGP = bgp
		res.hasSample = true
		res.samples++

		now := timing.now()
		if state.lastProgress.IsZero() || now.Sub(state.lastProgress) >= timing.progressInterval {
			state.lastProgress = now
			logCPIsolationProgress(state, now, res)
		}

		if err := timing.after(ctx, timing.probeInterval); err != nil {
			return res
		}
	}
}

func drainRouteEvents(events <-chan runner.RouteEvent) error {
	if events == nil {
		return nil
	}

	for {
		select {
		case evt, ok := <-events:
			if !ok {
				return nil
			}

			if evt.Err != nil {
				slog.Error("route watcher failed during reverse UDP flood", "err", evt.Err)

				return fmt.Errorf("%w: route watcher: %w", errCPIsolationProbeFailed, evt.Err)
			}

			if evt.Removed {
				slog.Error(
					"default route removed during reverse UDP flood",
					"err",
					errCPIsolationRouteRemoved,
				)

				return errCPIsolationRouteRemoved
			}
		default:
			return nil
		}
	}
}

func isContextCancelError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func measureCPIsolationOnce(
	ctx context.Context,
	gatewayClient runner.Gateway,
	baseline runner.CardMetricsSample,
	timing cpIsolationTiming,
) ([]time.Duration, runner.CardMetricsSample, runner.BGPStatus, error) {
	metricsStart := timing.now()
	sample, err := gatewayClient.CardMetrics(ctx)
	metricsElapsed := max(timing.now().Sub(metricsStart), 0)
	if err != nil {
		return nil, runner.CardMetricsSample{}, runner.BGPStatus{}, fmt.Errorf(
			"%w: card metrics: %w",
			errCPIsolationProbeFailed,
			err,
		)
	}

	if baseline.Table0RefreshMeasured && sample.Table0RefreshMeasured &&
		sample.Table0RefreshCount > baseline.Table0RefreshCount {
		delta := sample.Table0RefreshCount - baseline.Table0RefreshCount
		slog.Error(
			"unexpected gateway neighbor table-0 refresh during reverse UDP flood",
			"delta",
			delta,
			"err",
			errCPIsolationNeighborMiss,
		)

		return nil, runner.CardMetricsSample{}, runner.BGPStatus{}, fmt.Errorf(
			"%w: table0_refresh_delta=%d",
			errCPIsolationNeighborMiss,
			delta,
		)
	}

	statusStart := timing.now()
	statuses, err := gatewayClient.ProviderStatuses(ctx)
	statusElapsed := max(timing.now().Sub(statusStart), 0)
	if err != nil {
		return nil, runner.CardMetricsSample{}, runner.BGPStatus{}, fmt.Errorf(
			"%w: provider statuses: %w",
			errCPIsolationProbeFailed,
			err,
		)
	}

	if err := validateProviderStatusesUnderLoad(statuses); err != nil {
		return nil, runner.CardMetricsSample{}, runner.BGPStatus{}, err
	}

	bgpStart := timing.now()
	bgp, err := gatewayClient.BGPStatus(ctx)
	bgpElapsed := max(timing.now().Sub(bgpStart), 0)
	if err != nil {
		return nil, runner.CardMetricsSample{}, runner.BGPStatus{}, fmt.Errorf(
			"%w: BGP status: %w",
			errCPIsolationProbeFailed,
			err,
		)
	}

	if !bgp.Announcing || !bgp.AllEstablished {
		slog.Error(
			"BGP unhealthy during reverse UDP flood",
			"announcing",
			bgp.Announcing,
			"all_established",
			bgp.AllEstablished,
			"err",
			errCPIsolationBGPUnhealthy,
		)

		return nil, runner.CardMetricsSample{}, runner.BGPStatus{}, fmt.Errorf(
			"%w: announcing=%t all_established=%t",
			errCPIsolationBGPUnhealthy,
			bgp.Announcing,
			bgp.AllEstablished,
		)
	}

	return []time.Duration{metricsElapsed, statusElapsed, bgpElapsed}, sample, bgp, nil
}

func verifyCPIsolationPostFlood(
	ctx context.Context,
	passIdx int,
	mtu int,
	port int,
	report runner.ThroughputReport,
	probeRes cpIsolationProbeResult,
	beforeCQE int,
	beforeRCU int,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if report.TotalMbps <= 0 || report.TotalPPS <= 0 {
		slog.Error(
			"reverse UDP flood recorded zero throughput",
			"pass",
			passIdx,
			"mtu",
			mtu,
			"err",
			errCPIsolationNoTraffic,
		)

		return fmt.Errorf("%w (mtu=%d)", errCPIsolationNoTraffic, mtu)
	}

	if err := validateCPIsolationOffload(mtu, probeRes.latest); err != nil {
		return err
	}

	newCQE, newRCU, err := verifyCPIsolationOVSLogs(ctx, mtu, gatewayClient, beforeCQE, beforeRCU)
	if err != nil {
		return err
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("post-flood wait healthy failed", "mtu", mtu, "err", err)

		return fmt.Errorf("post-flood wait healthy (mtu=%d): %w", mtu, err)
	}

	if err := waitPMDRoutes(ctx, host, cpIsolationWantNRXQ); err != nil {
		return err
	}

	slog.Info(
		"control-plane isolation flood summary",
		"pass",
		passIdx,
		"mtu",
		mtu,
		"port",
		port,
		"reverse_udp_mbps",
		report.TotalMbps,
		"reverse_udp_pps",
		report.TotalPPS,
		"probe_samples",
		probeRes.samples,
		"grpc_p99_ms",
		percentile99Millis(probeRes.latencies),
		"chip_share_pct",
		probeRes.latest.ChipSharePercent,
		"dp_flows_offloaded",
		probeRes.latest.DPFlowsOffloaded,
		"bgp_announcing",
		probeRes.lastBGP.Announcing,
		"bgp_all_established",
		probeRes.lastBGP.AllEstablished,
		"new_cqe_err",
		newCQE,
		"new_rcu_blocked",
		newRCU,
	)

	return nil
}

func validateCPIsolationOffload(mtu int, sample runner.CardMetricsSample) error {
	if sample.StuckDropFlowsMeasured && sample.StuckDropFlows > 0 {
		slog.Error(
			"stuck drop flows detected during reverse UDP flood",
			"mtu",
			mtu,
			"stuck_drop_flows",
			sample.StuckDropFlows,
			"err",
			errCPIsolationOffloadFailed,
		)

		return fmt.Errorf(
			"%w (mtu=%d): stuck_drop_flows=%d",
			errCPIsolationOffloadFailed,
			mtu,
			sample.StuckDropFlows,
		)
	}

	if sample.DPFlowsOffloadedMeasured && sample.DPFlowsOffloaded == 0 {
		slog.Error(
			"zero offloaded datapath flows during reverse UDP flood",
			"mtu",
			mtu,
			"err",
			errCPIsolationOffloadFailed,
		)

		return fmt.Errorf("%w (mtu=%d): dp_flows_offloaded=0", errCPIsolationOffloadFailed, mtu)
	}

	if sample.ChipShareMeasured && sample.ChipSharePercent < defaultMinChipSharePercent {
		slog.Error(
			"chip share below minimum during reverse UDP flood",
			"mtu",
			mtu,
			"chip_share_pct",
			sample.ChipSharePercent,
			"min_chip_share_pct",
			defaultMinChipSharePercent,
			"err",
			errCPIsolationOffloadFailed,
		)

		return fmt.Errorf(
			"%w (mtu=%d): chip_share_pct=%d want >= %d",
			errCPIsolationOffloadFailed,
			mtu,
			sample.ChipSharePercent,
			defaultMinChipSharePercent,
		)
	}

	return nil
}

func verifyCPIsolationOVSLogs(
	ctx context.Context,
	mtu int,
	gatewayClient runner.Gateway,
	beforeCQE int,
	beforeRCU int,
) (int, int, error) {
	afterLog, err := gatewayClient.ReadOVSLogTail(ctx, unidirUDPLogTailLines)
	if err != nil {
		slog.Error("read ovs-vswitchd.log after reverse UDP flood failed", "mtu", mtu, "err", err)

		return 0, 0, fmt.Errorf("read ovs-vswitchd.log (mtu=%d): %w", mtu, err)
	}

	afterCQE, afterRCU := countOVSFreezeMarkers(afterLog)
	newCQE := max(0, afterCQE-beforeCQE)
	newRCU := max(0, afterRCU-beforeRCU)

	if newCQE > 0 || newRCU > 0 {
		slog.Error(
			"OVS-DOCA stall signals detected during reverse UDP flood",
			"mtu",
			mtu,
			"new_cqe_err",
			newCQE,
			"new_rcu_blocked",
			newRCU,
			"err",
			errCPIsolationOVSStallSignals,
		)

		return newCQE, newRCU, fmt.Errorf(
			"%w (mtu=%d): new_cqe_err=%d new_rcu_blocked=%d",
			errCPIsolationOVSStallSignals,
			mtu,
			newCQE,
			newRCU,
		)
	}

	return newCQE, newRCU, nil
}

func logCPIsolationProgress(
	state cpIsolationProbeState,
	now time.Time,
	res cpIsolationProbeResult,
) {
	elapsedSec := max(now.Sub(state.startTime).Seconds(), 0)
	slog.Info(
		"control-plane isolation flood progress",
		"pass",
		state.passIdx,
		"mtu",
		state.mtu,
		"port",
		state.port,
		"elapsed_s",
		elapsedSec,
		"probes",
		res.samples,
		"bgp_announcing",
		res.lastBGP.Announcing,
		"bgp_all_established",
		res.lastBGP.AllEstablished,
		"chip_share_pct",
		res.latest.ChipSharePercent,
		"dp_flows_offloaded",
		res.latest.DPFlowsOffloaded,
		"sw_pps",
		res.latest.SWPacketsPerSec,
		"grpc_p99_ms",
		percentile99Millis(res.latencies),
		"route_removed",
		res.routeRemoved,
	)
}

func cpIsolationFloodSpec(port int) runner.ThroughputSpec {
	return runner.ThroughputSpec{
		Protocol:        protocolNameUDP,
		Bidirectional:   false,
		Reverse:         true,
		ParallelStreams: 0,
		Duration:        cpIsolationFloodDuration,
		Bitrate:         udpUncappedBit,
		PayloadBytes:    0,
		ServerNS:        ispNamespace,
		ServerBind:      speedServerIP,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      speedServerIP,
		Port:            port,
		MTUPortStride:   0,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPNIC,
		Phases:          nil,
	}
}
