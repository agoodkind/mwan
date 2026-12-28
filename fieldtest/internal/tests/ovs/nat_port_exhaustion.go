package ovs

// Shared IPv4 NAT44 ephemeral port exhaustion and recovery scenario
// (MWAN-784). It installs a single-ISP OVS-DOCA configuration with a bounded
// 64-port NAT44 range (40000..40063) on shared public IPv4 address
// 203.0.113.10, drives 128 concurrent TCP connections to one destination to
// exhaust the pool, verifies that OVS-DOCA and mwan-daemon stay healthy with
// zero crashes, zero ovs_rcu stalls, and active BGP sessions, polls the same
// destination until idle conntrack entries expire, verifies clean IPv4 NAT44
// recovery, and runs steady-state dual-stack streams with hardware offload at
// MTU 1500 and 1600.
//
// Example:
//
//	Running shared-ipv4-nat-port-exhaustion dials 128 concurrent TCP
//	connections from probe (10.0.0.2) to 198.51.100.2:48400 in isp, confirms
//	all 64 NAT44 ports (40000..40063) are consumed and excess connections fail,
//	verifies daemon, BGP, and OVS health, polls 198.51.100.2:48400 until
//	entries expire and a 16-connection recovery burst succeeds, and verifies
//	dual-stack hardware-offloaded streams at MTU 1500 and 1600.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/nat_port_exhaustion_network.json
var natPortExhaustionNetworkJSON []byte

const (
	sharedIPv4NATPortExhaustionID = "shared-ipv4-nat-port-exhaustion"

	natExhaustPoolMin         = 40000
	natExhaustPoolMax         = 40063
	natExhaustPoolSize        = natExhaustPoolMax - natExhaustPoolMin + 1
	natExhaustConnections     = 128
	natExhaustConcurrency     = 96
	natExhaustDialTimeout     = 2 * time.Second
	natExhaustPayloadBytes    = 32
	natExhaustBaseDstPort     = 48400
	natExhaustPortStride      = 16
	natExhaustLogTailLines    = 4000
	natExhaustRecoveryTimeout = 120 * time.Second
	natExhaustPollInterval    = 1 * time.Second
	natExhaustProgressEvery   = 5 * time.Second
	natExhaustVerifyConns     = 16
	natExhaustVerifyConcurr   = 4
	natExhaustVerifyMinPorts  = 8

	portNATExhaustStreamProbeV4   = 46921
	portNATExhaustStreamISPV4     = 47921
	portNATExhaustStreamProbeV6   = 46922
	portNATExhaustStreamISPV6     = 47922
	portNATExhaustStreamProbeV6In = 46923
	portNATExhaustStreamISPV6In   = 47923
)

var (
	errNATPoolNotExhausted = errors.New(
		"TCP burst did not exhaust all configured shared IPv4 NAT44 ports",
	)
	errNATPoolRangeExceeded = errors.New(
		"OVS-DOCA allocated more unique NAT44 ports than the configured pool size",
	)
	errNATExhaustionNoDrops = errors.New(
		"excess TCP connections beyond the bounded NAT44 pool did not fail",
	)
	errNATExhaustionBGPDown = errors.New(
		"BGP stopped announcing or lost an established peer during NAT44 exhaustion",
	)
	errNATExhaustionOVSStall = errors.New(
		"OVS-DOCA logged CQE ERR or ovs_rcu blocked warnings during NAT44 exhaustion",
	)
	errNATExhaustionOVSRestart = errors.New("ovs-vswitchd restarted during NAT44 port exhaustion")
	errNATRecoveryTimeout      = errors.New(
		"shared IPv4 NAT44 port pool did not recover after idle entry expiration window",
	)
)

type natExhaustionDeps struct {
	now             func() time.Time
	waitPoll        func(ctx context.Context, dur time.Duration) error
	recoveryTimeout time.Duration
	pollInterval    time.Duration
	progressEvery   time.Duration
}

type natHealthBaseline struct {
	cqeCount    int
	rcuCount    int
	ovsRestarts uint64
	hasRestarts bool
}

// SharedIPv4NATPortExhaustion returns the
// shared-ipv4-nat-port-exhaustion scenario
// definition (MWAN-784).
//
// Callstack: cli > tests > [shared-ipv4-nat-port-exhaustion]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newNATPortExhaustionAction (nat_port_exhaustion.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA NAT44
//     config with shared public IPv4 address
//     203.0.113.10 and bounded port range
//     40000..40063.
//  2. Exhausts the 64-port NAT44 pool before
//     steady-state traffic, checks daemon, BGP,
//     and OVS health, polls until idle entries
//     expire, and verifies clean NAT44 recovery.
//  3. Runs steady-state dual-stack streams at
//     MTU 1500 and 1600 with hardware offload
//     and zero BGP route withdrawal.
//
// Example:
//
//	The returned Test has ID
//	"shared-ipv4-nat-port-exhaustion" and runs
//	across MTU 1500 and 1600.
func SharedIPv4NATPortExhaustion() runner.Test {
	deps := natExhaustionDeps{
		now:             time.Now,
		waitPoll:        sleepWithContext,
		recoveryTimeout: natExhaustRecoveryTimeout,
		pollInterval:    natExhaustPollInterval,
		progressEvery:   natExhaustProgressEvery,
	}

	testCase := newDualStackTest(dualStackTestSpec{
		id: sharedIPv4NATPortExhaustionID,
		summary: "Exhaust a bounded 64-port shared IPv4 NAT44 pool on OVS-DOCA, " +
			"verify daemon, OVS, and BGP health, and confirm clean recovery after expiry",
		networkJSON: natPortExhaustionNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "nat-exhaust-post-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr(speedServerIP),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr(speedServerIPv6),
			portProbeV4:   portNATExhaustStreamProbeV4,
			portISPV4:     portNATExhaustStreamISPV4,
			portProbeV6:   portNATExhaustStreamProbeV6,
			portISPV6:     portNATExhaustStreamISPV6,
			portProbeV6In: portNATExhaustStreamProbeV6In,
			portISPV6In:   portNATExhaustStreamISPV6In,
		},
		action: newNATPortExhaustionAction(deps),
	})
	testCase.ActionBeforeTraffic = true

	return testCase
}

func newNATPortExhaustionAction(
	deps natExhaustionDeps,
) func(ctx context.Context, host runner.Host, gatewayClient runner.Gateway) error {
	var passCounter atomic.Uint64

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passNum := passCounter.Add(1)
		dstPort := natExhaustionDstPort(passNum)

		baseline, err := readNATHealthBaseline(ctx, gatewayClient)
		if err != nil {
			return err
		}

		if err := runNATExhaustionBurst(ctx, host, passNum, dstPort); err != nil {
			return err
		}

		if err := verifyNATExhaustionHealth(
			ctx,
			gatewayClient,
			baseline,
			"post-exhaustion",
		); err != nil {
			return err
		}

		if err := waitForNATPoolRecovery(ctx, host, dstPort, deps); err != nil {
			return err
		}

		if err := runNATRecoveryBurst(ctx, host, passNum, dstPort); err != nil {
			return err
		}

		return verifyNATExhaustionHealth(ctx, gatewayClient, baseline, "post-recovery")
	}
}

func natExhaustionDstPort(passNum uint64) uint16 {
	offset := uint16((passNum - 1) % natExhaustPortStride)

	return natExhaustBaseDstPort + offset
}

func runNATExhaustionBurst(
	ctx context.Context,
	host runner.Host,
	passNum uint64,
	dstPort uint16,
) error {
	slog.Info(
		"starting shared IPv4 NAT44 port exhaustion phase",
		"pass",
		passNum,
		"dst_port",
		dstPort,
		"pool_size",
		natExhaustPoolSize,
		"connections",
		natExhaustConnections,
		"concurrency",
		natExhaustConcurrency,
	)

	spec := natExhaustionChurnSpec(dstPort, natExhaustConnections, natExhaustConcurrency)
	report, err := host.RunTCPChurn(ctx, spec)
	if err != nil {
		slog.Error("NAT44 exhaustion TCP burst failed", "dst_port", dstPort, "err", err)

		return fmt.Errorf("NAT44 exhaustion TCP burst on port %d: %w", dstPort, err)
	}

	slog.Info(
		"finished shared IPv4 NAT44 port exhaustion phase",
		"pass",
		passNum,
		"dst_port",
		dstPort,
		"attempted",
		report.Attempted,
		"succeeded",
		report.Succeeded,
		"failed",
		report.Failed,
		"unique_nat_ports",
		report.UniqueNATPorts,
	)

	return ValidateNATExhaustionReport(report, natExhaustPoolSize)
}

func runNATRecoveryBurst(
	ctx context.Context,
	host runner.Host,
	passNum uint64,
	dstPort uint16,
) error {
	spec := natExhaustionChurnSpec(dstPort, natExhaustVerifyConns, natExhaustVerifyConcurr)
	report, err := host.RunTCPChurn(ctx, spec)
	if err != nil {
		slog.Error("NAT44 post-recovery verification failed", "dst_port", dstPort, "err", err)

		return fmt.Errorf("NAT44 post-recovery burst on port %d: %w", dstPort, err)
	}

	slog.Info(
		"finished shared IPv4 NAT44 post-recovery burst",
		"pass",
		passNum,
		"dst_port",
		dstPort,
		"attempted",
		report.Attempted,
		"succeeded",
		report.Succeeded,
		"failed",
		report.Failed,
		"unique_nat_ports",
		report.UniqueNATPorts,
	)

	return ValidateTCPChurnReport(
		"nat-recovery",
		report,
		natExhaustVerifyConns,
		natExhaustVerifyMinPorts,
	)
}

func natExhaustionChurnSpec(
	dstPort uint16,
	connections int,
	concurrency int,
) runner.TCPChurnSpec {
	return runner.TCPChurnSpec{
		SendNS:        probeNamespace,
		RecvNS:        ispNamespace,
		SrcIP:         netip.MustParseAddr("10.0.0.2"),
		Dst:           netip.AddrPortFrom(netip.MustParseAddr(speedServerIP), dstPort),
		ExpectedSrcIP: netip.MustParseAddr("203.0.113.10"),
		Connections:   connections,
		Concurrency:   concurrency,
		DialTimeout:   natExhaustDialTimeout,
		PayloadBytes:  natExhaustPayloadBytes,
	}
}

func readNATHealthBaseline(
	ctx context.Context,
	gatewayClient runner.Gateway,
) (natHealthBaseline, error) {
	cqeCount, rcuCount, err := readOVSFreezeLogBaseline(ctx, gatewayClient)
	if err != nil {
		return natHealthBaseline{}, err
	}

	sample, err := gatewayClient.CardMetrics(ctx)
	if err != nil {
		slog.Error("read baseline card metrics failed", "err", err)

		return natHealthBaseline{}, fmt.Errorf("read baseline card metrics: %w", err)
	}

	baseline := natHealthBaseline{
		cqeCount:    cqeCount,
		rcuCount:    rcuCount,
		ovsRestarts: 0,
		hasRestarts: false,
	}

	if sample.CardResources != nil {
		baseline.ovsRestarts = sample.CardResources.OVSRestarts
		baseline.hasRestarts = true
	}

	return baseline, nil
}

func verifyNATExhaustionHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	baseline natHealthBaseline,
	phase string,
) error {
	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("mwan-daemon unhealthy", "phase", phase, "err", err)

		return fmt.Errorf("mwan-daemon unhealthy (%s): %w", phase, err)
	}

	bgp, err := verifyNATBGPHealth(ctx, gatewayClient, phase)
	if err != nil {
		return err
	}

	newCQE, newRCU, err := verifyNATOVSLogHealth(ctx, gatewayClient, baseline, phase)
	if err != nil {
		return err
	}

	if err := verifyNATOVSRestarts(ctx, gatewayClient, baseline, phase); err != nil {
		return err
	}

	slog.Info(
		"verified daemon, OVS-DOCA, and BGP health",
		"phase",
		phase,
		"bgp_announcing",
		bgp.Announcing,
		"bgp_all_established",
		bgp.AllEstablished,
		"new_cqe_err",
		newCQE,
		"new_rcu_blocked",
		newRCU,
	)

	return nil
}

func verifyNATBGPHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	phase string,
) (runner.BGPStatus, error) {
	bgp, err := gatewayClient.BGPStatus(ctx)
	if err != nil {
		slog.Error("query BGP status failed", "phase", phase, "err", err)

		return runner.BGPStatus{}, fmt.Errorf("query BGP status (%s): %w", phase, err)
	}

	if !bgp.Announcing || !bgp.AllEstablished {
		slog.Error(
			"BGP unhealthy during NAT44 exhaustion",
			"phase",
			phase,
			"announcing",
			bgp.Announcing,
			"all_established",
			bgp.AllEstablished,
			"err",
			errNATExhaustionBGPDown,
		)

		return runner.BGPStatus{}, fmt.Errorf(
			"%w (%s): announcing=%t all_established=%t",
			errNATExhaustionBGPDown,
			phase,
			bgp.Announcing,
			bgp.AllEstablished,
		)
	}

	return bgp, nil
}

func verifyNATOVSLogHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
	baseline natHealthBaseline,
	phase string,
) (int, int, error) {
	afterLog, err := gatewayClient.ReadOVSLogTail(ctx, natExhaustLogTailLines)
	if err != nil {
		slog.Error("read ovs-vswitchd.log failed", "phase", phase, "err", err)

		return 0, 0, fmt.Errorf("read ovs-vswitchd.log (%s): %w", phase, err)
	}

	afterCQE, afterRCU := countOVSFreezeMarkers(afterLog)
	newCQE := max(0, afterCQE-baseline.cqeCount)
	newRCU := max(0, afterRCU-baseline.rcuCount)

	if newCQE > 0 || newRCU > 0 {
		slog.Error(
			"OVS-DOCA stall or CQE error detected",
			"phase",
			phase,
			"new_cqe_err",
			newCQE,
			"new_rcu_blocked",
			newRCU,
			"err",
			errNATExhaustionOVSStall,
		)

		return 0, 0, fmt.Errorf(
			"%w (%s): new_cqe_err=%d new_rcu_blocked=%d",
			errNATExhaustionOVSStall,
			phase,
			newCQE,
			newRCU,
		)
	}

	return newCQE, newRCU, nil
}

func verifyNATOVSRestarts(
	ctx context.Context,
	gatewayClient runner.Gateway,
	baseline natHealthBaseline,
	phase string,
) error {
	sample, err := gatewayClient.CardMetrics(ctx)
	if err != nil {
		slog.Error("read card metrics failed", "phase", phase, "err", err)

		return fmt.Errorf("read card metrics (%s): %w", phase, err)
	}

	if baseline.hasRestarts && sample.CardResources != nil &&
		sample.CardResources.OVSRestarts > baseline.ovsRestarts {
		delta := sample.CardResources.OVSRestarts - baseline.ovsRestarts
		slog.Error(
			"ovs-vswitchd restarted during NAT44 exhaustion",
			"phase",
			phase,
			"restarts_delta",
			delta,
			"err",
			errNATExhaustionOVSRestart,
		)

		return fmt.Errorf("%w (%s): restarts_delta=%d", errNATExhaustionOVSRestart, phase, delta)
	}

	return nil
}

func waitForNATPoolRecovery(
	ctx context.Context,
	host runner.Host,
	dstPort uint16,
	deps natExhaustionDeps,
) error {
	startTime := deps.now()
	deadline := startTime.Add(deps.recoveryTimeout)
	lastLogTime := startTime
	probeSpec := natExhaustionChurnSpec(dstPort, 1, 1)

	slog.Info(
		"polling for NAT44 port pool recovery after idle entry expiration",
		"dst_port",
		dstPort,
		"timeout",
		deps.recoveryTimeout,
	)

	for attempt := 1; ; attempt++ {
		recovered, err := probeNATRecoveryOnce(
			ctx,
			host,
			probeSpec,
			dstPort,
			attempt,
			startTime,
			deps,
		)
		if err != nil {
			return err
		}

		if recovered {
			return nil
		}

		now := deps.now()
		if !now.Before(deadline) {
			return natRecoveryTimeoutError(dstPort, attempt, startTime, now, deps.recoveryTimeout)
		}

		lastLogTime = maybeLogNATRecoveryProgress(
			dstPort,
			attempt,
			startTime,
			now,
			lastLogTime,
			deps.progressEvery,
		)

		if err := deps.waitPoll(ctx, deps.pollInterval); err != nil {
			return err
		}
	}
}

func probeNATRecoveryOnce(
	ctx context.Context,
	host runner.Host,
	probeSpec runner.TCPChurnSpec,
	dstPort uint16,
	attempt int,
	startTime time.Time,
	deps natExhaustionDeps,
) (bool, error) {
	if ctx.Err() != nil {
		return false, fmt.Errorf("NAT44 recovery poll canceled: %w", ctx.Err())
	}

	report, err := host.RunTCPChurn(ctx, probeSpec)
	if err != nil {
		slog.Error(
			"NAT44 recovery probe error",
			"dst_port",
			dstPort,
			"attempt",
			attempt,
			"err",
			err,
		)

		return false, fmt.Errorf("NAT44 recovery probe attempt %d: %w", attempt, err)
	}

	if report.WrongSrcIP > 0 || report.PrivateSrcIPLeaks > 0 {
		return false, fmt.Errorf(
			"%w (recovery-probe): wrong_src_ip=%d private_leaks=%d",
			errChurnNATLeak,
			report.WrongSrcIP,
			report.PrivateSrcIPLeaks,
		)
	}

	if report.Succeeded == 1 && report.Failed == 0 {
		slog.Info(
			"shared IPv4 NAT44 port pool recovered",
			"dst_port",
			dstPort,
			"attempt",
			attempt,
			"elapsed_s",
			deps.now().Sub(startTime).Round(time.Millisecond).Seconds(),
		)

		return true, nil
	}

	return false, nil
}

func natRecoveryTimeoutError(
	dstPort uint16,
	attempts int,
	startTime time.Time,
	now time.Time,
	timeout time.Duration,
) error {
	slog.Error(
		"shared IPv4 NAT44 port pool did not recover before timeout",
		"dst_port",
		dstPort,
		"attempts",
		attempts,
		"elapsed_s",
		now.Sub(startTime).Round(time.Millisecond).Seconds(),
		"err",
		errNATRecoveryTimeout,
	)

	return fmt.Errorf(
		"%w: dst_port=%d attempts=%d timeout=%s",
		errNATRecoveryTimeout,
		dstPort,
		attempts,
		timeout,
	)
}

func maybeLogNATRecoveryProgress(
	dstPort uint16,
	attempt int,
	startTime time.Time,
	now time.Time,
	lastLogTime time.Time,
	progressEvery time.Duration,
) time.Time {
	if now.Sub(lastLogTime) < progressEvery {
		return lastLogTime
	}

	slog.Info(
		"waiting for idle NAT44 conntrack entries to expire",
		"dst_port",
		dstPort,
		"attempt",
		attempt,
		"elapsed_s",
		now.Sub(startTime).Round(time.Millisecond).Seconds(),
	)

	return now
}

// ValidateNATExhaustionReport checks that a TCP
// burst exhausted every port in the configured
// shared IPv4 NAT44 pool, caused excess
// connections to fail, and produced zero NAT
// leaks or concurrent port collisions.
//
// Callstack: cli > runner > tests > [shared-ipv4-nat-port-exhaustion]
//
// Called by:
//
//	runNATExhaustionBurst (nat_port_exhaustion.go)
//
// What it does:
//  1. Rejects any wrong public NAT IP, private
//     source IP leak, or concurrent port
//     collision.
//  2. Rejects runs that used fewer unique NAT
//     ports than poolSize or exceeded poolSize.
//  3. Rejects runs where excess connections did
//     not fail with port exhaustion.
//
// Example:
//
//	128 attempted, 64 succeeded, 64 failed, 64
//	unique NAT ports, 0 wrong/private IPs, and 0
//	collisions returns nil for poolSize 64.
func ValidateNATExhaustionReport(
	report runner.TCPChurnReport,
	poolSize int,
) error {
	if err := validateNATExhaustionIntegrity(report); err != nil {
		return err
	}

	if report.UniqueNATPorts > poolSize {
		slog.Error(
			"NAT44 exhaustion exceeded configured port pool",
			"unique_nat_ports",
			report.UniqueNATPorts,
			"pool_size",
			poolSize,
			"err",
			errNATPoolRangeExceeded,
		)

		return fmt.Errorf(
			"%w: unique=%d pool_size=%d",
			errNATPoolRangeExceeded,
			report.UniqueNATPorts,
			poolSize,
		)
	}

	if report.UniqueNATPorts < poolSize || report.Succeeded < poolSize {
		slog.Error(
			"NAT44 exhaustion did not fill configured port pool",
			"unique_nat_ports",
			report.UniqueNATPorts,
			"succeeded",
			report.Succeeded,
			"pool_size",
			poolSize,
			"err",
			errNATPoolNotExhausted,
		)

		return fmt.Errorf(
			"%w: unique=%d succeeded=%d want=%d",
			errNATPoolNotExhausted,
			report.UniqueNATPorts,
			report.Succeeded,
			poolSize,
		)
	}

	if report.Failed == 0 {
		slog.Error(
			"NAT44 exhaustion burst saw zero connection failures",
			"attempted",
			report.Attempted,
			"succeeded",
			report.Succeeded,
			"pool_size",
			poolSize,
			"err",
			errNATExhaustionNoDrops,
		)

		return fmt.Errorf(
			"%w: attempted=%d succeeded=%d failed=0 pool_size=%d",
			errNATExhaustionNoDrops,
			report.Attempted,
			report.Succeeded,
			poolSize,
		)
	}

	return nil
}

func validateNATExhaustionIntegrity(report runner.TCPChurnReport) error {
	if report.WrongSrcIP > 0 || report.PrivateSrcIPLeaks > 0 {
		slog.Error(
			"NAT44 exhaustion observed unexpected source IP",
			"wrong_src_ip",
			report.WrongSrcIP,
			"private_src_ip_leaks",
			report.PrivateSrcIPLeaks,
			"err",
			errChurnNATLeak,
		)

		return fmt.Errorf(
			"%w (nat-exhaustion): wrong_src_ip=%d private_leaks=%d",
			errChurnNATLeak,
			report.WrongSrcIP,
			report.PrivateSrcIPLeaks,
		)
	}

	if report.ConcurrentCollisions > 0 {
		slog.Error(
			"NAT44 exhaustion observed concurrent port collision",
			"collisions",
			report.ConcurrentCollisions,
			"err",
			errChurnCollision,
		)

		return fmt.Errorf(
			"%w (nat-exhaustion): collisions=%d",
			errChurnCollision,
			report.ConcurrentCollisions,
		)
	}

	return nil
}
