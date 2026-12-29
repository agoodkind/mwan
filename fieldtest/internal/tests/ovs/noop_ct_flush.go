package ovs

// Conntrack flush no-op scenario (MWAN-748) verifies that unchanged DHCPv4
// lease renewal, comment-only SIGHUP reload, and a temporary WAN health flap
// without an IPv4 address change do not send NXT_CT_FLUSH or disrupt active
// TCP connections in shared conntrack zone 4.
//
// Example:
//
//	Running ct-flush-no-op-on-renewal-or-flap opens 4 active TCP connections
//	on isp-a (203.0.113.10) and 4 on isp-b (198.51.101.10), waits for an
//	unchanged DHCPv4 renewal, runs a comment-only SIGHUP reload, flaps isp-a
//	health unhealthy and back to healthy without changing 203.0.113.10, and
//	confirms all 8 TCP connections keep echoing at MTU 1500 and MTU 1600.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ct_flush_noop_network.json
var ctFlushNoOpNetworkJSON []byte

const (
	ctFlushNoOpID = "ct-flush-no-op-on-renewal-or-flap"

	ctFlushNoOpISPADstPort   = 49200
	ctFlushNoOpISPBDstPort   = 49201
	ctFlushNoOpISPABaseSrc   = 25000
	ctFlushNoOpISPBBaseSrc   = 25100
	ctFlushNoOpStreamISPASrc = 49290
	ctFlushNoOpStreamISPADst = 49291
	ctFlushNoOpStreamISPBSrc = 49292
	ctFlushNoOpStreamISPBDst = 49293
	ctFlushNoOpPortStride    = 40
	ctFlushNoOpSrcStride     = 200
)

var (
	errCTFlushNoOpRenewalDropped = errors.New(
		"active TCP connection dropped after unchanged DHCPv4 lease renewal",
	)
	errCTFlushNoOpSIGHUPDropped = errors.New(
		"active TCP connection dropped after comment-only SIGHUP reload",
	)
	errCTFlushNoOpFlapISPBDropped = errors.New(
		"active isp-b TCP connection dropped while isp-a was unhealthy",
	)
	errCTFlushNoOpFlapISPADropped = errors.New(
		"active isp-a TCP connection dropped after temporary WAN health flap",
	)
	errCTFlushNoOpEntryMissing = errors.New(
		"expected OVS conntrack entry missing before no-op events",
	)
	errCTFlushNoOpEntryFlushed = errors.New("OVS conntrack entry vanished after no-op event")
)

type ctNoOpSnapshots struct {
	ispATuples []string
	ispBTuples []string
}

type ctNoOpState struct {
	host          runner.Host
	gatewayClient runner.Gateway
	ispAPool      *runner.ActiveTCPHandle
	ispBPool      *runner.ActiveTCPHandle
	ispAPub       netip.Addr
	ispBPub       netip.Addr
	snapshots     ctNoOpSnapshots
	timing        ctFlushNoOpTiming
}

type ctFlushNoOpTiming struct {
	reconcileSettle time.Duration
	waitTimeout     time.Duration
	wait            func(ctx context.Context, dur time.Duration) error
	waitHealth      func(ctx context.Context, gw runner.Gateway, wantISPAHealthy bool) error
}

func defaultCTFlushNoOpTiming() ctFlushNoOpTiming {
	return ctFlushNoOpTiming{
		reconcileSettle: leaseChangeReconcileSettle,
		waitTimeout:     leaseChangeWaitTimeout,
		wait:            sleepWithContext,
		waitHealth:      waitProviderHealth,
	}
}

// CTFlushNoOpOnRenewalOrFlap returns the
// ct-flush-no-op-on-renewal-or-flap P0 scenario
// definition (MWAN-748).
//
// Callstack: cli > tests > [ct-flush-no-op-on-renewal-or-flap]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newCTFlushNoOpOnRenewalOrFlap (noop_ct_flush.go)
//   - defaultCTFlushNoOpTiming (noop_ct_flush.go)
//
// What it does:
//  1. Starts a pure-Go DHCPv4 server in
//     namespace isp-a offering 203.0.113.10/24
//     with a 12-second lease (6-second T1) while
//     isp-b uses static IPv4 198.51.101.10/24.
//  2. Opens 4 active TCP connections on isp-a
//     and 4 on isp-b in shared zone 4, then runs
//     an unchanged DHCPv4 renewal, a comment-only
//     SIGHUP reload, and an isp-a health flap
//     (unhealthy then healthy) without changing
//     the NAT address, verifying all 8 TCP
//     connections survive every transition.
//  3. Runs post-action bidirectional UDP streams
//     on both ISPs verifying zero drops, >= 90%
//     hardware offload, and zero BGP route
//     withdrawal at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ct-flush-no-op-on-renewal-or-flap" and checks
//	zero conntrack flushes on no-op events at MTU
//	1500 and MTU 1600.
func CTFlushNoOpOnRenewalOrFlap() runner.Test {
	return newCTFlushNoOpOnRenewalOrFlap(defaultCTFlushNoOpTiming())
}

func newCTFlushNoOpOnRenewalOrFlap(timing ctFlushNoOpTiming) runner.Test {
	return runner.Test{
		ID: ctFlushNoOpID,
		Summary: "Verify zero NXT_CT_FLUSH calls on unchanged DHCPv4 lease renewal, " +
			"comment-only SIGHUP reload, or temporary WAN health flap",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ctFlushNoOpNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:      multiISPPorts(),
		BIRDConfig: dscpVLANSteeringBIRDConf,
		DHCPv4Server: &runner.DHCPv4ServerSpec{
			Namespace:     ispANamespace,
			Link:          linkISPA,
			ServerIP:      netip.MustParseAddr("203.0.113.1"),
			ClientIP:      netip.MustParseAddr("203.0.113.10"),
			PrefixLen:     leaseChangeDHCPv4Prefix,
			RouterIP:      netip.MustParseAddr("203.0.113.1"),
			LeaseDuration: leaseChangeDHCPv4Duration,
			InitialDelay:  0,
		},
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  ctFlushNoOpStreams(),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newCTFlushNoOpAction(timing),
		ActionBeforeTraffic:      true,
		ActionCleanup: func(
			ctx context.Context,
			host runner.Host,
			gatewayClient runner.Gateway,
		) error {
			if err := setISPAHealthTargets(ctx, host, true); err != nil {
				return err
			}

			return timing.waitHealth(ctx, gatewayClient, true)
		},
		WatchAfterAction: false,
	}
}

func ctFlushNoOpStreams() []runner.Stream {
	probeV4 := netip.MustParseAddr("10.0.0.2")
	ispAPub := netip.MustParseAddr("203.0.113.10")
	ispBPub := netip.MustParseAddr("198.51.101.10")
	ispATarget := netip.MustParseAddr("198.51.103.2")
	ispBTarget := netip.MustParseAddr("198.51.102.2")
	ispAOutName := "ct-noop-isp-a-out"
	ispBOutName := "ct-noop-isp-b-out"

	return []runner.Stream{
		udpStream(
			ispAOutName,
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(probeV4, ctFlushNoOpStreamISPASrc),
			netip.AddrPortFrom(ispATarget, ctFlushNoOpStreamISPADst),
			netip.AddrPortFrom(ispAPub, 0),
			netip.AddrPortFrom(ispATarget, ctFlushNoOpStreamISPADst),
			"",
		),
		udpStream(
			"ct-noop-isp-a-reply",
			ispANamespace,
			probeNamespace,
			netip.AddrPortFrom(ispATarget, ctFlushNoOpStreamISPADst),
			netip.AddrPortFrom(ispAPub, 0),
			netip.AddrPortFrom(ispATarget, ctFlushNoOpStreamISPADst),
			netip.AddrPortFrom(probeV4, ctFlushNoOpStreamISPASrc),
			ispAOutName,
		),
		udpStream(
			ispBOutName,
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(probeV4, ctFlushNoOpStreamISPBSrc),
			netip.AddrPortFrom(ispBTarget, ctFlushNoOpStreamISPBDst),
			netip.AddrPortFrom(ispBPub, 0),
			netip.AddrPortFrom(ispBTarget, ctFlushNoOpStreamISPBDst),
			"",
		),
		udpStream(
			"ct-noop-isp-b-reply",
			ispBNamespace,
			probeNamespace,
			netip.AddrPortFrom(ispBTarget, ctFlushNoOpStreamISPBDst),
			netip.AddrPortFrom(ispBPub, 0),
			netip.AddrPortFrom(ispBTarget, ctFlushNoOpStreamISPBDst),
			netip.AddrPortFrom(probeV4, ctFlushNoOpStreamISPBSrc),
			ispBOutName,
		),
	}
}

func newCTFlushNoOpAction(
	timing ctFlushNoOpTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var pass uint16

	ispAPub := netip.MustParseAddr("203.0.113.10")
	ispBPub := netip.MustParseAddr("198.51.101.10")

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := pass
		pass++

		portOffset := passIdx * ctFlushNoOpPortStride
		srcOffset := passIdx * ctFlushNoOpSrcStride
		ispADstPort := ctFlushNoOpISPADstPort + portOffset
		ispBDstPort := ctFlushNoOpISPBDstPort + portOffset
		ispABaseSrc := ctFlushNoOpISPABaseSrc + srcOffset
		ispBBaseSrc := ctFlushNoOpISPBBaseSrc + srcOffset

		ispAPool, err := openAndVerifyISPTCP(
			ctx,
			host,
			"pre-noop-isp-a",
			ispANamespace,
			netip.AddrPortFrom(netip.MustParseAddr("198.51.103.2"), ispADstPort),
			ispABaseSrc,
			ispAPub,
		)
		if err != nil {
			return err
		}

		defer func() { _ = ispAPool.Close() }()

		ispBPool, err := openAndVerifyISPTCP(
			ctx,
			host,
			"pre-noop-isp-b",
			ispBNamespace,
			netip.AddrPortFrom(netip.MustParseAddr("198.51.102.2"), ispBDstPort),
			ispBBaseSrc,
			ispBPub,
		)
		if err != nil {
			return err
		}

		defer func() { _ = ispBPool.Close() }()

		snapshots, err := captureNoOpCTSnapshots(
			ctx,
			gatewayClient,
			ispADstPort,
			ispABaseSrc,
			ispBDstPort,
			ispBBaseSrc,
		)
		if err != nil {
			return err
		}

		state := ctNoOpState{
			host:          host,
			gatewayClient: gatewayClient,
			ispAPool:      ispAPool,
			ispBPool:      ispBPool,
			ispAPub:       ispAPub,
			ispBPub:       ispBPub,
			snapshots:     snapshots,
			timing:        timing,
		}

		if err := runUnchangedRenewalCheck(ctx, state); err != nil {
			return err
		}

		if err := runCommentOnlySIGHUPCheck(ctx, state, passIdx); err != nil {
			return err
		}

		return runHealthFlapNoOpCheck(ctx, state)
	}
}

func runUnchangedRenewalCheck(ctx context.Context, state ctNoOpState) error {
	waitCtx, cancel := context.WithTimeout(ctx, state.timing.waitTimeout)
	defer cancel()

	if err := state.host.WaitDHCPv4Renewal(waitCtx, state.ispAPub); err != nil {
		slog.Error("wait for unchanged DHCPv4 renewal failed", "ip", state.ispAPub, "err", err)

		return fmt.Errorf("wait for unchanged DHCPv4 renewal %s: %w", state.ispAPub, err)
	}

	if err := state.timing.wait(ctx, state.timing.reconcileSettle); err != nil {
		return err
	}

	if err := verifyNoOpCTSnapshots(
		ctx,
		state.gatewayClient,
		"post-renewal",
		state.snapshots,
	); err != nil {
		return err
	}

	if err := verifyHandleEcho(
		ctx,
		"post-renewal-isp-a",
		state.ispAPool,
		state.ispAPub,
	); err != nil {
		slog.Error("isp-a TCP dropped after unchanged renewal", "err", err)

		return fmt.Errorf("%w (isp-a): %w", errCTFlushNoOpRenewalDropped, err)
	}

	if err := verifyHandleEcho(
		ctx,
		"post-renewal-isp-b",
		state.ispBPool,
		state.ispBPub,
	); err != nil {
		slog.Error("isp-b TCP dropped after unchanged renewal", "err", err)

		return fmt.Errorf("%w (isp-b): %w", errCTFlushNoOpRenewalDropped, err)
	}

	slog.Info(
		"verified active TCP connections survived unchanged DHCPv4 renewal",
		"ip",
		state.ispAPub,
	)

	return nil
}

func runCommentOnlySIGHUPCheck(
	ctx context.Context,
	state ctNoOpState,
	passIdx uint16,
) error {
	commentedTOML := append(
		append([]byte(nil), dscpVLANSteeringConfigTOML...),
		fmt.Sprintf("\n# ct-flush-no-op-reload-pass-%d\n", passIdx)...,
	)
	reloadCfg := &runner.GatewayConfig{
		NetworkJSON: nil,
		ConfigTOML:  commentedTOML,
	}

	if err := state.gatewayClient.ReloadDaemon(ctx, reloadCfg); err != nil {
		slog.Error("comment-only SIGHUP reload failed", "err", err)

		return fmt.Errorf("comment-only SIGHUP reload: %w", err)
	}

	if err := state.timing.wait(ctx, state.timing.reconcileSettle); err != nil {
		return err
	}

	if err := verifyNoOpCTSnapshots(
		ctx,
		state.gatewayClient,
		"post-sighup",
		state.snapshots,
	); err != nil {
		return err
	}

	if err := verifyHandleEcho(
		ctx,
		"post-sighup-isp-a",
		state.ispAPool,
		state.ispAPub,
	); err != nil {
		slog.Error("isp-a TCP dropped after comment-only SIGHUP reload", "err", err)

		return fmt.Errorf("%w (isp-a): %w", errCTFlushNoOpSIGHUPDropped, err)
	}

	if err := verifyHandleEcho(
		ctx,
		"post-sighup-isp-b",
		state.ispBPool,
		state.ispBPub,
	); err != nil {
		slog.Error("isp-b TCP dropped after comment-only SIGHUP reload", "err", err)

		return fmt.Errorf("%w (isp-b): %w", errCTFlushNoOpSIGHUPDropped, err)
	}

	slog.Info("verified active TCP connections survived comment-only SIGHUP reload")

	return nil
}

func runHealthFlapNoOpCheck(ctx context.Context, state ctNoOpState) error {
	if err := setISPAHealthTargets(ctx, state.host, false); err != nil {
		return err
	}

	if err := state.timing.waitHealth(ctx, state.gatewayClient, false); err != nil {
		return fmt.Errorf("wait for isp-a unhealthy during health flap: %w", err)
	}

	if err := state.timing.wait(ctx, state.timing.reconcileSettle); err != nil {
		return err
	}

	if err := verifyNoOpCTSnapshots(
		ctx,
		state.gatewayClient,
		"during-isp-a-unhealthy",
		state.snapshots,
	); err != nil {
		return err
	}

	if err := verifyHandleEcho(
		ctx,
		"during-flap-isp-b",
		state.ispBPool,
		state.ispBPub,
	); err != nil {
		slog.Error("isp-b TCP dropped while isp-a was unhealthy", "err", err)

		return fmt.Errorf("%w: %w", errCTFlushNoOpFlapISPBDropped, err)
	}

	if err := setISPAHealthTargets(ctx, state.host, true); err != nil {
		return err
	}

	if err := state.timing.waitHealth(ctx, state.gatewayClient, true); err != nil {
		return fmt.Errorf("wait for isp-a recovery during health flap: %w", err)
	}

	if err := state.timing.wait(ctx, state.timing.reconcileSettle); err != nil {
		return err
	}

	if err := verifyNoOpCTSnapshots(
		ctx,
		state.gatewayClient,
		"post-health-flap",
		state.snapshots,
	); err != nil {
		return err
	}

	if err := verifyHandleEcho(ctx, "post-flap-isp-a", state.ispAPool, state.ispAPub); err != nil {
		slog.Error("isp-a TCP dropped after temporary WAN health flap", "err", err)

		return fmt.Errorf("%w: %w", errCTFlushNoOpFlapISPADropped, err)
	}

	if err := verifyHandleEcho(ctx, "post-flap-isp-b", state.ispBPool, state.ispBPub); err != nil {
		slog.Error("isp-b TCP dropped after isp-a health flap recovery", "err", err)

		return fmt.Errorf("%w: %w", errCTFlushNoOpFlapISPBDropped, err)
	}

	slog.Info("verified active TCP connections survived temporary isp-a WAN health flap")

	return nil
}

func captureNoOpCTSnapshots(
	ctx context.Context,
	gatewayClient runner.Gateway,
	ispADstPort uint16,
	ispABaseSrc uint16,
	ispBDstPort uint16,
	ispBBaseSrc uint16,
) (ctNoOpSnapshots, error) {
	dump, err := gatewayClient.DumpConntrack(ctx)
	if err != nil {
		slog.Error("dump baseline OVS conntrack failed", "err", err)

		return ctNoOpSnapshots{ispATuples: nil, ispBTuples: nil},
			fmt.Errorf("dump baseline OVS conntrack: %w", err)
	}

	ispATuples, err := findCTTuples(
		dump,
		"198.51.103.2",
		"203.0.113.10",
		ispADstPort,
		ispABaseSrc,
		ctFlushIsoConns,
	)
	if err != nil {
		return ctNoOpSnapshots{ispATuples: nil, ispBTuples: nil},
			fmt.Errorf("baseline isp-a conntrack: %w", err)
	}

	ispBTuples, err := findCTTuples(
		dump,
		"198.51.102.2",
		"198.51.101.10",
		ispBDstPort,
		ispBBaseSrc,
		ctFlushIsoConns,
	)
	if err != nil {
		return ctNoOpSnapshots{ispATuples: nil, ispBTuples: nil},
			fmt.Errorf("baseline isp-b conntrack: %w", err)
	}

	slog.Info(
		"captured baseline OVS conntrack tuples",
		"isp_a_entries",
		len(ispATuples),
		"isp_b_entries",
		len(ispBTuples),
	)

	return ctNoOpSnapshots{
		ispATuples: ispATuples,
		ispBTuples: ispBTuples,
	}, nil
}

func findCTTuples(
	dump string,
	origDst string,
	replyDst string,
	dstPort uint16,
	baseSrc uint16,
	count int,
) ([]string, error) {
	lines := strings.Split(dump, "\n")
	tuples := make([]string, 0, count)

	for idx := range count {
		origToken := fmt.Sprintf(
			"orig=(src=10.0.0.2,dst=%s,sport=%d,dport=%d)",
			origDst,
			baseSrc+uint16(idx),
			dstPort,
		)
		replyToken := fmt.Sprintf("reply=(src=%s,dst=%s,sport=%d,", origDst, replyDst, dstPort)
		matched := matchCTTupleLine(lines, origToken, replyToken)
		if matched == "" {
			slog.Error(
				"missing expected baseline OVS conntrack entry",
				"orig",
				origToken,
				"reply_dst",
				replyDst,
				"err",
				errCTFlushNoOpEntryMissing,
			)

			return nil, fmt.Errorf(
				"%w: %s reply_dst=%s",
				errCTFlushNoOpEntryMissing,
				origToken,
				replyDst,
			)
		}

		tuples = append(tuples, matched)
	}

	return tuples, nil
}

func matchCTTupleLine(lines []string, origToken string, replyToken string) string {
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !strings.Contains(line, origToken) ||
			!strings.Contains(line, replyToken) ||
			!strings.Contains(line, "zone=4") {
			continue
		}

		if zoneIdx := strings.Index(line, ",zone=4"); zoneIdx > 0 {
			return line[:zoneIdx+len(",zone=4")]
		}

		return origToken
	}

	return ""
}

func verifyNoOpCTSnapshots(
	ctx context.Context,
	gatewayClient runner.Gateway,
	phase string,
	snapshots ctNoOpSnapshots,
) error {
	dump, err := gatewayClient.DumpConntrack(ctx)
	if err != nil {
		slog.Error("dump OVS conntrack failed", "phase", phase, "err", err)

		return fmt.Errorf("dump OVS conntrack at %s: %w", phase, err)
	}

	if err := checkTuplesInDump(dump, phase, "isp-a", snapshots.ispATuples); err != nil {
		return err
	}

	return checkTuplesInDump(dump, phase, "isp-b", snapshots.ispBTuples)
}

func checkTuplesInDump(dump string, phase string, isp string, tuples []string) error {
	for _, tuple := range tuples {
		if !strings.Contains(dump, tuple) {
			slog.Error(
				"OVS conntrack entry vanished after no-op event",
				"phase",
				phase,
				"isp",
				isp,
				"tuple",
				tuple,
				"err",
				errCTFlushNoOpEntryFlushed,
			)

			return fmt.Errorf("%w at %s (%s): %s", errCTFlushNoOpEntryFlushed, phase, isp, tuple)
		}
	}

	return nil
}
