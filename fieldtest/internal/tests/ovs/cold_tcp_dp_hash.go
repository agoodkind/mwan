package ovs

// Cold TCP select-group hashing scenario (MWAN-783, m15 regression check)
// verifies that multi-ISP OVS select groups with omitted selection_method
// install offloaded symmetric L4 hashing (hash(sym_l4(0)), offloaded:yes,
// dp:doca) rather than asymmetric hash(l4(0)). When explicit
// selection_method=dp_hash is configured, cold TCP sessions whose datapath
// flows were evicted past max-idle split SYN and subsequent packets across
// isp-a and isp-b, triggering immediate TCP RSTs.
//
// Example:
//
//	Running cold-tcp-dp-hash-vs-sym-l4 flushes OVS datapath flows with
//	dpctl/del-flows before opening 5 cold IPv6+IPv4 TCP session pairs and a
//	20-session IPv6+IPv4 cold batch across isp-a and isp-b, verifies zero
//	resets and zero failed sessions, inspects dpctl/dump-flows -m for
//	offloaded hash(sym_l4(0)) with zero hash(l4(0)) entries, and checks
//	hardware offload at MTU 1500 and 1600.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	coldTCPDPHashVsSymL4ID = "cold-tcp-dp-hash-vs-sym-l4"

	coldTCPFlushRounds       = 5
	coldTCPBatchSessions     = 20
	coldTCPBatchConcur       = 4
	coldTCPDialTimeout       = 5 * time.Second
	coldTCPPayloadBytes      = 65536
	coldTCPDstPortV6         = 48400
	coldTCPDstPortV4         = 48401
	coldTCPPassPortStride    = 10
	coldTCPPassSrcPortStride = 1000
	coldTCPRoundBasePortV6   = 49000
	coldTCPRoundBasePortV4   = 49100
	coldTCPBatchBasePortV6   = 49200
	coldTCPBatchBasePortV4   = 49300

	dpFlowMarkerSymL4     = "hash(sym_l4("
	dpFlowMarkerAsymL4    = "hash(l4("
	dpFlowMarkerOffloaded = "offloaded:yes"
	dpFlowMarkerDOCA      = "dp:doca"
)

var (
	errColdTCPReset            = errors.New("cold TCP session hit split-ISP TCP reset")
	errColdTCPIncomplete       = errors.New("cold TCP batch did not complete all sessions")
	errColdTCPWrongSrcIP       = errors.New("cold TCP session observed unexpected source IP")
	errColdTCPTargetMissing    = errors.New("cold TCP report missing expected ISP target")
	errColdTCPTargetMismatch   = errors.New("cold TCP target accepted sessions did not complete")
	errColdTCPSingleISPOnly    = errors.New("cold TCP batch did not spread across both ISPs")
	errColdTCPAsymmetricL4Hash = errors.New("OVS datapath installed asymmetric hash(l4) flow")
	errColdTCPMissingSymL4Hash = errors.New("OVS datapath missing hash(sym_l4) flow")
	errColdTCPSymL4NotOffload  = errors.New("OVS datapath hash(sym_l4) flow is not offloaded")
)

// ColdTCPDPHashVsSymL4 returns the
// cold-tcp-dp-hash-vs-sym-l4 P0 scenario
// definition (MWAN-783).
//
// Callstack: cli > tests > [cold-tcp-dp-hash-vs-sym-l4]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Example:
//
//	The returned Test has ID
//	"cold-tcp-dp-hash-vs-sym-l4" and validates
//	cold TCP sessions across two healthy ISPs at
//	MTU 1500 and 1600 with >= 90% offload.
func ColdTCPDPHashVsSymL4() runner.Test {
	return runner.Test{
		ID: coldTCPDPHashVsSymL4ID,
		Summary: "Flush datapath flows before cold IPv6 and IPv4 TCP sessions across multi-ISP " +
			"select groups verifying sym_l4 offload and zero split-ISP resets",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPWeightedLBNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        multiISPPorts(),
		BIRDConfig:   dscpVLANSteeringBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newColdTCPDPHashAction(),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func newColdTCPDPHashAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	var pass uint16

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		portOffset := pass * coldTCPPassPortStride
		srcPortOffset := pass * coldTCPPassSrcPortStride
		pass++

		for round := range uint16(coldTCPFlushRounds) {
			if err := runColdTCPRound(
				ctx,
				host,
				gatewayClient,
				round,
				portOffset,
				srcPortOffset,
			); err != nil {
				return err
			}
		}

		if err := gatewayClient.FlushDatapathFlows(ctx); err != nil {
			slog.Error("flush OVS datapath flows before batch failed", "err", err)

			return fmt.Errorf("flush OVS datapath flows before cold TCP batch: %w", err)
		}

		v6Batch, err := host.RunColdTCP(
			ctx,
			coldTCPV6Spec(
				coldTCPDstPortV6+portOffset,
				coldTCPBatchBasePortV6+srcPortOffset,
				coldTCPBatchSessions,
				coldTCPBatchConcur,
			),
		)
		if err != nil {
			slog.Error("cold IPv6 TCP batch failed", "err", err)

			return fmt.Errorf("run cold IPv6 TCP batch: %w", err)
		}

		if err := ValidateColdTCPReport(
			"cold-batch-v6",
			v6Batch,
			coldTCPBatchSessions,
			true,
		); err != nil {
			return err
		}

		v4Batch, err := host.RunColdTCP(
			ctx,
			coldTCPV4Spec(
				coldTCPDstPortV4+portOffset,
				coldTCPBatchBasePortV4+srcPortOffset,
				coldTCPBatchSessions,
				coldTCPBatchConcur,
			),
		)
		if err != nil {
			slog.Error("cold IPv4 TCP batch failed", "err", err)

			return fmt.Errorf("run cold IPv4 TCP batch: %w", err)
		}

		if err := ValidateColdTCPReport(
			"cold-batch-v4",
			v4Batch,
			coldTCPBatchSessions,
			true,
		); err != nil {
			return err
		}

		rawDPFlows, err := gatewayClient.DumpDatapathFlows(ctx)
		if err != nil {
			slog.Error("dump OVS datapath flows failed", "err", err)

			return fmt.Errorf("dump OVS datapath flows: %w", err)
		}

		return ValidateColdTCPDatapathFlows(rawDPFlows)
	}
}

func runColdTCPRound(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	round uint16,
	portOffset uint16,
	srcPortOffset uint16,
) error {
	if err := gatewayClient.FlushDatapathFlows(ctx); err != nil {
		slog.Error("flush OVS datapath flows failed", "round", round, "err", err)

		return fmt.Errorf("flush OVS datapath flows (round %d): %w", round, err)
	}

	v6Port := coldTCPRoundBasePortV6 + srcPortOffset + round
	v6Report, err := host.RunColdTCP(ctx, coldTCPV6Spec(coldTCPDstPortV6+portOffset, v6Port, 1, 1))
	if err != nil {
		slog.Error("cold IPv6 TCP session failed", "round", round, "err", err)

		return fmt.Errorf("run cold IPv6 TCP session (round %d): %w", round, err)
	}

	if err := ValidateColdTCPReport("cold-round-v6", v6Report, 1, false); err != nil {
		return err
	}

	v4Port := coldTCPRoundBasePortV4 + srcPortOffset + round
	v4Report, err := host.RunColdTCP(ctx, coldTCPV4Spec(coldTCPDstPortV4+portOffset, v4Port, 1, 1))
	if err != nil {
		slog.Error("cold IPv4 TCP session failed", "round", round, "err", err)

		return fmt.Errorf("run cold IPv4 TCP session (round %d): %w", round, err)
	}

	return ValidateColdTCPReport("cold-round-v4", v4Report, 1, false)
}

func coldTCPV6Spec(
	dstPort uint16,
	baseSrcPort uint16,
	sessions int,
	concurrency int,
) runner.ColdTCPSpec {
	innerV6 := netip.MustParseAddr("fd00:10::2")
	innerPrefix := netip.MustParseAddr("fd00:10::")
	ispAExpected := translateNPTv648(innerV6, innerPrefix, netip.MustParseAddr("2001:db8:10::"))
	ispBExpected := translateNPTv648(innerV6, innerPrefix, netip.MustParseAddr("2001:db8:11::"))

	return runner.ColdTCPSpec{
		SendNS:       probeNamespace,
		SrcIP:        innerV6,
		Dst:          netip.AddrPortFrom(netip.MustParseAddr("2001:db8:22::2"), dstPort),
		ListenAddr:   netip.AddrPort{},
		BaseSrcPort:  baseSrcPort,
		Sessions:     sessions,
		Concurrency:  concurrency,
		DialTimeout:  coldTCPDialTimeout,
		PayloadBytes: coldTCPPayloadBytes,
		Targets: []runner.ColdTCPTarget{
			{Namespace: ispANamespace, ExpectedSrcIP: ispAExpected},
			{Namespace: ispBNamespace, ExpectedSrcIP: ispBExpected},
		},
	}
}

func coldTCPV4Spec(
	dstPort uint16,
	baseSrcPort uint16,
	sessions int,
	concurrency int,
) runner.ColdTCPSpec {
	return runner.ColdTCPSpec{
		SendNS:       probeNamespace,
		SrcIP:        netip.MustParseAddr("10.0.0.2"),
		Dst:          netip.AddrPortFrom(netip.MustParseAddr("198.51.103.2"), dstPort),
		ListenAddr:   netip.AddrPort{},
		BaseSrcPort:  baseSrcPort,
		Sessions:     sessions,
		Concurrency:  concurrency,
		DialTimeout:  coldTCPDialTimeout,
		PayloadBytes: coldTCPPayloadBytes,
		Targets: []runner.ColdTCPTarget{
			{Namespace: ispANamespace, ExpectedSrcIP: netip.MustParseAddr("203.0.113.10")},
			{Namespace: ispBNamespace, ExpectedSrcIP: netip.MustParseAddr("198.51.101.10")},
		},
	}
}

// ValidateColdTCPReport verifies that every cold
// TCP session completed with zero resets, zero
// failures, and expected translated source IPs on
// the selected ISP bucket.
//
// Callstack: cli > runner > tests > [cold-tcp-dp-hash-vs-sym-l4]
//
// Called by:
//
//	newColdTCPDPHashAction (cold_tcp_dp_hash.go)
//	runColdTCPRound (cold_tcp_dp_hash.go)
//
// Example:
//
//	20 succeeded sessions with 0 resets, 13
//	completed on isp-a, and 7 completed on isp-b
//	returns nil.
func ValidateColdTCPReport(
	phase string,
	report runner.ColdTCPReport,
	wantSessions int,
	requireBothTargets bool,
) error {
	if report.ResetErrors > 0 {
		slog.Error(
			"cold TCP hit split-ISP reset",
			"phase",
			phase,
			"resets",
			report.ResetErrors,
			"failed",
			report.Failed,
			"err",
			errColdTCPReset,
		)

		return fmt.Errorf(
			"%w (%s): resets=%d failed=%d succeeded=%d",
			errColdTCPReset,
			phase,
			report.ResetErrors,
			report.Failed,
			report.Succeeded,
		)
	}

	if report.Attempted < wantSessions || report.Succeeded < wantSessions || report.Failed > 0 {
		slog.Error(
			"cold TCP batch incomplete",
			"phase",
			phase,
			"attempted",
			report.Attempted,
			"succeeded",
			report.Succeeded,
			"failed",
			report.Failed,
			"err",
			errColdTCPIncomplete,
		)

		return fmt.Errorf(
			"%w (%s): attempted=%d succeeded=%d failed=%d want=%d",
			errColdTCPIncomplete,
			phase,
			report.Attempted,
			report.Succeeded,
			report.Failed,
			wantSessions,
		)
	}

	if report.WrongSrcIP > 0 {
		slog.Error(
			"cold TCP observed wrong translated source IP",
			"phase",
			phase,
			"wrong_src_ip",
			report.WrongSrcIP,
			"err",
			errColdTCPWrongSrcIP,
		)

		return fmt.Errorf(
			"%w (%s): wrong_src_ip=%d",
			errColdTCPWrongSrcIP,
			phase,
			report.WrongSrcIP,
		)
	}

	return validateColdTCPTargets(phase, report.Targets, wantSessions, requireBothTargets)
}

func validateColdTCPTargets(
	phase string,
	targets []runner.ColdTCPTargetReport,
	wantSessions int,
	requireBothTargets bool,
) error {
	ispA, hasA := findColdTCPTarget(targets, ispANamespace)
	ispB, hasB := findColdTCPTarget(targets, ispBNamespace)
	if !hasA || !hasB {
		slog.Error("cold TCP target report missing", "phase", phase, "err", errColdTCPTargetMissing)

		return fmt.Errorf("%w (%s)", errColdTCPTargetMissing, phase)
	}

	if ispA.WrongSrcIP > 0 || ispB.WrongSrcIP > 0 {
		slog.Error(
			"cold TCP target observed wrong source IP",
			"phase",
			phase,
			"isp_a_wrong_src",
			ispA.WrongSrcIP,
			"isp_b_wrong_src",
			ispB.WrongSrcIP,
			"err",
			errColdTCPWrongSrcIP,
		)

		return fmt.Errorf(
			"%w (%s): isp-a=%d isp-b=%d",
			errColdTCPWrongSrcIP,
			phase,
			ispA.WrongSrcIP,
			ispB.WrongSrcIP,
		)
	}

	totalAccepted := ispA.Accepted + ispB.Accepted
	totalCompleted := ispA.Completed + ispB.Completed
	if totalCompleted < wantSessions || ispA.Accepted != ispA.Completed ||
		ispB.Accepted != ispB.Completed {
		slog.Error(
			"cold TCP target accepted/completed mismatch",
			"phase",
			phase,
			"total_accepted",
			totalAccepted,
			"total_completed",
			totalCompleted,
			"isp_a_accepted",
			ispA.Accepted,
			"isp_a_completed",
			ispA.Completed,
			"isp_b_accepted",
			ispB.Accepted,
			"isp_b_completed",
			ispB.Completed,
			"err",
			errColdTCPTargetMismatch,
		)

		return fmt.Errorf(
			"%w (%s): isp-a=%d/%d isp-b=%d/%d want>=%d",
			errColdTCPTargetMismatch,
			phase,
			ispA.Completed,
			ispA.Accepted,
			ispB.Completed,
			ispB.Accepted,
			wantSessions,
		)
	}

	if requireBothTargets && (ispA.Completed == 0 || ispB.Completed == 0) {
		slog.Error(
			"cold TCP batch did not hit both ISP buckets",
			"phase",
			phase,
			"isp_a_completed",
			ispA.Completed,
			"isp_b_completed",
			ispB.Completed,
			"err",
			errColdTCPSingleISPOnly,
		)

		return fmt.Errorf(
			"%w (%s): isp-a=%d isp-b=%d",
			errColdTCPSingleISPOnly,
			phase,
			ispA.Completed,
			ispB.Completed,
		)
	}

	return nil
}

func findColdTCPTarget(
	targets []runner.ColdTCPTargetReport,
	namespace string,
) (runner.ColdTCPTargetReport, bool) {
	for _, target := range targets {
		if target.Namespace == namespace {
			return target, true
		}
	}

	return runner.ColdTCPTargetReport{
		Namespace:  "",
		Accepted:   0,
		Completed:  0,
		WrongSrcIP: 0,
	}, false
}

// ValidateColdTCPDatapathFlows inspects
// ovs-appctl dpctl/dump-flows -m output to
// confirm OVS-DOCA installed offloaded
// hash(sym_l4(...)) entries and zero asymmetric
// hash(l4(...)) entries.
//
// Callstack: cli > runner > tests > [cold-tcp-dp-hash-vs-sym-l4]
//
// Called by:
//
//	newColdTCPDPHashAction (cold_tcp_dp_hash.go)
//
// Example:
//
//	A flow line containing offloaded:yes, dp:doca,
//	and actions:hash(sym_l4(0)),recirc(0x4)
//	returns nil.
func ValidateColdTCPDatapathFlows(raw string) error {
	var symL4Count int
	var offloadedSymL4Count int
	var asymL4Count int

	for rawLine := range strings.Lines(raw) {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		if strings.Contains(line, dpFlowMarkerAsymL4) {
			asymL4Count++
		}

		if strings.Contains(line, dpFlowMarkerSymL4) {
			symL4Count++
			if strings.Contains(line, dpFlowMarkerOffloaded) &&
				strings.Contains(line, dpFlowMarkerDOCA) {
				offloadedSymL4Count++
			}
		}
	}

	if asymL4Count > 0 {
		slog.Error(
			"OVS datapath installed asymmetric hash(l4) flow",
			"asym_l4_flows",
			asymL4Count,
			"err",
			errColdTCPAsymmetricL4Hash,
		)

		return fmt.Errorf("%w: count=%d", errColdTCPAsymmetricL4Hash, asymL4Count)
	}

	if symL4Count == 0 {
		slog.Error("OVS datapath missing hash(sym_l4) flow", "err", errColdTCPMissingSymL4Hash)

		return errColdTCPMissingSymL4Hash
	}

	if offloadedSymL4Count == 0 {
		slog.Error(
			"OVS datapath hash(sym_l4) flow not offloaded to DOCA",
			"sym_l4_flows",
			symL4Count,
			"err",
			errColdTCPSymL4NotOffload,
		)

		return fmt.Errorf("%w: sym_l4_flows=%d", errColdTCPSymL4NotOffload, symL4Count)
	}

	return nil
}
