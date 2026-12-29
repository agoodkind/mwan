package ovs

// Select group selection-method scenario (MWAN-795) verifies that mwan-daemon
// programs OpenFlow 1.5 NTR selection-method and selection-parameter fields on
// OVS select groups, updates selection-parameter live via SIGHUP, rejects
// invalid selection-method schemas, and balances IPv4 TCP (hash) and IPv6 UDP
// (dp_hash) flows across isp-a and isp-b with >= 90% OVS-DOCA hardware offload.
//
// Example:
//
//	Running ovs-select-selection-method verifies group 1 with hash basis 42
//	and group 2 with dp_hash parameter 0, reloads them live via SIGHUP to
//	hash basis 99 and dp_hash parameter 7, and confirms balanced IPv4 TCP
//	and IPv6 UDP delivery across isp-a and isp-b at MTU 1500 and MTU 1600.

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

//go:embed configs/ovs_select_selection_method_network.json
var ovsSelectSelectionMethodNetworkJSON []byte

const (
	ovsSelectSelectionMethodID = "ovs-select-selection-method"

	selectMethodGroup1Token     = "group_id=1836515329,type=select"
	selectMethodGroup2Token     = "group_id=1836515330,type=select"
	selectMethodBucket1Token    = "bucket_id:1"
	selectMethodBucket2Token    = "bucket_id:2"
	selectMethodHashToken       = "selection_method=hash"
	selectMethodDPHashToken     = "selection_method=dp_hash"
	selectMethodParam42Token    = "selection_method_param=42"
	selectMethodParam99Token    = "selection_method_param=99"
	selectMethodParam7Token     = "selection_method_param=7"
	selectMethodRestoreTimeout  = 30 * time.Second
	selectMethodFlowCount       = 30
	selectMethodPacketsPerFlow  = 150
	selectMethodRatePPSPerFlow  = 50
	selectMethodPayloadBytes    = 256
	selectMethodTCPConcur       = 6
	selectMethodMinSharePct     = 20.0
	selectMethodPassPortStride  = 10
	selectMethodPassSrcStride   = 300
	selectMethodV4P1BaseSrcPort = 44500
	selectMethodV4P1DstPort     = 45500
	selectMethodV4P2BaseSrcPort = 44700
	selectMethodV4P2DstPort     = 45501
	selectMethodV6P1BaseSrcPort = 44600
	selectMethodV6P1BaseDstPort = 46600
	selectMethodV6P2BaseSrcPort = 44800
	selectMethodV6P2BaseDstPort = 46800
)

var (
	errSelectMethodGroupMismatch = errors.New(
		"OVS select group missing expected selection_method or parameter",
	)
	errSelectMethodVariantBuild = errors.New(
		"failed to build selection-method config variant from embedded template",
	)
	errSelectMethodCheckAccepted = errors.New(
		"mwan-daemon check-network accepted invalid selection-method config",
	)
	errSelectMethodSkewedBalance = errors.New("select group traffic not balanced across both ISPs")
)

// SelectSelectionMethod returns the
// ovs-select-selection-method P0 scenario
// definition (MWAN-795).
//
// Callstack: cli > tests > [ovs-select-selection-method]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - defaultOffloadCheck (streams.go)
//   - newSelectSelectionMethodAction (select_selection_method.go)
//
// What it does:
//  1. Installs a two-ISP OVS-DOCA config with
//     select group 1 using selection-method hash
//     with selection-parameter 42 and select
//     group 2 using selection-method dp_hash
//     with selection-parameter 0.
//  2. Verifies OpenFlow 1.5 dump-groups
//     readback, runs 30-session IPv4 TCP
//     batches on hash and 30-flow IPv6 UDP
//     batches on dp_hash, reloads parameters to
//     99 and 7 via SIGHUP, re-verifies readback
//     and traffic, and checks invalid schema
//     rejection.
//  3. Confirms zero packet loss, >= 90%
//     hardware offload, and zero BGP route
//     withdrawal at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-select-selection-method" and runs at
//	MTU 1500 and MTU 1600.
func SelectSelectionMethod() runner.Test {
	return runner.Test{
		ID: ovsSelectSelectionMethodID,
		Summary: "Verify OpenFlow select group selection-method and selection-parameter " +
			"updates with dual-stack offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsSelectSelectionMethodNetworkJSON,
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
		Action:                   newSelectSelectionMethodAction(),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func buildSelectMethodReloadConfig(base []byte) ([]byte, error) {
	const (
		oldHashParam   = `"selection-parameter": "42"`
		newHashParam   = `"selection-parameter": "99"`
		oldDPHashParam = `"selection-parameter": "0"`
		newDPHashParam = `"selection-parameter": "7"`
	)

	text := string(base)
	if !strings.Contains(text, oldHashParam) || !strings.Contains(text, oldDPHashParam) {
		return nil, errSelectMethodVariantBuild
	}

	updated := strings.Replace(text, oldHashParam, newHashParam, 1)
	updated = strings.Replace(updated, oldDPHashParam, newDPHashParam, 1)

	return []byte(updated), nil
}

func buildInvalidSelectMethodVariants(base []byte) ([]invalidIndirectVariant, error) {
	const (
		selectMethodLine = `"selection-method": "hash",`
		group1Header     = "\"id\": 1,\n            \"type\": \"select\","
		indirectHeader   = "\"id\": 1,\n            \"type\": \"indirect\","
	)

	text := string(base)
	if !strings.Contains(text, selectMethodLine) || !strings.Contains(text, group1Header) {
		return nil, errSelectMethodVariantBuild
	}

	paramWithoutMethod := strings.Replace(text, selectMethodLine, "", 1)
	methodOnIndirect := strings.Replace(text, group1Header, indirectHeader, 1)

	return []invalidIndirectVariant{
		{name: "param-without-method", payload: []byte(paramWithoutMethod)},
		{name: "method-on-indirect", payload: []byte(methodOnIndirect)},
	}, nil
}

func newSelectSelectionMethodAction() func(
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
		dstOffset := pass * selectMethodPassPortStride
		srcOffset := pass * selectMethodPassSrcStride
		pass++

		return verifySelectSelectionMethodPass(ctx, host, gatewayClient, dstOffset, srcOffset)
	}
}

func verifySelectSelectionMethodPass(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	dstOffset uint16,
	srcOffset uint16,
) error {
	if err := checkSelectMethodGroups(
		ctx,
		gatewayClient,
		selectMethodParam42Token,
		"",
	); err != nil {
		return err
	}

	if err := runSelectMethodTrafficPair(
		ctx,
		host,
		selectMethodV4P1DstPort+dstOffset,
		selectMethodV4P1BaseSrcPort+srcOffset,
		selectMethodV6P1BaseSrcPort+srcOffset,
		selectMethodV6P1BaseDstPort+dstOffset,
		"hash-42",
		"dp_hash-0",
	); err != nil {
		return err
	}

	if err := verifySelectMethodReload(ctx, host, gatewayClient, dstOffset, srcOffset); err != nil {
		return err
	}

	if err := checkInvalidSelectMethodRejected(ctx, gatewayClient); err != nil {
		return err
	}

	slog.Info("verified OVS select selection-method and selection-parameter end to end")

	return nil
}

func verifySelectMethodReload(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	dstOffset uint16,
	srcOffset uint16,
) error {
	reloadedJSON, err := buildSelectMethodReloadConfig(ovsSelectSelectionMethodNetworkJSON)
	if err != nil {
		slog.Error("build reloaded selection-parameter config failed", "err", err)

		return err
	}

	needRestore := false
	defer func() {
		if !needRestore {
			return
		}

		restoreCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			selectMethodRestoreTimeout,
		)
		defer cancel()

		restoreCfg := &runner.GatewayConfig{
			NetworkJSON: ovsSelectSelectionMethodNetworkJSON,
			ConfigTOML:  nil,
		}
		if restoreErr := gatewayClient.ReloadDaemon(restoreCtx, restoreCfg); restoreErr != nil {
			slog.Error("restore baseline selection-parameter config failed", "err", restoreErr)
		}
	}()

	needRestore = true
	reloadCfg := &runner.GatewayConfig{NetworkJSON: reloadedJSON, ConfigTOML: nil}
	if err := gatewayClient.ReloadDaemon(ctx, reloadCfg); err != nil {
		slog.Error("reload selection-parameter 99/7 failed", "err", err)

		return fmt.Errorf("reload selection-parameter 99/7: %w", err)
	}

	if err := checkSelectMethodGroups(
		ctx,
		gatewayClient,
		selectMethodParam99Token,
		selectMethodParam7Token,
	); err != nil {
		return err
	}

	if err := runSelectMethodTrafficPair(
		ctx,
		host,
		selectMethodV4P2DstPort+dstOffset,
		selectMethodV4P2BaseSrcPort+srcOffset,
		selectMethodV6P2BaseSrcPort+srcOffset,
		selectMethodV6P2BaseDstPort+dstOffset,
		"hash-99",
		"dp_hash-7",
	); err != nil {
		return err
	}

	restoreCfg := &runner.GatewayConfig{
		NetworkJSON: ovsSelectSelectionMethodNetworkJSON,
		ConfigTOML:  nil,
	}
	if err := gatewayClient.ReloadDaemon(ctx, restoreCfg); err != nil {
		slog.Error("restore baseline selection-parameter config failed", "err", err)

		return fmt.Errorf("restore baseline selection-parameter config: %w", err)
	}

	needRestore = false

	return checkSelectMethodGroups(ctx, gatewayClient, selectMethodParam42Token, "")
}

func runSelectMethodTrafficPair(
	ctx context.Context,
	host runner.Host,
	v4DstPort uint16,
	v4BaseSrcPort uint16,
	v6BaseSrcPort uint16,
	v6BaseDstPort uint16,
	v4Phase string,
	v6Phase string,
) error {
	if err := runSelectMethodIPv4TCPBatch(
		ctx,
		host,
		v4DstPort,
		v4BaseSrcPort,
		v4Phase,
	); err != nil {
		return err
	}

	return runSelectMethodIPv6UDPBatch(ctx, host, v6BaseSrcPort, v6BaseDstPort, v6Phase)
}

func checkSelectMethodGroups(
	ctx context.Context,
	gatewayClient runner.Gateway,
	wantGroup1Param string,
	wantGroup2Param string,
) error {
	raw, err := gatewayClient.DumpGroups(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow groups on br-mwan failed", "err", err)

		return fmt.Errorf("dump OpenFlow groups on %s: %w", ovsBridgeNameMWAN, err)
	}

	return ValidateSelectMethodGroups(raw, wantGroup1Param, wantGroup2Param)
}

// ValidateSelectMethodGroups verifies that
// br-mwan group 1 reports selection_method=hash
// with wantGroup1Param and group 2 reports
// selection_method=dp_hash with optional
// wantGroup2Param, both with two buckets.
//
// Callstack: cli > runner > tests > [ovs-select-selection-method]
//
// Called by:
//
//	checkSelectMethodGroups (select_selection_method.go)
//
// What it does:
//  1. Scans ovs-ofctl OpenFlow 1.5 dump-groups
//     output for managed groups 1 and 2.
//  2. Requires both buckets on each group,
//     selection_method=hash with wantGroup1Param
//     on group 1, and selection_method=dp_hash
//     (plus wantGroup2Param when non-empty) on
//     group 2.
//
// Example:
//
//	A dump containing group 1 with
//	selection_method=hash,selection_method_param=42
//	and group 2 with selection_method=dp_hash and
//	buckets 1 and 2 on both groups returns nil.
func ValidateSelectMethodGroups(
	raw string,
	wantGroup1Param string,
	wantGroup2Param string,
) error {
	lines := strings.Split(raw, "\n")
	group1Line := findGroupLine(lines, selectMethodGroup1Token)
	group2Line := findGroupLine(lines, selectMethodGroup2Token)

	if group1Line == "" ||
		!strings.Contains(group1Line, selectMethodHashToken) ||
		!strings.Contains(group1Line, wantGroup1Param) ||
		!hasBothSelectBuckets(group1Line) {
		slog.Error(
			"group 1 missing expected hash selection method or parameter",
			"want_param",
			wantGroup1Param,
			"line",
			group1Line,
			"err",
			errSelectMethodGroupMismatch,
		)

		return fmt.Errorf(
			"%w: group 1 line=%q want %s and %s",
			errSelectMethodGroupMismatch,
			group1Line,
			selectMethodHashToken,
			wantGroup1Param,
		)
	}

	if group2Line == "" ||
		!strings.Contains(group2Line, selectMethodDPHashToken) ||
		!hasBothSelectBuckets(group2Line) ||
		(wantGroup2Param != "" && !strings.Contains(group2Line, wantGroup2Param)) {
		slog.Error(
			"group 2 missing expected dp_hash selection method or parameter",
			"want_param",
			wantGroup2Param,
			"line",
			group2Line,
			"err",
			errSelectMethodGroupMismatch,
		)

		return fmt.Errorf(
			"%w: group 2 line=%q want %s param=%q",
			errSelectMethodGroupMismatch,
			group2Line,
			selectMethodDPHashToken,
			wantGroup2Param,
		)
	}

	return nil
}

func hasBothSelectBuckets(line string) bool {
	return strings.Contains(line, selectMethodBucket1Token) &&
		strings.Contains(line, selectMethodBucket2Token)
}

func findGroupLine(lines []string, token string) string {
	for _, line := range lines {
		if strings.Contains(line, token) {
			return strings.TrimSpace(line)
		}
	}

	return ""
}

func runSelectMethodIPv4TCPBatch(
	ctx context.Context,
	host runner.Host,
	dstPort uint16,
	baseSrcPort uint16,
	phase string,
) error {
	spec := coldTCPV4Spec(dstPort, baseSrcPort, selectMethodFlowCount, selectMethodTCPConcur)

	report, err := host.RunColdTCP(ctx, spec)
	if err != nil {
		slog.Error("run IPv4 TCP hash selection-method traffic failed", "phase", phase, "err", err)

		return fmt.Errorf("run IPv4 TCP hash selection-method %s: %w", phase, err)
	}

	if err := ValidateColdTCPReport(phase, report, selectMethodFlowCount, true); err != nil {
		return err
	}

	return validateEqualSelectTCPShare(report, phase)
}

func validateEqualSelectTCPShare(report runner.ColdTCPReport, phase string) error {
	ispA, hasA := findColdTCPTarget(report.Targets, ispANamespace)
	ispB, hasB := findColdTCPTarget(report.Targets, ispBNamespace)
	if !hasA || !hasB {
		slog.Error(
			"TCP selection-method target report missing",
			"phase",
			phase,
			"err",
			errColdTCPTargetMissing,
		)

		return fmt.Errorf("%w (%s)", errColdTCPTargetMissing, phase)
	}

	totalCompleted := ispA.Completed + ispB.Completed
	if ispA.Completed == 0 || ispB.Completed == 0 || totalCompleted == 0 {
		slog.Error(
			"TCP selection-method batch did not spread across both ISPs",
			"phase",
			phase,
			"isp_a_completed",
			ispA.Completed,
			"isp_b_completed",
			ispB.Completed,
			"err",
			errSelectMethodSkewedBalance,
		)

		return fmt.Errorf(
			"%w (%s): isp-a=%d isp-b=%d",
			errSelectMethodSkewedBalance,
			phase,
			ispA.Completed,
			ispB.Completed,
		)
	}

	ispAPct := (float64(ispA.Completed) * weightedLBPercentScale) / float64(totalCompleted)
	ispBPct := (float64(ispB.Completed) * weightedLBPercentScale) / float64(totalCompleted)
	if ispAPct < selectMethodMinSharePct || ispBPct < selectMethodMinSharePct {
		slog.Error(
			"TCP selection-method 1:1 balance outside bounds",
			"phase",
			phase,
			"isp_a_pct",
			ispAPct,
			"isp_b_pct",
			ispBPct,
			"err",
			errSelectMethodSkewedBalance,
		)

		return fmt.Errorf(
			"%w (%s): isp-a=%.1f%% isp-b=%.1f%%",
			errSelectMethodSkewedBalance,
			phase,
			ispAPct,
			ispBPct,
		)
	}

	slog.Info(
		"verified hash select group IPv4 TCP batch",
		"phase",
		phase,
		"isp_a_sessions",
		ispA.Completed,
		"isp_b_sessions",
		ispB.Completed,
	)

	return nil
}

func runSelectMethodIPv6UDPBatch(
	ctx context.Context,
	host runner.Host,
	baseSrcPort uint16,
	baseDstPort uint16,
	phase string,
) error {
	innerV6 := netip.MustParseAddr("fd00:10::2")
	innerPrefix := netip.MustParseAddr("fd00:10::")
	ispASrc := translateNPTv648(innerV6, innerPrefix, netip.MustParseAddr("2001:db8:10::"))
	ispBSrc := translateNPTv648(innerV6, innerPrefix, netip.MustParseAddr("2001:db8:11::"))

	spec := runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          innerV6,
		DstIP:          netip.MustParseAddr("2001:db8:22::2"),
		BaseSrcPort:    baseSrcPort,
		BaseDstPort:    baseDstPort,
		FlowCount:      selectMethodFlowCount,
		PacketsPerFlow: selectMethodPacketsPerFlow,
		RatePPSPerFlow: selectMethodRatePPSPerFlow,
		PayloadBytes:   selectMethodPayloadBytes,
		SendTTL:        defaultSendTTL,
		ExpectedTTL:    routedExpectTTL,
		SendReply:      true,
		Targets: []runner.WeightedLBTarget{
			{Namespace: ispANamespace, ExpectedSrcIP: ispASrc},
			{Namespace: ispBNamespace, ExpectedSrcIP: ispBSrc},
		},
	}

	report, err := host.RunWeightedLB(ctx, spec)
	if err != nil {
		slog.Error("run IPv6 dp_hash selection-method traffic failed", "phase", phase, "err", err)

		return fmt.Errorf("run IPv6 dp_hash selection-method %s: %w", phase, err)
	}

	return validateEqualSelectBalance(report, phase)
}

func validateEqualSelectBalance(report runner.WeightedLBReport, phase string) error {
	if err := validateEqualSelectDelivery(report, phase); err != nil {
		return err
	}

	ispA, hasA := findWeightedLBTarget(report.Targets, ispANamespace)
	ispB, hasB := findWeightedLBTarget(report.Targets, ispBNamespace)
	if !hasA || !hasB {
		slog.Error(
			"selection-method target report missing",
			"phase",
			phase,
			"err",
			errWeightedLBTarget,
		)

		return fmt.Errorf("%w (%s)", errWeightedLBTarget, phase)
	}

	return validateEqualSelectShare(ispA, ispB, report.TotalReceived, report.RepliesReceived, phase)
}

func validateEqualSelectDelivery(report runner.WeightedLBReport, phase string) error {
	if report.TotalSent == 0 || report.TotalReceived == 0 {
		slog.Error(
			"selection-method batch measured zero traffic",
			"phase",
			phase,
			"sent",
			report.TotalSent,
			"received",
			report.TotalReceived,
			"err",
			errWeightedLBEmpty,
		)

		return fmt.Errorf(
			"%w (%s): sent=%d received=%d",
			errWeightedLBEmpty,
			phase,
			report.TotalSent,
			report.TotalReceived,
		)
	}

	if report.SendErrors > 0 || report.Lost > 0 ||
		report.WrongSrc > 0 || report.WrongDst > 0 || report.WrongTTL > 0 {
		slog.Error(
			"selection-method delivery check failed",
			"phase",
			phase,
			"lost",
			report.Lost,
			"send_errors",
			report.SendErrors,
			"wrong_src",
			report.WrongSrc,
			"wrong_dst",
			report.WrongDst,
			"wrong_ttl",
			report.WrongTTL,
			"err",
			errWeightedLBDelivery,
		)

		return fmt.Errorf(
			"%w (%s): send_err=%d lost=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d",
			errWeightedLBDelivery,
			phase,
			report.SendErrors,
			report.Lost,
			report.WrongSrc,
			report.WrongDst,
			report.WrongTTL,
		)
	}

	if report.RepliesReceived == 0 {
		slog.Error(
			"selection-method batch received zero replies",
			"phase",
			phase,
			"err",
			errWeightedLBNoReplies,
		)

		return fmt.Errorf("%w (%s)", errWeightedLBNoReplies, phase)
	}

	return nil
}

func validateEqualSelectShare(
	ispA runner.WeightedLBTargetReport,
	ispB runner.WeightedLBTargetReport,
	totalReceived uint64,
	repliesReceived uint64,
	phase string,
) error {
	totalFlows := ispA.Flows + ispB.Flows
	if ispA.Flows == 0 || ispB.Flows == 0 || totalFlows == 0 {
		slog.Error(
			"selection-method batch did not spread flows across both ISPs",
			"phase",
			phase,
			"isp_a_flows",
			ispA.Flows,
			"isp_b_flows",
			ispB.Flows,
			"err",
			errSelectMethodSkewedBalance,
		)

		return fmt.Errorf(
			"%w (%s): isp-a flows=%d isp-b flows=%d",
			errSelectMethodSkewedBalance,
			phase,
			ispA.Flows,
			ispB.Flows,
		)
	}

	ispAFlowPct := (float64(ispA.Flows) * weightedLBPercentScale) / float64(totalFlows)
	ispBFlowPct := (float64(ispB.Flows) * weightedLBPercentScale) / float64(totalFlows)
	ispAPktPct := (float64(ispA.Packets) * weightedLBPercentScale) / float64(totalReceived)
	ispBPktPct := (float64(ispB.Packets) * weightedLBPercentScale) / float64(totalReceived)

	if ispAFlowPct < selectMethodMinSharePct || ispBFlowPct < selectMethodMinSharePct ||
		ispAPktPct < selectMethodMinSharePct || ispBPktPct < selectMethodMinSharePct {
		slog.Error(
			"selection-method 1:1 balance outside bounds",
			"phase",
			phase,
			"isp_a_flow_pct",
			ispAFlowPct,
			"isp_b_flow_pct",
			ispBFlowPct,
			"isp_a_pkt_pct",
			ispAPktPct,
			"isp_b_pkt_pct",
			ispBPktPct,
			"err",
			errSelectMethodSkewedBalance,
		)

		return fmt.Errorf(
			"%w (%s): flows isp-a=%.1f%% isp-b=%.1f%%, packets isp-a=%.1f%% isp-b=%.1f%%",
			errSelectMethodSkewedBalance,
			phase,
			ispAFlowPct,
			ispBFlowPct,
			ispAPktPct,
			ispBPktPct,
		)
	}

	slog.Info(
		"verified select group selection-method batch",
		"phase",
		phase,
		"isp_a_flows",
		ispA.Flows,
		"isp_b_flows",
		ispB.Flows,
		"isp_a_packets",
		ispA.Packets,
		"isp_b_packets",
		ispB.Packets,
		"replies",
		repliesReceived,
	)

	return nil
}

func checkInvalidSelectMethodRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidSelectMethodVariants(ovsSelectSelectionMethodNetworkJSON)
	if err != nil {
		slog.Error("build invalid selection-method variants failed", "err", err)

		return err
	}

	for _, variant := range variants {
		out, checkErr := gatewayClient.CheckNetwork(ctx, variant.payload)
		if checkErr == nil {
			slog.Error(
				"mwan-daemon check-network accepted invalid selection-method config",
				"variant",
				variant.name,
				"output",
				out,
				"err",
				errSelectMethodCheckAccepted,
			)

			return fmt.Errorf("%w: %s", errSelectMethodCheckAccepted, variant.name)
		}
	}

	slog.Info(
		"verified check-network rejected invalid selection-method configs",
		"variants_rejected",
		len(variants),
	)

	return nil
}
