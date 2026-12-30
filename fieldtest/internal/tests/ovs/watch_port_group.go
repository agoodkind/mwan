package ovs

// Select group watch-port and watch-group scenario (MWAN-744) verifies that
// mwan-daemon installs watch_port and watch_group liveness properties on OVS
// select group buckets, that OVS autonomously shifts dual-stack traffic to the
// remaining live ISP when a watched port goes down while mwan-daemon is
// stopped, and that traffic rebalances when both ports return up.
//
// Example:
//
//	Running ovs-select-watch-port-group stops mwan-daemon, brings
//	en3f0pf0sf12 down to verify watch_group on IPv4 group 2 and watch_port
//	on IPv6 group 4 shift 100% of flows to isp-b, then brings en3f0pf0sf13
//	down to verify watch_port on IPv4 group 2 and watch_group on IPv6
//	group 4 shift 100% of flows to isp-a, and confirms >= 90% OVS-DOCA
//	hardware offload at MTU 1500 and MTU 1600.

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

//go:embed configs/ovs_select_watch_port_group_network.json
var ovsSelectWatchPortGroupNetworkJSON []byte

//go:embed configs/ovs_select_watch_port_group_config.toml
var ovsSelectWatchPortGroupConfigTOML []byte

const (
	ovsSelectWatchPortGroupID = "ovs-select-watch-port-group"

	selectWatchPortISPA = "en3f0pf0sf12"
	selectWatchPortISPB = "en3f0pf0sf13"

	selectWatchGroup1Token    = "group_id=1836515329,type=ff"
	selectWatchGroup2Token    = "group_id=1836515330,type=select"
	selectWatchGroup3Token    = "group_id=1836515331,type=ff"
	selectWatchGroup4Token    = "group_id=1836515332,type=select"
	selectWatchPort9Token     = "watch_port:9"
	selectWatchPort10Token    = "watch_port:10"
	selectWatchGroup1RefToken = "watch_group:1836515329"
	selectWatchGroup3RefToken = "watch_group:1836515331"

	selectWatchRestoreTimeout = 45 * time.Second
	selectWatchFlowCount      = 30
	selectWatchPacketsPerFlow = 100
	selectWatchRatePPSPerFlow = 50
	selectWatchPayloadBytes   = 256
	selectWatchPassSrcStride  = 512
	selectWatchPassDstStride  = 512
	selectWatchPhaseSrcStride = 64
	selectWatchPhaseDstStride = 64
	selectWatchV4BaseSrcPort  = 42062
	selectWatchV4BaseDstPort  = 45049
	selectWatchV6BaseSrcPort  = 43086
	selectWatchV6BaseDstPort  = 46073
	selectWatchPhaseBaseline  = 0
	selectWatchPhaseISPADown  = 1
	selectWatchPhaseISPBDown  = 2
	selectWatchPhaseRestored  = 3
)

var (
	errSelectWatchGroupMismatch = errors.New(
		"OVS groups missing expected watch_port or watch_group properties",
	)
	errSelectWatchShiftFailed = errors.New(
		"OVS select group did not shift 100% of flows to the live ISP bucket",
	)
	errSelectWatchVariantBuild = errors.New(
		"failed to build invalid watch-port/watch-group config variant",
	)
	errSelectWatchCheckAccepted = errors.New(
		"mwan-daemon check-network accepted invalid watch-port/watch-group config",
	)
)

// SelectWatchPortGroup returns the
// ovs-select-watch-port-group P0 scenario
// definition (MWAN-744).
//
// Callstack: cli > tests > [ovs-select-watch-port-group]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - defaultOffloadCheck (streams.go)
//   - newSelectWatchPortGroupAction (watch_port_group.go)
//
// What it does:
//  1. Installs fast-failover groups 1 and 3
//     watching en3f0pf0sf12 and en3f0pf0sf13,
//     and select groups 2 (IPv4) and 4 (IPv6)
//     mixing watch-group and watch-port buckets.
//  2. Stops mwan-daemon, verifies balanced
//     dual-stack traffic, toggles each watched
//     port down and up with OpenFlow mod-port to
//     verify autonomous OVS bucket failover and
//     failback, then restarts mwan-daemon.
//  3. Verifies check-network rejects invalid
//     watch properties and confirms >= 90%
//     hardware offload with zero BGP route
//     withdrawal at MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"ovs-select-watch-port-group" and runs at
//	MTU 1500 and MTU 1600.
func SelectWatchPortGroup() runner.Test {
	return runner.Test{
		ID: ovsSelectWatchPortGroupID,
		Summary: "Verify select group watch-port and watch-group liveness shifts " +
			"dual-stack traffic while mwan-daemon is stopped",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ovsSelectWatchPortGroupNetworkJSON,
			ConfigTOML:  ovsSelectWatchPortGroupConfigTOML,
		},
		Ports:        multiISPPorts(),
		BIRDConfig:   unidirUDPFreezeBIRDConf,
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
		Action:                   newSelectWatchPortGroupAction(),
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func newSelectWatchPortGroupAction() func(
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
		srcOffset := pass * selectWatchPassSrcStride
		dstOffset := pass * selectWatchPassDstStride
		pass++

		return verifySelectWatchPortGroupPass(ctx, host, gatewayClient, srcOffset, dstOffset)
	}
}

func verifySelectWatchPortGroupPass(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
) error {
	if err := checkSelectWatchGroups(ctx, gatewayClient); err != nil {
		return err
	}

	if err := runWatchWhileStopped(
		ctx,
		gatewayClient,
		func(phaseCtx context.Context) error {
			return runSelectWatchPhases(phaseCtx, host, gatewayClient, srcOffset, dstOffset)
		},
	); err != nil {
		return err
	}

	if err := checkInvalidSelectWatchRejected(ctx, gatewayClient); err != nil {
		return err
	}

	slog.Info("verified select group watch-port and watch-group failover end to end")

	return nil
}

func runWatchWhileStopped(
	ctx context.Context,
	gatewayClient runner.Gateway,
	runPhases func(context.Context) error,
) error {
	if err := gatewayClient.StopDaemon(ctx); err != nil {
		slog.Error("stop mwan-daemon before watch-port failover failed", "err", err)

		return fmt.Errorf("stop mwan-daemon: %w", err)
	}

	daemonStopped := true
	defer func() {
		if !daemonStopped {
			return
		}

		restoreCtx, cancel := context.WithTimeout(
			context.WithoutCancel(ctx),
			selectWatchRestoreTimeout,
		)
		defer cancel()

		restoreSelectWatchBaseline(restoreCtx, gatewayClient)
	}()

	if err := runPhases(ctx); err != nil {
		return err
	}

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restart mwan-daemon after watch-port failover failed", "err", err)

		return fmt.Errorf("restart mwan-daemon: %w", err)
	}

	daemonStopped = false

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait mwan-daemon healthy after watch-port failover failed", "err", err)

		return fmt.Errorf("wait mwan-daemon healthy: %w", err)
	}

	return nil
}

func restoreSelectWatchBaseline(ctx context.Context, gatewayClient runner.Gateway) {
	for _, port := range []string{selectWatchPortISPA, selectWatchPortISPB} {
		if err := gatewayClient.SetOVSPortState(ctx, ovsBridgeNameMWAN, port, true); err != nil {
			slog.Error("restore OVS watch port up failed", "port", port, "err", err)
		}
	}

	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restore mwan-daemon failed", "err", err)

		return
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait restored mwan-daemon healthy failed", "err", err)
	}
}

func runSelectWatchPhases(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	srcOffset uint16,
	dstOffset uint16,
) error {
	if err := runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		selectWatchPhaseBaseline,
		"",
		"both-up-stopped",
	); err != nil {
		return err
	}

	if err := gatewayClient.SetOVSPortState(
		ctx,
		ovsBridgeNameMWAN,
		selectWatchPortISPA,
		false,
	); err != nil {
		slog.Error("set isp-a watch port down failed", "port", selectWatchPortISPA, "err", err)

		return fmt.Errorf("set %s down: %w", selectWatchPortISPA, err)
	}

	if err := runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		selectWatchPhaseISPADown,
		ispBNamespace,
		"isp-a-down",
	); err != nil {
		return err
	}

	if err := gatewayClient.SetOVSPortState(
		ctx,
		ovsBridgeNameMWAN,
		selectWatchPortISPA,
		true,
	); err != nil {
		slog.Error("set isp-a watch port up failed", "port", selectWatchPortISPA, "err", err)

		return fmt.Errorf("set %s up: %w", selectWatchPortISPA, err)
	}

	if err := gatewayClient.SetOVSPortState(
		ctx,
		ovsBridgeNameMWAN,
		selectWatchPortISPB,
		false,
	); err != nil {
		slog.Error("set isp-b watch port down failed", "port", selectWatchPortISPB, "err", err)

		return fmt.Errorf("set %s down: %w", selectWatchPortISPB, err)
	}

	if err := runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		selectWatchPhaseISPBDown,
		ispANamespace,
		"isp-b-down",
	); err != nil {
		return err
	}

	if err := gatewayClient.SetOVSPortState(
		ctx,
		ovsBridgeNameMWAN,
		selectWatchPortISPB,
		true,
	); err != nil {
		slog.Error("set isp-b watch port up failed", "port", selectWatchPortISPB, "err", err)

		return fmt.Errorf("set %s up: %w", selectWatchPortISPB, err)
	}

	return runSelectWatchBatchPair(
		ctx,
		host,
		srcOffset,
		dstOffset,
		selectWatchPhaseRestored,
		"",
		"both-restored",
	)
}

func runSelectWatchBatchPair(
	ctx context.Context,
	host runner.Host,
	srcOffset uint16,
	dstOffset uint16,
	phaseIdx uint16,
	onlyTarget string,
	phase string,
) error {
	phaseSrc := srcOffset + (phaseIdx * selectWatchPhaseSrcStride)
	phaseDst := dstOffset + (phaseIdx * selectWatchPhaseDstStride)

	v4Spec := runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          netip.MustParseAddr("10.0.0.2"),
		DstIP:          netip.MustParseAddr("198.51.103.2"),
		BaseSrcPort:    selectWatchV4BaseSrcPort + phaseSrc,
		BaseDstPort:    selectWatchV4BaseDstPort + phaseDst,
		FlowCount:      selectWatchFlowCount,
		PacketsPerFlow: selectWatchPacketsPerFlow,
		RatePPSPerFlow: selectWatchRatePPSPerFlow,
		PayloadBytes:   selectWatchPayloadBytes,
		SendTTL:        defaultSendTTL,
		ExpectedTTL:    routedExpectTTL,
		SendReply:      true,
		Targets: []runner.WeightedLBTarget{
			{Namespace: ispANamespace, ExpectedSrcIP: netip.MustParseAddr("203.0.113.10")},
			{Namespace: ispBNamespace, ExpectedSrcIP: netip.MustParseAddr("198.51.101.10")},
		},
	}

	v4Report, err := host.RunWeightedLB(ctx, v4Spec)
	if err != nil {
		slog.Error("run IPv4 select watch-port traffic failed", "phase", phase, "err", err)

		return fmt.Errorf("run IPv4 select watch-port %s: %w", phase, err)
	}

	if err := ValidateSelectWatchTraffic(v4Report, onlyTarget, phase+"-v4"); err != nil {
		return err
	}

	innerV6 := netip.MustParseAddr("fd00:10::2")
	innerPrefix := netip.MustParseAddr("fd00:10::")
	ispASrc := translateNPTv648(innerV6, innerPrefix, netip.MustParseAddr("2001:db8:10::"))
	ispBSrc := translateNPTv648(innerV6, innerPrefix, netip.MustParseAddr("2001:db8:11::"))

	v6Spec := runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          innerV6,
		DstIP:          netip.MustParseAddr("2001:db8:22::2"),
		BaseSrcPort:    selectWatchV6BaseSrcPort + phaseSrc,
		BaseDstPort:    selectWatchV6BaseDstPort + phaseDst,
		FlowCount:      selectWatchFlowCount,
		PacketsPerFlow: selectWatchPacketsPerFlow,
		RatePPSPerFlow: selectWatchRatePPSPerFlow,
		PayloadBytes:   selectWatchPayloadBytes,
		SendTTL:        defaultSendTTL,
		ExpectedTTL:    routedExpectTTL,
		SendReply:      true,
		Targets: []runner.WeightedLBTarget{
			{Namespace: ispANamespace, ExpectedSrcIP: ispASrc},
			{Namespace: ispBNamespace, ExpectedSrcIP: ispBSrc},
		},
	}

	v6Report, err := host.RunWeightedLB(ctx, v6Spec)
	if err != nil {
		slog.Error("run IPv6 select watch-port traffic failed", "phase", phase, "err", err)

		return fmt.Errorf("run IPv6 select watch-port %s: %w", phase, err)
	}

	return ValidateSelectWatchTraffic(v6Report, onlyTarget, phase+"-v6")
}

// ValidateSelectWatchTraffic checks zero packet
// loss and verifies either balanced 1:1 traffic
// across both ISPs (when onlyTarget is empty) or
// 100% steering to onlyTarget (when one watched
// port is down).
//
// Callstack: cli > runner > tests > [ovs-select-watch-port-group]
//
// Called by:
//
//	runSelectWatchBatchPair (watch_port_group.go)
//
// Example:
//
//	With onlyTarget="isp-b", 30 flows on isp-b
//	and 0 flows on isp-a returns nil.
func ValidateSelectWatchTraffic(
	report runner.WeightedLBReport,
	onlyTarget string,
	phase string,
) error {
	if onlyTarget == "" {
		return validateEqualSelectBalance(report, phase)
	}

	if err := validateEqualSelectDelivery(report, phase); err != nil {
		return err
	}

	ispA, hasA := findWeightedLBTarget(report.Targets, ispANamespace)
	ispB, hasB := findWeightedLBTarget(report.Targets, ispBNamespace)
	if !hasA || !hasB {
		slog.Error("select watch target report missing", "phase", phase, "err", errWeightedLBTarget)

		return fmt.Errorf("%w (%s)", errWeightedLBTarget, phase)
	}

	active := ispA
	idle := ispB
	if onlyTarget == ispBNamespace {
		active = ispB
		idle = ispA
	}

	if idle.Flows != 0 || idle.Packets != 0 || active.Flows != selectWatchFlowCount {
		slog.Error(
			"select watch-port failover did not shift 100% to live ISP",
			"phase",
			phase,
			"want_only",
			onlyTarget,
			"active_flows",
			active.Flows,
			"active_packets",
			active.Packets,
			"idle_flows",
			idle.Flows,
			"idle_packets",
			idle.Packets,
			"err",
			errSelectWatchShiftFailed,
		)

		return fmt.Errorf(
			"%w (%s): want_only=%s active=%d/%d idle=%d/%d",
			errSelectWatchShiftFailed,
			phase,
			onlyTarget,
			active.Flows,
			active.Packets,
			idle.Flows,
			idle.Packets,
		)
	}

	slog.Info(
		"verified select watch-port failover batch",
		"phase",
		phase,
		"only_target",
		onlyTarget,
		"flows",
		active.Flows,
		"packets",
		active.Packets,
		"replies",
		report.RepliesReceived,
	)

	return nil
}

func checkSelectWatchGroups(ctx context.Context, gatewayClient runner.Gateway) error {
	raw, err := gatewayClient.DumpGroups(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow groups on br-mwan failed", "err", err)

		return fmt.Errorf("dump OpenFlow groups on %s: %w", ovsBridgeNameMWAN, err)
	}

	return ValidateSelectWatchGroups(raw)
}

// ValidateSelectWatchGroups verifies that
// br-mwan installs fast-failover groups 1 and 3
// watching ports 9 and 10 and select groups 2
// and 4 referencing watch_port and watch_group.
//
// Callstack: cli > runner > tests > [ovs-select-watch-port-group]
//
// Called by:
//
//	checkSelectWatchGroups (watch_port_group.go)
//
// Example:
//
//	A dump containing group 2 with
//	watch_group:1836515329 and watch_port:10 and
//	group 4 with watch_port:9 and
//	watch_group:1836515331 returns nil.
func ValidateSelectWatchGroups(raw string) error {
	lines := strings.Split(raw, "\n")

	checks := []struct {
		name   string
		header string
		tokens []string
	}{
		{
			name:   "group 1",
			header: selectWatchGroup1Token,
			tokens: []string{selectWatchPort9Token},
		},
		{
			name:   "group 2",
			header: selectWatchGroup2Token,
			tokens: []string{
				selectMethodBucket1Token,
				selectMethodBucket2Token,
				selectWatchGroup1RefToken,
				selectWatchPort10Token,
			},
		},
		{
			name:   "group 3",
			header: selectWatchGroup3Token,
			tokens: []string{selectWatchPort10Token},
		},
		{
			name:   "group 4",
			header: selectWatchGroup4Token,
			tokens: []string{
				selectMethodBucket1Token,
				selectMethodBucket2Token,
				selectWatchPort9Token,
				selectWatchGroup3RefToken,
			},
		},
	}

	for _, check := range checks {
		line := findGroupLine(lines, check.header)
		if line == "" || !containsAllTokens(line, check.tokens) {
			slog.Error(
				"select watch group missing expected properties",
				"group",
				check.name,
				"line",
				line,
				"err",
				errSelectWatchGroupMismatch,
			)

			return fmt.Errorf("%w: %s line=%q", errSelectWatchGroupMismatch, check.name, line)
		}
	}

	return nil
}

func containsAllTokens(line string, tokens []string) bool {
	for _, token := range tokens {
		if !strings.Contains(line, token) {
			return false
		}
	}

	return true
}

func buildInvalidSelectWatchVariants(base []byte) ([]invalidIndirectVariant, error) {
	const (
		group1Header   = "\"id\": 1,\n            \"type\": \"fast-failover\","
		group1All      = "\"id\": 1,\n            \"type\": \"all\","
		group2Header   = "\"id\": 2,\n            \"type\": \"select\","
		group2Indirect = "\"id\": 2,\n            \"type\": \"indirect\","
	)

	text := string(base)
	if !strings.Contains(text, group1Header) || !strings.Contains(text, group2Header) {
		return nil, errSelectWatchVariantBuild
	}

	watchPortOnAll := strings.Replace(text, group1Header, group1All, 1)
	watchGroupOnIndirect := strings.Replace(text, group2Header, group2Indirect, 1)

	return []invalidIndirectVariant{
		{name: "watch-port-on-all", payload: []byte(watchPortOnAll)},
		{name: "watch-group-on-indirect", payload: []byte(watchGroupOnIndirect)},
	}, nil
}

func checkInvalidSelectWatchRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildInvalidSelectWatchVariants(ovsSelectWatchPortGroupNetworkJSON)
	if err != nil {
		slog.Error("build invalid select watch variants failed", "err", err)

		return err
	}

	return verifyInvalidWatchVariantsRejected(
		ctx,
		gatewayClient,
		variants,
		errSelectWatchCheckAccepted,
		"watch-port/watch-group",
	)
}

func verifyInvalidWatchVariantsRejected(
	ctx context.Context,
	gatewayClient runner.Gateway,
	variants []invalidIndirectVariant,
	acceptedErr error,
	kind string,
) error {
	for _, variant := range variants {
		out, checkErr := gatewayClient.CheckNetwork(ctx, variant.payload)
		if checkErr == nil {
			slog.Error(
				"mwan-daemon check-network accepted invalid config",
				"kind",
				kind,
				"variant",
				variant.name,
				"output",
				out,
				"err",
				acceptedErr,
			)

			return fmt.Errorf("%w: %s", acceptedErr, variant.name)
		}
	}

	slog.Info(
		"verified check-network rejected invalid configs",
		"kind",
		kind,
		"variants_rejected",
		len(variants),
	)

	return nil
}
