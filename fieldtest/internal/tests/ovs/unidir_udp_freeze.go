package ovs

// Unidirectional UDP offload freeze check reproduces or refutes the BlueField-2
// OVS-DOCA packet-core freeze observed when other_config:hw-offload-ct-unidir-udp-enabled
// is set to true under short UDP connection bursts.
//
// Example:
//
//	Running unidir-udp-offload-freeze saves the active OpenFlow rules from br-mwan,
//	stops mwan-daemon, enables hw-offload-ct-unidir-udp-enabled, restarts ovs-vswitchd,
//	reinstalls the saved rules, runs a 15-second uncapped two-way UDP echo burst
//	across 64 workers cycling source ports 10000..64999 plus an uncapped reverse
//	IPv4 UDP iperf3 stream, checks ovs-vswitchd.log for CQE ERR or ovs_rcu blocked
//	warnings, verifies zero echo timeouts, and restores the baseline.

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

//go:embed configs/unidir_udp_freeze_config.toml
var unidirUDPFreezeConfigTOML []byte

//go:embed configs/unidir_udp_freeze_bird.conf
var unidirUDPFreezeBIRDConf []byte

const (
	unidirUDPOffloadFreezeID  = "unidir-udp-offload-freeze"
	ovsKeyUnidirUDPOffload    = "hw-offload-ct-unidir-udp-enabled"
	ovsBridgeNameMWAN         = "br-mwan"
	unidirUDPBurstBasePort    = 10000
	unidirUDPBurstMaxPort     = 64999
	unidirUDPBurstDstPort     = 48300
	unidirUDPBurstConcurrency = 64
	unidirUDPBurstDuration    = 15 * time.Second
	unidirUDPReplyTimeout     = 2 * time.Second
	unidirUDPReversePort      = 5204
	unidirUDPReverseDuration  = 15 * time.Second
	unidirUDPReverseGrace     = 30 * time.Second
	unidirUDPReverseTimeout   = unidirUDPReverseDuration + unidirUDPReverseGrace
	unidirUDPLogTailLines     = 4000
	unidirUDPRestoreTimeout   = 45 * time.Second
	unidirUDPStreamProbeV4    = 46901
	unidirUDPStreamISPV4      = 47901
	unidirUDPStreamProbeV6    = 46902
	unidirUDPStreamISPV6      = 47902
	unidirUDPStreamProbeV6In  = 46903
	unidirUDPStreamISPV6In    = 47903
	ovsLogMarkerUnidirEnabled = "Conntrack unidirectional UDP offloading is enabled"
	ovsLogMarkerCQEErr        = "CQE ERR"
	ovsLogMarkerRCUBlocked    = "ovs_rcu"
	ovsLogMarkerBlockedWord   = "blocked"
)

var (
	errUnidirUDPNoFlows    = errors.New("no OpenFlow rules dumped from br-mwan before test")
	errUnidirUDPNotEnabled = errors.New(
		"ovs-vswitchd.log did not confirm unidirectional UDP offload enabled",
	)
	errUnidirUDPFreezeSignals = errors.New(
		"OVS-DOCA logged CQE ERR or ovs_rcu blocked warnings during unidirectional UDP burst",
	)
	errUnidirUDPEchoLoss = errors.New(
		"two-way UDP echo burst timed out under unidirectional UDP offload",
	)
)

// UnidirUDPOffloadFreeze returns the unidir-udp-offload-freeze scenario
// definition.
//
// Callstack: cli > tests > [unidir-udp-offload-freeze]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Example:
//
//	The returned Test has ID "unidir-udp-offload-freeze" and checks MTU 1500 and
//	1600 after restoring the card baseline.
func UnidirUDPOffloadFreeze() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: unidirUDPOffloadFreezeID,
		summary: "Reproduce or refute OVS-DOCA packet-core freeze with " +
			"hw-offload-ct-unidir-udp-enabled=true under short UDP bursts",
		networkJSON: speedNetworkJSON,
		configTOML:  unidirUDPFreezeConfigTOML,
		birdConf:    unidirUDPFreezeBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "unidir-udp-post-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   unidirUDPStreamProbeV4,
			portISPV4:     unidirUDPStreamISPV4,
			portProbeV6:   unidirUDPStreamProbeV6,
			portISPV6:     unidirUDPStreamISPV6,
			portProbeV6In: unidirUDPStreamProbeV6In,
			portISPV6In:   unidirUDPStreamISPV6In,
		},
		action: newUnidirUDPFreezeAction(),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func newUnidirUDPFreezeAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		origValue, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyUnidirUDPOffload)
		if err != nil {
			slog.Error("read original unidirectional UDP offload setting failed", "err", err)

			return fmt.Errorf("read original %s: %w", ovsKeyUnidirUDPOffload, err)
		}

		flowLines, err := dumpNormalizedOVSFlows(ctx, gatewayClient)
		if err != nil {
			return err
		}

		defer restoreUnidirUDPBaseline(ctx, host, gatewayClient, origValue)

		if err := enableUnidirUDPOffloadAndRestoreFlows(ctx, gatewayClient, flowLines); err != nil {
			return err
		}

		beforeCQE, beforeRCU, err := readOVSFreezeLogBaseline(ctx, gatewayClient)
		if err != nil {
			return err
		}

		return runUnidirUDPBurstAndVerifyLogs(ctx, host, gatewayClient, beforeCQE, beforeRCU)
	}
}

func dumpNormalizedOVSFlows(
	ctx context.Context,
	gatewayClient runner.Gateway,
) ([]string, error) {
	rawFlows, err := gatewayClient.DumpFlows(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow rules failed", "bridge", ovsBridgeNameMWAN, "err", err)

		return nil, fmt.Errorf("dump OpenFlow rules from %s: %w", ovsBridgeNameMWAN, err)
	}

	flowLines := normalizeDumpFlowsForAdd(rawFlows)
	if len(flowLines) == 0 {
		slog.Error(
			"no OpenFlow rules dumped",
			"bridge",
			ovsBridgeNameMWAN,
			"err",
			errUnidirUDPNoFlows,
		)

		return nil, errUnidirUDPNoFlows
	}

	return flowLines, nil
}

func readOVSFreezeLogBaseline(
	ctx context.Context,
	gatewayClient runner.Gateway,
) (int, int, error) {
	beforeLog, err := gatewayClient.ReadOVSLogTail(ctx, unidirUDPLogTailLines)
	if err != nil {
		slog.Error("read baseline ovs-vswitchd.log failed", "err", err)

		return 0, 0, fmt.Errorf("read baseline ovs-vswitchd.log: %w", err)
	}

	beforeCQE, beforeRCU := countOVSFreezeMarkers(beforeLog)

	return beforeCQE, beforeRCU, nil
}

func enableUnidirUDPOffloadAndRestoreFlows(
	ctx context.Context,
	gatewayClient runner.Gateway,
	flowLines []string,
) error {
	if err := gatewayClient.StopDaemon(ctx); err != nil {
		slog.Error("stop mwan-daemon failed", "err", err)

		return fmt.Errorf("stop mwan-daemon before enabling unidirectional UDP offload: %w", err)
	}

	if err := gatewayClient.SetOVSOtherConfig(ctx, ovsKeyUnidirUDPOffload, "true"); err != nil {
		slog.Error("enable unidirectional UDP offload failed", "err", err)

		return fmt.Errorf("enable %s: %w", ovsKeyUnidirUDPOffload, err)
	}

	if err := gatewayClient.RestartOVS(ctx); err != nil {
		slog.Error("restart ovs-vswitchd failed", "err", err)

		return fmt.Errorf("restart ovs-vswitchd with unidirectional UDP offload enabled: %w", err)
	}

	afterRestartLog, err := gatewayClient.ReadOVSLogTail(ctx, unidirUDPLogTailLines)
	if err != nil {
		slog.Error("read ovs-vswitchd.log after restart failed", "err", err)

		return fmt.Errorf("read ovs-vswitchd.log after restart: %w", err)
	}

	if !strings.Contains(afterRestartLog, ovsLogMarkerUnidirEnabled) {
		slog.Error("unidirectional UDP offload log marker absent", "err", errUnidirUDPNotEnabled)

		return errUnidirUDPNotEnabled
	}

	if err := gatewayClient.RestoreOVSFlows(ctx, ovsBridgeNameMWAN, flowLines); err != nil {
		slog.Error("restore OpenFlow rules failed", "bridge", ovsBridgeNameMWAN, "err", err)

		return fmt.Errorf("restore OpenFlow rules on %s: %w", ovsBridgeNameMWAN, err)
	}

	return nil
}

func runUnidirUDPBurstAndVerifyLogs(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	beforeCQE int,
	beforeRCU int,
) error {
	slog.Info(
		"starting two-way UDP echo burst",
		"duration",
		unidirUDPBurstDuration,
		"concurrency",
		unidirUDPBurstConcurrency,
	)

	startTime := time.Now()

	echoReport, err := host.RunUDPEchoBurst(ctx, unidirUDPEchoBurstSpec())
	if err != nil {
		slog.Error("two-way UDP echo burst failed", "err", err)

		return fmt.Errorf("run two-way UDP echo burst: %w", err)
	}

	echoDuration := time.Since(startTime)

	slog.Info(
		"finished two-way UDP echo burst",
		"echo_attempted",
		echoReport.Attempted,
		"echo_replied",
		echoReport.Replied,
		"echo_timed_out",
		echoReport.TimedOut,
		"echo_replies_per_sec",
		echoReport.RepliesPerSec,
		"echo_duration_ms",
		echoDuration.Milliseconds(),
	)

	slog.Info(
		"starting reverse IPv4 UDP stream",
		"duration",
		unidirUDPReverseDuration,
		"timeout",
		unidirUDPReverseTimeout,
	)

	reverseCtx, cancelReverse := context.WithTimeout(ctx, unidirUDPReverseTimeout)
	defer cancelReverse()

	reverseReport, err := host.RunThroughput(reverseCtx, unidirUDPReverseSpec(), mtuStandard)
	if err != nil {
		slog.Error("unbounded reverse IPv4 UDP under unidir offload failed", "err", err)

		return fmt.Errorf("unbounded reverse IPv4 UDP: %w", err)
	}

	slog.Info(
		"finished reverse IPv4 UDP stream",
		"reverse_udp_mbps",
		reverseReport.TotalMbps,
		"reverse_udp_pps",
		reverseReport.TotalPPS,
	)

	afterLog, err := gatewayClient.ReadOVSLogTail(ctx, unidirUDPLogTailLines)
	if err != nil {
		slog.Error("read ovs-vswitchd.log after UDP burst failed", "err", err)

		return fmt.Errorf("read ovs-vswitchd.log after UDP burst: %w", err)
	}

	afterCQE, afterRCU := countOVSFreezeMarkers(afterLog)
	newCQE := max(0, afterCQE-beforeCQE)
	newRCU := max(0, afterRCU-beforeRCU)

	return evaluateUnidirUDPResults(echoReport, echoDuration, reverseReport, newCQE, newRCU)
}

func evaluateUnidirUDPResults(
	echoReport runner.UDPEchoBurstReport,
	echoDuration time.Duration,
	reverseReport runner.ThroughputReport,
	newCQE int,
	newRCU int,
) error {
	slog.Info(
		"unidir UDP offload freeze check",
		"echo_attempted",
		echoReport.Attempted,
		"echo_replied",
		echoReport.Replied,
		"echo_timed_out",
		echoReport.TimedOut,
		"echo_replies_per_sec",
		echoReport.RepliesPerSec,
		"echo_duration_ms",
		echoDuration.Milliseconds(),
		"reverse_udp_mbps",
		reverseReport.TotalMbps,
		"reverse_udp_pps",
		reverseReport.TotalPPS,
		"new_cqe_err",
		newCQE,
		"new_rcu_blocked",
		newRCU,
	)

	if newCQE > 0 || newRCU > 0 {
		slog.Error(
			"OVS-DOCA freeze signals detected",
			"new_cqe_err",
			newCQE,
			"new_rcu_blocked",
			newRCU,
			"err",
			errUnidirUDPFreezeSignals,
		)

		return fmt.Errorf(
			"%w: new_cqe_err=%d new_rcu_blocked=%d",
			errUnidirUDPFreezeSignals,
			newCQE,
			newRCU,
		)
	}

	if echoReport.TimedOut > 0 {
		slog.Error(
			"two-way UDP echo replies timed out",
			"echo_attempted",
			echoReport.Attempted,
			"echo_replied",
			echoReport.Replied,
			"echo_timed_out",
			echoReport.TimedOut,
			"err",
			errUnidirUDPEchoLoss,
		)

		return fmt.Errorf(
			"%w: attempted=%d replied=%d timed_out=%d",
			errUnidirUDPEchoLoss,
			echoReport.Attempted,
			echoReport.Replied,
			echoReport.TimedOut,
		)
	}

	return nil
}

func unidirUDPEchoBurstSpec() runner.UDPEchoBurstSpec {
	dst := netip.AddrPortFrom(netip.MustParseAddr(speedServerIP), unidirUDPBurstDstPort)

	return runner.UDPEchoBurstSpec{
		SendNS:       probeNamespace,
		RecvNS:       ispNamespace,
		ExtraRecvNS:  nil,
		SrcIP:        netip.MustParseAddr("10.0.0.2"),
		Dst:          dst,
		ListenAddr:   netip.AddrPort{},
		BaseSrcPort:  unidirUDPBurstBasePort,
		MaxSrcPort:   unidirUDPBurstMaxPort,
		Duration:     unidirUDPBurstDuration,
		Concurrency:  unidirUDPBurstConcurrency,
		ReplyTimeout: unidirUDPReplyTimeout,
	}
}

func unidirUDPReverseSpec() runner.ThroughputSpec {
	return runner.ThroughputSpec{
		Protocol:        protocolNameUDP,
		Bidirectional:   false,
		Reverse:         true,
		ParallelStreams: 0,
		Duration:        unidirUDPReverseDuration,
		Bitrate:         udpUncappedBit,
		PayloadBytes:    0,
		ServerNS:        ispNamespace,
		ServerBind:      speedServerIP,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      speedServerIP,
		Port:            unidirUDPReversePort,
		MTUPortStride:   0,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPNIC,
		Phases:          nil,
	}
}

func restoreUnidirUDPBaseline(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	origValue string,
) {
	slog.Info("restoring unidirectional UDP offload baseline", "orig", origValue)

	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unidirUDPRestoreTimeout)
	defer cancel()

	if err := gatewayClient.SetOVSOtherConfig(
		restoreCtx,
		ovsKeyUnidirUDPOffload,
		origValue,
	); err != nil {
		slog.Error(
			"restore unidirectional UDP offload setting failed",
			"orig",
			origValue,
			"err",
			err,
		)
	}

	if err := gatewayClient.RestartOVS(restoreCtx); err != nil {
		slog.Error("restart ovs-vswitchd during baseline restore failed", "err", err)
	}

	if err := gatewayClient.RestartDaemon(restoreCtx); err != nil {
		slog.Error("restart mwan-daemon during baseline restore failed", "err", err)

		return
	}

	if err := gatewayClient.WaitHealthy(restoreCtx); err != nil {
		slog.Error("wait healthy during baseline restore failed", "err", err)

		return
	}

	if err := waitPMDRoutes(restoreCtx, host, pmdBaselineRXQ); err != nil {
		slog.Error("wait routes during baseline restore failed", "err", err)

		return
	}

	slog.Info("restored unidirectional UDP offload baseline", "orig", origValue)
}

// normalizeDumpFlowsForAdd strips runtime statistics from ovs-ofctl dump-flows
// output so ovs-ofctl add-flows can reinstall the exact rules after an OVS
// restart.
func normalizeDumpFlowsForAdd(raw string) []string {
	var rules []string

	for rawLine := range strings.Lines(raw) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "OFPST_FLOW") ||
			strings.HasPrefix(line, "NXST_FLOW") {
			continue
		}

		matchPart, actionsPart, ok := strings.Cut(line, " actions=")
		if !ok {
			continue
		}

		var keptFields []string

		for token := range strings.SplitSeq(matchPart, ",") {
			field := strings.TrimSpace(token)
			if field == "" || isDumpFlowStatField(field) {
				continue
			}

			// ovs-ofctl dump-flows separates runtime fields from match tokens with a space.
			for sub := range strings.FieldsSeq(field) {
				if isDumpFlowStatField(sub) {
					continue
				}

				keptFields = append(keptFields, sub)
			}
		}

		if len(keptFields) == 0 {
			continue
		}

		rules = append(
			rules,
			strings.Join(keptFields, ",")+" actions="+strings.TrimSpace(actionsPart),
		)
	}

	return rules
}

func isDumpFlowStatField(field string) bool {
	prefixes := [8]string{
		"cookie=",
		"duration=",
		"n_packets=",
		"n_bytes=",
		"idle_age=",
		"hard_age=",
		"send_flow_rem",
		"reset_counts",
	}

	for _, prefix := range prefixes {
		if strings.HasPrefix(field, prefix) {
			return true
		}
	}

	return false
}

func countOVSFreezeMarkers(logText string) (int, int) {
	cqeCount := 0
	rcuCount := 0

	for rawLine := range strings.Lines(logText) {
		if strings.Contains(rawLine, ovsLogMarkerCQEErr) {
			cqeCount++
		}

		if strings.Contains(rawLine, ovsLogMarkerRCUBlocked) &&
			strings.Contains(rawLine, ovsLogMarkerBlockedWord) {
			rcuCount++
		}
	}

	return cqeCount, rcuCount
}
