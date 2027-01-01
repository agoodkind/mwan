package ovs

// M14 6-core multi-ISP VXLAN unidirectional UDP offload freeze check
// reproduces or refutes the November 2026 m14 BlueField-2 OVS-DOCA packet-core
// freeze under 6 PMD cores (pmd-cpu-mask=0xfc, n_rxq=6), an active OpenFlow
// select group balancing IPv4 UDP across VLAN isp-a and VXLAN-backed isp-b,
// and hw-offload-ct-unidir-udp-enabled=true.
//
// Example:
//
//	Running m14-unidir-udp-echo-6core-vxlan saves active OpenFlow groups and
//	rules from br-mwan, stops mwan-daemon, enables
//	hw-offload-ct-unidir-udp-enabled=true with pmd-cpu-mask=0xfc and n_rxq=6,
//	restarts ovs-vswitchd, restores groups and rules, snapshots the post-start
//	OVS log tail, runs a 15-second uncapped two-way UDP echo burst across 64
//	workers to 198.51.103.2:48300 with echo responders in both isp-a and isp-b,
//	checks for new CQE ERR or ovs_rcu blocked warnings and zero timeouts, and
//	restores the baseline.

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

//go:embed configs/m14_unidir_udp_freeze_network.json
var m14UnidirUDPFreezeNetworkJSON []byte

const (
	m14UnidirUDPEcho6CoreVXLANID = "m14-unidir-udp-echo-6core-vxlan"
	m14PMDCPUMask                = "0xfc"
	m14PMDRXQueues               = 6
	m14SharedEchoTargetV4        = "198.51.103.2"
	m14StreamProbeV4             = 46911
	m14StreamISPAV4              = 47911
	m14StreamProbeV6             = 46912
	m14StreamISPAV6              = 47912
	m14StreamProbeV6In           = 46913
	m14StreamISPAV6In            = 47913
)

var errM14NoGroups = errors.New("no OpenFlow groups dumped from br-mwan before test")

// M14UnidirUDPEcho6CoreVXLAN returns the m14-unidir-udp-echo-6core-vxlan
// scenario definition.
//
// Callstack: cli > tests > [m14-unidir-udp-echo-6core-vxlan]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Example:
//
//	The returned Test has ID "m14-unidir-udp-echo-6core-vxlan" and checks
//	two-way UDP echo bursts over 6 PMD cores with a multi-ISP VLAN and VXLAN
//	topology before restoring the card baseline and running MTU 1500 and 1600
//	steady-state checks.
func M14UnidirUDPEcho6CoreVXLAN() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: m14UnidirUDPEcho6CoreVXLANID,
		summary: "Reproduce or refute m14 OVS-DOCA freeze with 6 PMD cores (0xfc, n_rxq=6), " +
			"multi-ISP select group, VXLAN tunnel port, and hw-offload-ct-unidir-udp-enabled=true",
		networkJSON: m14UnidirUDPFreezeNetworkJSON,
		configTOML:  unidirUDPFreezeConfigTOML,
		birdConf:    unidirUDPFreezeBIRDConf,
		ports:       m14UnidirUDPFreezePorts(),
		streams: dualStackSpec{
			namePrefix:    "m14-unidir-post-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   m14StreamProbeV4,
			portISPV4:     m14StreamISPAV4,
			portProbeV6:   m14StreamProbeV6,
			portISPV6:     m14StreamISPAV6,
			portProbeV6In: m14StreamProbeV6In,
			portISPV6In:   m14StreamISPAV6In,
		},
		action: newM14UnidirUDPFreezeAction(),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func m14UnidirUDPFreezePorts() []runner.HostPort {
	ports := multiISPPorts()

	return append(
		ports,
		runner.HostPort{
			Namespace:  ispBNamespace,
			Link:       table0VXLANLink,
			ParentLink: linkISPB,
			VLANID:     0,
			Tunnel: &runner.HostTunnel{
				Type:   tunnelTypeVXLAN,
				VNI:    table0VXLANVNI,
				Local:  netip.MustParseAddr("198.51.101.1"),
				Remote: netip.MustParseAddr("198.51.101.10"),
				Port:   table0VXLANPort,
			},
			MAC: "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.104.1/24"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
	)
}

func newM14UnidirUDPFreezeAction() func(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		origUnidir, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyUnidirUDPOffload)
		if err != nil {
			slog.Error("read original unidirectional UDP offload setting failed", "err", err)

			return fmt.Errorf("read original %s: %w", ovsKeyUnidirUDPOffload, err)
		}

		origMask, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyPMDCPUMask)
		if err != nil {
			slog.Error("read original pmd-cpu-mask failed", "err", err)

			return fmt.Errorf("read original %s: %w", ovsKeyPMDCPUMask, err)
		}

		groupLines, err := dumpNormalizedOVSGroups(ctx, gatewayClient)
		if err != nil {
			return err
		}

		flowLines, err := dumpNormalizedOVSFlows(ctx, gatewayClient)
		if err != nil {
			return err
		}

		defer restoreM14UnidirUDPBaseline(ctx, host, gatewayClient, origUnidir, origMask)

		if err := enableM14UnidirUDPAndRestoreOVS(
			ctx,
			gatewayClient,
			groupLines,
			flowLines,
		); err != nil {
			return err
		}

		beforeCQE, beforeRCU, err := readOVSFreezeLogBaseline(ctx, gatewayClient)
		if err != nil {
			return err
		}

		return runM14UnidirUDPBurstAndVerifyLogs(ctx, host, gatewayClient, beforeCQE, beforeRCU)
	}
}

func dumpNormalizedOVSGroups(
	ctx context.Context,
	gatewayClient runner.Gateway,
) ([]string, error) {
	rawGroups, err := gatewayClient.DumpGroups(ctx, ovsBridgeNameMWAN)
	if err != nil {
		slog.Error("dump OpenFlow groups failed", "bridge", ovsBridgeNameMWAN, "err", err)

		return nil, fmt.Errorf("dump OpenFlow groups from %s: %w", ovsBridgeNameMWAN, err)
	}

	groupLines := normalizeDumpGroupsForAdd(rawGroups)
	if len(groupLines) == 0 {
		slog.Error("no OpenFlow groups dumped", "bridge", ovsBridgeNameMWAN, "err", errM14NoGroups)

		return nil, errM14NoGroups
	}

	return groupLines, nil
}

func enableM14UnidirUDPAndRestoreOVS(
	ctx context.Context,
	gatewayClient runner.Gateway,
	groupLines []string,
	flowLines []string,
) error {
	if err := gatewayClient.StopDaemon(ctx); err != nil {
		slog.Error("stop mwan-daemon failed", "err", err)

		return fmt.Errorf("stop mwan-daemon before enabling m14 test: %w", err)
	}

	if err := gatewayClient.SetOVSOtherConfig(ctx, ovsKeyUnidirUDPOffload, "true"); err != nil {
		slog.Error("enable unidirectional UDP offload failed", "err", err)

		return fmt.Errorf("enable %s: %w", ovsKeyUnidirUDPOffload, err)
	}

	if err := gatewayClient.SetPMDCores(ctx, m14PMDCPUMask, m14PMDRXQueues); err != nil {
		slog.Error(
			"configure 6 PMD cores failed",
			"mask",
			m14PMDCPUMask,
			"rxq",
			m14PMDRXQueues,
			"err",
			err,
		)

		return fmt.Errorf(
			"set %s=%s and n_rxq=%d: %w",
			ovsKeyPMDCPUMask,
			m14PMDCPUMask,
			m14PMDRXQueues,
			err,
		)
	}

	if err := gatewayClient.RestartOVS(ctx); err != nil {
		slog.Error("restart ovs-vswitchd failed", "err", err)

		return fmt.Errorf("restart ovs-vswitchd for m14 test: %w", err)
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

	if err := gatewayClient.RestoreOVSGroups(ctx, ovsBridgeNameMWAN, groupLines); err != nil {
		slog.Error("restore OpenFlow groups failed", "bridge", ovsBridgeNameMWAN, "err", err)

		return fmt.Errorf("restore OpenFlow groups on %s: %w", ovsBridgeNameMWAN, err)
	}

	if err := gatewayClient.RestoreOVSFlows(ctx, ovsBridgeNameMWAN, flowLines); err != nil {
		slog.Error("restore OpenFlow rules failed", "bridge", ovsBridgeNameMWAN, "err", err)

		return fmt.Errorf("restore OpenFlow rules on %s: %w", ovsBridgeNameMWAN, err)
	}

	return nil
}

func runM14UnidirUDPBurstAndVerifyLogs(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	beforeCQE int,
	beforeRCU int,
) error {
	slog.Info(
		"starting m14 6-core multi-ISP two-way UDP echo burst",
		"duration",
		unidirUDPBurstDuration,
		"concurrency",
		unidirUDPBurstConcurrency,
		"pmd_mask",
		m14PMDCPUMask,
		"n_rxq",
		m14PMDRXQueues,
	)

	startTime := time.Now()

	echoReport, err := host.RunUDPEchoBurst(ctx, m14UnidirUDPEchoBurstSpec())
	if err != nil {
		slog.Error("m14 two-way UDP echo burst failed", "err", err)

		return fmt.Errorf("run m14 two-way UDP echo burst: %w", err)
	}

	echoDuration := time.Since(startTime)

	afterLog, err := gatewayClient.ReadOVSLogTail(ctx, unidirUDPLogTailLines)
	if err != nil {
		slog.Error("read ovs-vswitchd.log after m14 UDP burst failed", "err", err)

		return fmt.Errorf("read ovs-vswitchd.log after m14 UDP burst: %w", err)
	}

	afterCQE, afterRCU := countOVSFreezeMarkers(afterLog)
	newCQE := max(0, afterCQE-beforeCQE)
	newRCU := max(0, afterRCU-beforeRCU)

	return evaluateM14UnidirUDPResults(echoReport, echoDuration, newCQE, newRCU)
}

func evaluateM14UnidirUDPResults(
	echoReport runner.UDPEchoBurstReport,
	echoDuration time.Duration,
	newCQE int,
	newRCU int,
) error {
	slog.Info(
		"m14 unidir UDP 6-core VXLAN freeze check",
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
		"new_cqe_err",
		newCQE,
		"new_rcu_blocked",
		newRCU,
	)

	if newCQE > 0 || newRCU > 0 {
		slog.Error(
			"OVS-DOCA freeze signals detected during m14 burst",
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
			"m14 two-way UDP echo replies timed out",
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

func m14UnidirUDPEchoBurstSpec() runner.UDPEchoBurstSpec {
	dst := netip.AddrPortFrom(netip.MustParseAddr(m14SharedEchoTargetV4), unidirUDPBurstDstPort)

	return runner.UDPEchoBurstSpec{
		SendNS:       probeNamespace,
		RecvNS:       ispANamespace,
		ExtraRecvNS:  []string{ispBNamespace},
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

func restoreM14UnidirUDPBaseline(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
	origUnidir string,
	origMask string,
) {
	slog.Info(
		"restoring m14 unidirectional UDP baseline",
		"orig_unidir",
		origUnidir,
		"orig_mask",
		origMask,
		"rxq",
		pmdBaselineRXQ,
	)

	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unidirUDPRestoreTimeout)
	defer cancel()

	if err := gatewayClient.SetOVSOtherConfig(
		restoreCtx,
		ovsKeyUnidirUDPOffload,
		origUnidir,
	); err != nil {
		slog.Error(
			"restore unidirectional UDP offload setting failed",
			"orig",
			origUnidir,
			"err",
			err,
		)
	}

	if err := gatewayClient.SetPMDCores(restoreCtx, origMask, pmdBaselineRXQ); err != nil {
		slog.Error(
			"restore original pmd-cpu-mask failed",
			"orig_mask",
			origMask,
			"rxq",
			pmdBaselineRXQ,
			"err",
			err,
		)
	}

	if err := gatewayClient.RestartOVS(restoreCtx); err != nil {
		slog.Error("restart ovs-vswitchd during m14 baseline restore failed", "err", err)
	}

	if err := gatewayClient.RestartDaemon(restoreCtx); err != nil {
		slog.Error("restart mwan-daemon during m14 baseline restore failed", "err", err)

		return
	}

	if err := gatewayClient.WaitHealthy(restoreCtx); err != nil {
		slog.Error("wait healthy during m14 baseline restore failed", "err", err)

		return
	}

	if err := waitPMDRoutes(restoreCtx, host, pmdBaselineRXQ); err != nil {
		slog.Error("wait routes during m14 baseline restore failed", "err", err)

		return
	}

	slog.Info(
		"restored m14 unidirectional UDP baseline",
		"orig_unidir",
		origUnidir,
		"orig_mask",
		origMask,
	)
}

// normalizeDumpGroupsForAdd strips header lines from ovs-ofctl dump-groups
// output so ovs-ofctl add-groups can reinstall the exact select groups after
// an OVS restart.
func normalizeDumpGroupsForAdd(raw string) []string {
	var groups []string

	for rawLine := range strings.Lines(raw) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "OFPST_GROUP") ||
			strings.HasPrefix(line, "NXST_GROUP") {
			continue
		}

		groups = append(groups, line)
	}

	return groups
}
