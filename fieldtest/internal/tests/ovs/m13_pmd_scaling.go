package ovs

// OVS-DOCA Poll Mode Driver (PMD) 5-core and 6-core scaling benchmark
// (MWAN-778, m13) sweeps 5 PMD cores (pmd-cpu-mask=0xf8, n_rxq=5) and 6 PMD
// cores (pmd-cpu-mask=0xfc, n_rxq=6) on the 8-core Arm Cortex-A72 BlueField-2
// card at MTU 1500 and MTU 1600. For each core count and MTU pass, the test
// measures uncapped bidirectional IPv4 UDP throughput (Mbps and pps) across
// 64-byte, IMIX (576-byte), and full-size (MTU minus 28-byte IPv4/UDP header)
// packet payloads, records hardware offload share and real card CPU versus
// PMD polling CPU, verifies BGP routes and WAN provider health, checks
// ovs-vswitchd.log for CQE ERR or ovs_rcu stalls, and restores the original
// pmd-cpu-mask and n_rxq=1 on exit.
//
// Example:
//
//	Running pmd-scaling-5-6-cores records the baseline pmd-cpu-mask, sweeps
//	0xf8 (n_rxq=5) and 0xfc (n_rxq=6) across 64-byte, 576-byte IMIX, and
//	1472-byte/1572-byte full-size UDP payloads on distinct ports per pass,
//	core, and profile, checks zero CQE ERR or ovs_rcu warnings, and
//	restores the baseline mask before steady-state dual-stack streams.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	pmdScaling56ID      = "pmd-scaling-5-6-cores"
	pmdCoresFive        = 5
	pmdCoresSix         = 6
	pmdMaskFive         = "0xf8"
	pmdMaskSix          = "0xfc"
	pmd56Payload64B     = 64
	pmd56PayloadIMIX    = 576
	ipv4UDPHeaderBytes  = 28
	pmd56BaseUDPPort    = 5210
	pmd56PassPortStride = 20
	pmd56CorePortStride = 5
	portPMD56ProbeV4    = 46811
	portPMD56ISPV4      = 47811
	portPMD56ProbeV6    = 46812
	portPMD56ISPV6      = 47812
	portPMD56ProbeIn    = 46813
	portPMD56ISPIn      = 47813
)

var (
	errPMD56NoTraffic = errors.New(
		"PMD 5-6 core scaling throughput phase recorded zero Mbps or PPS",
	)
	errPMD56OVSStallSignals = errors.New(
		"OVS-DOCA logged CQE ERR or ovs_rcu blocked warnings during 5-6 core sweep",
	)
)

type pmdPacketProfile struct {
	name         string
	payloadBytes int
}

type pmd56ProfileMetrics struct {
	pass             int
	mtu              int
	cores            int
	mask             string
	rxq              int
	profile          string
	payloadBytes     int
	port             int
	uploadMbps       float64
	downloadMbps     float64
	totalMbps        float64
	uploadPPS        float64
	downloadPPS      float64
	totalPPS         float64
	chipSharePct     uint32
	swPPS            uint64
	pmdCoreCount     int
	pmdProcessingPct float64
	pmdBusyLoopPct   float64
	nonPMDCPUAvgPct  float64
	realWorkCPUPct   float64
	busyLoopCPUPct   float64
	grpcP99Ms        float64
	routeOK          bool
}

func pmd56CoreConfigs() []pmdCoreConfig {
	return []pmdCoreConfig{
		{cores: pmdCoresFive, mask: pmdMaskFive, rxq: pmdCoresFive},
		{cores: pmdCoresSix, mask: pmdMaskSix, rxq: pmdCoresSix},
	}
}

func pmd56PacketProfiles(mtu int) []pmdPacketProfile {
	return []pmdPacketProfile{
		{name: "64b", payloadBytes: pmd56Payload64B},
		{name: "imix", payloadBytes: pmd56PayloadIMIX},
		{name: "full", payloadBytes: mtu - ipv4UDPHeaderBytes},
	}
}

func pmd56PassMTU(passIdx int) int {
	if passIdx == 0 {
		return mtuStandard
	}

	return mtuJumbo
}

func pmd56UDPPort(passIdx int, coreIdx int, profileIdx int) int {
	return pmd56BaseUDPPort +
		passIdx*pmd56PassPortStride +
		coreIdx*pmd56CorePortStride +
		profileIdx
}

// PMDScaling56Cores returns the pmd-scaling-5-6-cores
// benchmark scenario definition (MWAN-778, m13).
//
// Callstack: cli > tests > [pmd-scaling-5-6-cores]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - speedGatewayPorts (udp_both_ways.go)
//   - newPMDScaling56Action (m13_pmd_scaling.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA NAT44 and
//     NPTv6 speed config on BlueField-2 and
//     starts BIRD in probe.
//  2. Sweeps 5 PMD cores (0xf8, n_rxq=5) and 6
//     PMD cores (0xfc, n_rxq=6) across 64-byte,
//     IMIX, and full-size UDP packet payloads at
//     MTU 1500 and MTU 1600, verifying hardware
//     offload share, real card CPU versus PMD
//     polling CPU, BGP/WAN health, and zero
//     ovs_rcu or CQE ERR stalls, then restores
//     the baseline mask in defer.
//  3. Runs steady-state dual-stack UDP streams at
//     MTU 1500 and 1600 to verify baseline
//     recovery and hardware offload.
//
// Example:
//
//	The returned Test has ID "pmd-scaling-5-6-cores"
//	and evaluates 5 and 6 PMD cores across MTU 1500
//	and 1600 with unique per-pass UDP/TCP ports.
func PMDScaling56Cores() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id: pmdScaling56ID,
		summary: "Benchmark 5 and 6 OVS-DOCA PMD cores (0xf8, 0xfc) across 64-byte, IMIX, " +
			"and full-size payloads at MTU 1500 and 1600 for throughput, offload share, " +
			"CPU headroom, and stall-free BGP/WAN health",
		networkJSON: speedNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
		streams: dualStackSpec{
			namePrefix:    "pmd56-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.0.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portPMD56ProbeV4,
			portISPV4:     portPMD56ISPV4,
			portProbeV6:   portPMD56ProbeV6,
			portISPV6:     portPMD56ISPV6,
			portProbeV6In: portPMD56ProbeIn,
			portISPV6In:   portPMD56ISPIn,
		},
		action: newPMDScaling56Action(defaultPMDScalingTiming()),
	})
	testCase.ActionBeforeTraffic = true
	testCase.WatchAfterAction = true

	return testCase
}

func newPMDScaling56Action(
	timing pmdScalingTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	passIdx := 0

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		curPass := passIdx
		passIdx++
		mtu := pmd56PassMTU(curPass)

		origMask, err := gatewayClient.GetOVSOtherConfig(ctx, ovsKeyPMDCPUMask)
		if err != nil {
			slog.Error("read original pmd-cpu-mask failed", "err", err)

			return fmt.Errorf("read original pmd-cpu-mask: %w", err)
		}

		defer restorePMDBaseline(ctx, host, gatewayClient, origMask)

		slog.Info("starting PMD 5-6 core sweep pass", "pass", curPass, "mtu", mtu)

		for coreIdx, cfg := range pmd56CoreConfigs() {
			if err := runPMD56CorePoint(
				ctx,
				curPass,
				mtu,
				coreIdx,
				cfg,
				host,
				gatewayClient,
				timing,
			); err != nil {
				return err
			}
		}

		slog.Info("finished PMD 5-6 core sweep pass", "pass", curPass, "mtu", mtu)

		return nil
	}
}

func runPMD56CorePoint(
	ctx context.Context,
	passIdx int,
	mtu int,
	coreIdx int,
	cfg pmdCoreConfig,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) error {
	slog.Info(
		"starting PMD 5-6 core point",
		"pass",
		passIdx,
		"mtu",
		mtu,
		"cores",
		cfg.cores,
		"mask",
		cfg.mask,
		"rxq",
		cfg.rxq,
	)

	if err := applyAndConvergePMDCores(ctx, cfg, host, gatewayClient, timing); err != nil {
		return err
	}

	slog.Info(
		"PMD 5-6 core count converged",
		"pass",
		passIdx,
		"mtu",
		mtu,
		"cores",
		cfg.cores,
		"mask",
		cfg.mask,
	)

	beforeCQE, beforeRCU, err := readOVSFreezeLogBaseline(ctx, gatewayClient)
	if err != nil {
		return err
	}

	for profileIdx, profile := range pmd56PacketProfiles(mtu) {
		port := pmd56UDPPort(passIdx, coreIdx, profileIdx)
		if err := runPMD56PacketProfile(
			ctx,
			passIdx,
			mtu,
			cfg,
			profile,
			port,
			host,
			gatewayClient,
			timing,
		); err != nil {
			return err
		}
	}

	return verifyPMD56CorePointPostLoad(
		ctx,
		passIdx,
		mtu,
		cfg,
		host,
		gatewayClient,
		beforeCQE,
		beforeRCU,
	)
}

func runPMD56PacketProfile(
	ctx context.Context,
	passIdx int,
	mtu int,
	cfg pmdCoreConfig,
	profile pmdPacketProfile,
	port int,
	host runner.Host,
	gatewayClient runner.Gateway,
	timing pmdScalingTiming,
) error {
	phaseName := fmt.Sprintf("pmd-%d-cores-mtu-%d-%s", cfg.cores, mtu, profile.name)

	slog.Info(
		"starting PMD 5-6 packet-size profile",
		"pass",
		passIdx,
		"mtu",
		mtu,
		"cores",
		cfg.cores,
		"profile",
		profile.name,
		"payload_bytes",
		profile.payloadBytes,
		"port",
		port,
	)

	phaseRes, err := runPMDThroughputWithProbesMTU(
		ctx,
		phaseName,
		pmd56UDPThroughputSpec(port, profile.payloadBytes),
		mtu,
		host,
		gatewayClient,
		timing,
	)
	if err != nil {
		return err
	}

	metrics, err := buildPMD56ProfileMetrics(passIdx, mtu, cfg, profile, port, phaseRes)
	if err != nil {
		return err
	}

	logPMD56ProfileMetrics(metrics)

	return nil
}

func verifyPMD56CorePointPostLoad(
	ctx context.Context,
	passIdx int,
	mtu int,
	cfg pmdCoreConfig,
	host runner.Host,
	gatewayClient runner.Gateway,
	beforeCQE int,
	beforeRCU int,
) error {
	newCQE, newRCU, err := verifyPMD56OVSLogStalls(ctx, cfg, gatewayClient, beforeCQE, beforeRCU)
	if err != nil {
		return err
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("post-load wait healthy failed", "cores", cfg.cores, "err", err)

		return fmt.Errorf("post-load wait healthy (%d PMD cores): %w", cfg.cores, err)
	}

	if err := waitPMDRoutes(ctx, host, cfg.cores); err != nil {
		return err
	}

	slog.Info(
		"finished PMD 5-6 core point",
		"pass",
		passIdx,
		"mtu",
		mtu,
		"cores",
		cfg.cores,
		"mask",
		cfg.mask,
		"new_cqe_err",
		newCQE,
		"new_rcu_blocked",
		newRCU,
		"route_ok",
		true,
	)

	return nil
}

func verifyPMD56OVSLogStalls(
	ctx context.Context,
	cfg pmdCoreConfig,
	gatewayClient runner.Gateway,
	beforeCQE int,
	beforeRCU int,
) (int, int, error) {
	afterLog, err := gatewayClient.ReadOVSLogTail(ctx, unidirUDPLogTailLines)
	if err != nil {
		slog.Error(
			"read ovs-vswitchd.log after PMD 5-6 sweep failed",
			"cores",
			cfg.cores,
			"err",
			err,
		)

		return 0, 0, fmt.Errorf("read ovs-vswitchd.log (%d PMD cores): %w", cfg.cores, err)
	}

	afterCQE, afterRCU := countOVSFreezeMarkers(afterLog)
	newCQE := max(0, afterCQE-beforeCQE)
	newRCU := max(0, afterRCU-beforeRCU)

	if newCQE > 0 || newRCU > 0 {
		slog.Error(
			"OVS-DOCA stall signals detected during PMD 5-6 sweep",
			"cores",
			cfg.cores,
			"mask",
			cfg.mask,
			"new_cqe_err",
			newCQE,
			"new_rcu_blocked",
			newRCU,
			"err",
			errPMD56OVSStallSignals,
		)

		return newCQE, newRCU, fmt.Errorf(
			"%w (%d PMD cores): new_cqe_err=%d new_rcu_blocked=%d",
			errPMD56OVSStallSignals,
			cfg.cores,
			newCQE,
			newRCU,
		)
	}

	return newCQE, newRCU, nil
}

func buildPMD56ProfileMetrics(
	passIdx int,
	mtu int,
	cfg pmdCoreConfig,
	profile pmdPacketProfile,
	port int,
	phase pmdPhaseResult,
) (pmd56ProfileMetrics, error) {
	if phase.report.TotalMbps <= 0 || phase.report.TotalPPS <= 0 {
		slog.Error(
			"PMD 5-6 throughput phase recorded zero Mbps or PPS",
			"cores",
			cfg.cores,
			"mtu",
			mtu,
			"profile",
			profile.name,
			"err",
			errPMD56NoTraffic,
		)

		return pmd56ProfileMetrics{}, fmt.Errorf(
			"%w (%d PMD cores, mtu=%d, profile=%s)",
			errPMD56NoTraffic,
			cfg.cores,
			mtu,
			profile.name,
		)
	}

	cardRes, err := validatePMDCardResources(cfg.cores, phase.probe.latest)
	if err != nil {
		return pmd56ProfileMetrics{}, err
	}

	return pmd56ProfileMetrics{
		pass:             passIdx,
		mtu:              mtu,
		cores:            cfg.cores,
		mask:             cfg.mask,
		rxq:              cfg.rxq,
		profile:          profile.name,
		payloadBytes:     profile.payloadBytes,
		port:             port,
		uploadMbps:       phase.report.UploadMbps,
		downloadMbps:     phase.report.DownloadMbps,
		totalMbps:        phase.report.TotalMbps,
		uploadPPS:        phase.report.UploadPPS,
		downloadPPS:      phase.report.DownloadPPS,
		totalPPS:         phase.report.TotalPPS,
		chipSharePct:     phase.probe.latest.ChipSharePercent,
		swPPS:            phase.probe.latest.SWPacketsPerSec,
		pmdCoreCount:     cardRes.PMDCoreCount,
		pmdProcessingPct: cardRes.PMDProcessingPercent,
		pmdBusyLoopPct:   cardRes.PMDBusyLoopPercent,
		nonPMDCPUAvgPct:  cardRes.NonPMDCPUAveragePercent,
		realWorkCPUPct:   cardRes.RealWorkCPUPercent,
		busyLoopCPUPct:   cardRes.BusyLoopCPUPercent,
		grpcP99Ms:        percentile99Millis(phase.probe.latencies),
		routeOK:          true,
	}, nil
}

func logPMD56ProfileMetrics(metrics pmd56ProfileMetrics) {
	slog.Info(
		"pmd 5-6 core scaling sample",
		"pass",
		metrics.pass,
		"mtu",
		metrics.mtu,
		"cores",
		metrics.cores,
		"mask",
		metrics.mask,
		"rxq",
		metrics.rxq,
		"profile",
		metrics.profile,
		"payload_bytes",
		metrics.payloadBytes,
		"port",
		metrics.port,
		"upload_mbps",
		metrics.uploadMbps,
		"download_mbps",
		metrics.downloadMbps,
		"total_mbps",
		metrics.totalMbps,
		"upload_pps",
		metrics.uploadPPS,
		"download_pps",
		metrics.downloadPPS,
		"total_pps",
		metrics.totalPPS,
		"chip_share_pct",
		metrics.chipSharePct,
		"sw_pps",
		metrics.swPPS,
		"pmd_core_count",
		metrics.pmdCoreCount,
		"pmd_processing_pct",
		metrics.pmdProcessingPct,
		"pmd_busy_loop_pct",
		metrics.pmdBusyLoopPct,
		"non_pmd_cpu_avg_pct",
		metrics.nonPMDCPUAvgPct,
		"real_work_cpu_pct",
		metrics.realWorkCPUPct,
		"busy_loop_cpu_pct",
		metrics.busyLoopCPUPct,
		"grpc_p99_ms",
		metrics.grpcP99Ms,
		"route_ok",
		metrics.routeOK,
	)
}

func pmd56UDPThroughputSpec(port int, payloadBytes int) runner.ThroughputSpec {
	return runner.ThroughputSpec{
		Protocol:        protocolNameUDP,
		Bidirectional:   true,
		Reverse:         false,
		ParallelStreams: 0,
		Duration:        pmdUDPDuration,
		Bitrate:         udpUncappedBit,
		PayloadBytes:    payloadBytes,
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
