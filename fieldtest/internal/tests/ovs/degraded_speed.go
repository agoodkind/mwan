package ovs

// Multi-ISP degraded-mode speed benchmark (MWAN-787) measures uncapped
// 60-second upload, download, and bidirectional 16-stream IPv4 TCP throughput
// over backup provider isp-b while primary provider isp-a is unhealthy, using
// OVS-DOCA hardware offload on BlueField-2 at MTU 1500 and MTU 1600. The
// scenario reuses the multi-isp-failover topology, removes isp-a's health
// target loopbacks before traffic so mwan-daemon marks isp-a unhealthy and
// shifts all flows to isp-b, and restores isp-a's health targets on exit.
//
// Example:
//
//	Running multi-isp-degraded-speed blocks isp-a health targets 198.51.100.2/32
//	and 2001:db8:20::2/128, waits for GetStatus to report isp-a unhealthy, runs
//	three 60-second 16-stream TCP iperf3 phases from probe (10.0.0.2) to isp-b
//	(198.51.103.2) on ports 5321, 5322, and 5323 at MTU 1500 and ports 5331,
//	5332, and 5333 at MTU 1600, and restores isp-a health targets during cleanup.

import (
	"context"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	multiISPDegradedSpeedID    = "multi-isp-degraded-speed"
	multiISPDegradedServerIP   = "198.51.103.2"
	degradedSpeedUploadPort    = 5321
	degradedSpeedDownloadPort  = 5322
	degradedSpeedBidirPort     = 5323
	degradedSpeedMTUPortStride = 10
)

// MultiISPDegradedSpeed returns the
// multi-isp-degraded-speed scenario definition
// (MWAN-787).
//
// Callstack: cli > tests > [multi-isp-degraded-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - defaultOffloadCheck (streams.go)
//   - degradedSpeedPhases (degraded_speed.go)
//   - multiISPDegradedAction (degraded_speed.go)
//   - multiISPDegradedCleanup (degraded_speed.go)
//
// What it does:
//  1. Installs the two-ISP primary/backup OVS-DOCA
//     config on BlueField-2 and starts BIRD on
//     probe.
//  2. Removes isp-a health target loopbacks before
//     traffic and waits for GetStatus to mark
//     isp-a unhealthy while isp-b remains healthy.
//  3. Runs 60-second uncapped 16-stream TCP
//     upload, download (-R), and bidirectional
//     (--bidir) iperf3 phases from probe to isp-b
//     (198.51.103.2) on distinct ports per phase
//     and MTU pass (MTU 1500 and 1600).
//  4. Verifies non-zero Mbps and PPS in every
//     phase, at least 90% OVS-DOCA hardware
//     offload, zero stuck drop flows, and zero
//     IPv4 BGP default route withdrawals, and
//     restores isp-a health targets on exit.
//
// Example:
//
//	The returned Test has ID
//	"multi-isp-degraded-speed" and measures
//	sustained degraded-mode TCP throughput over
//	isp-b across six unique TCP ports.
func MultiISPDegradedSpeed() runner.Test {
	return runner.Test{
		ID: multiISPDegradedSpeedID,
		Summary: "Measure 60-second uncapped IPv4 TCP speed " +
			"(upload, download, bidirectional) over isp-b while isp-a is unhealthy " +
			"with OVS-DOCA hardware offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPFailoverNetworkJSON,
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
		Throughput: &runner.ThroughputSpec{
			Protocol:        protocolNameTCP,
			Bidirectional:   false,
			Reverse:         false,
			ParallelStreams: speedParallelTCP,
			Duration:        speedBenchmarkDuration,
			Bitrate:         "",
			PayloadBytes:    0,
			ServerNS:        ispBNamespace,
			ServerBind:      multiISPDegradedServerIP,
			ClientNS:        probeNamespace,
			ClientBind:      "",
			TargetAddr:      multiISPDegradedServerIP,
			Port:            degradedSpeedUploadPort,
			MTUPortStride:   degradedSpeedMTUPortStride,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPB,
			Phases:          degradedSpeedPhases(),
		},
		Offload:             defaultOffloadCheck(nil),
		Action:              multiISPDegradedAction,
		ActionBeforeTraffic: true,
		ActionCleanup:       multiISPDegradedCleanup,
		WatchAfterAction:    false,
	}
}

func degradedSpeedPhases() []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            phaseNameUpload,
			Bidirectional:   false,
			Reverse:         false,
			Port:            degradedSpeedUploadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameDownload,
			Bidirectional:   false,
			Reverse:         true,
			Port:            degradedSpeedDownloadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameBidirectional,
			Bidirectional:   true,
			Reverse:         false,
			Port:            degradedSpeedBidirPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
	}
}

func multiISPDegradedAction(
	ctx context.Context,
	host runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := setISPAHealthTargets(ctx, host, false); err != nil {
		return err
	}

	return waitProviderHealth(ctx, gatewayClient, false)
}

func multiISPDegradedCleanup(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	return setISPAHealthTargets(ctx, host, true)
}
