package ovs

// IPv4 static 1:1 DNAT speed benchmark (MWAN-786) measures uncapped 60-second
// upload, download, and bidirectional 16-stream IPv4 TCP throughput through
// OVS-DOCA static 1:1 SNAT and DNAT translation on BlueField-2 at MTU 1500
// and MTU 1600. The scenario reuses the ipv4-1to1-dnat topology where BIRD on
// probe announces 10.30.0.10/32 with BGP community 65000:201 to expand 1:1
// SNAT and DNAT rules mapped to public IPv4 198.51.101.20 on isp-b.
//
// Example:
//
//	Running ipv4-1to1-dnat-speed binds iperf3 on probe to 10.30.0.10 against
//	198.51.100.2 in isp-b across ports 5301, 5302, and 5303 at MTU 1500 and
//	ports 5311, 5312, and 5313 at MTU 1600, verifying at least 90% hardware
//	offload, zero stuck drop flows, and zero IPv4 BGP route removals.

import (
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	ipv41to1DNATSpeedID    = "ipv4-1to1-dnat-speed"
	ipv41to1DNATHostIP     = "10.30.0.10"
	dnatSpeedUploadPort    = 5301
	dnatSpeedDownloadPort  = 5302
	dnatSpeedBidirPort     = 5303
	dnatSpeedMTUPortStride = 10
)

// IPv41to1DNATSpeed returns the
// ipv4-1to1-dnat-speed scenario definition
// (MWAN-786).
//
// Callstack: cli > tests > [ipv4-1to1-dnat-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - ipv41to1DNATPorts (ipv4_1to1_dnat.go)
//   - defaultOffloadCheck (streams.go)
//   - dnatSpeedPhases (dnat_speed.go)
//
// What it does:
//  1. Installs the ipv4-1to1-dnat OVS-DOCA
//     config on BlueField-2 and starts BIRD on
//     probe to announce 10.30.0.10/32 with
//     community 65000:201.
//  2. Runs 60-second uncapped 16-stream TCP
//     upload, download (-R), and bidirectional
//     (--bidir) iperf3 phases from 10.30.0.10 to
//     198.51.100.2 on distinct ports per phase
//     and MTU pass (MTU 1500 and 1600).
//  3. Verifies at least 90% OVS-DOCA hardware
//     offload, zero stuck drop flows, and zero
//     IPv4 BGP default route withdrawals, while
//     reporting Mbps, PPS, chip share, and real
//     card CPU versus PMD polling CPU.
//
// Example:
//
//	The returned Test has ID
//	"ipv4-1to1-dnat-speed" and exercises 1:1
//	IPv4 SNAT and DNAT on 198.51.101.20 across
//	six unique TCP ports.
func IPv41to1DNATSpeed() runner.Test {
	return runner.Test{
		ID: ipv41to1DNATSpeedID,
		Summary: "Measure 60-second uncapped IPv4 static 1:1 DNAT TCP speed " +
			"(upload, download, bidirectional) with OVS-DOCA hardware offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ipv41to1DNATNetworkJSON,
			ConfigTOML:  ipv41to1DNATConfigTOML,
		},
		Ports:        ipv41to1DNATPorts(),
		BIRDConfig:   ipv41to1DNATBIRDConf,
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
			ServerBind:      speedServerIP,
			ClientNS:        probeNamespace,
			ClientBind:      ipv41to1DNATHostIP,
			TargetAddr:      speedServerIP,
			Port:            dnatSpeedUploadPort,
			MTUPortStride:   dnatSpeedMTUPortStride,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          dnatSpeedPhases(),
		},
		Offload:             defaultOffloadCheck(nil),
		Action:              nil,
		ActionBeforeTraffic: false,
		ActionCleanup:       nil,
		WatchAfterAction:    false,
	}
}

func dnatSpeedPhases() []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            phaseNameUpload,
			Bidirectional:   false,
			Reverse:         false,
			Port:            dnatSpeedUploadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameDownload,
			Bidirectional:   false,
			Reverse:         true,
			Port:            dnatSpeedDownloadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameBidirectional,
			Bidirectional:   true,
			Reverse:         false,
			Port:            dnatSpeedBidirPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
	}
}
