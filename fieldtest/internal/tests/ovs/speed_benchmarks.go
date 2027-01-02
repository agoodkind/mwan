package ovs

// Sixty-second uncapped speed benchmark scenarios (MWAN-772) measure IPv6 /56
// NPTv6 TCP and UDP throughput (upload, download, and bidirectional) and IPv4
// NAT44 unidirectional TCP and UDP throughput (upload and download) through
// OVS-DOCA on BlueField-2 at MTU 1500 and 1600. Each scenario records measured
// Mbps and packets per second, checks hardware offload via GetCardMetrics, and
// verifies zero BGP default route withdrawal on the downstream router.
//
// Example:
//
//	Running ipv6-nptv6-tcp-speed runs 60-second upload, download (-R), and
//	bidirectional (--bidir) 16-stream TCP iperf3 phases between probe
//	(fd00:10::2) and isp (2001:db8:20::2) through /56 NPTv6 at MTU 1500
//	and 1600.

import (
	_ "embed"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/speed_nptv6_56_network.json
var speedNPTv656NetworkJSON []byte

const (
	ipv6NPTv6TCPSpeedID          = "ipv6-nptv6-tcp-speed"
	ipv6NPTv6UDPSpeedID          = "ipv6-nptv6-udp-speed"
	ipv4TCPUnidirectionalSpeedID = "ipv4-tcp-unidirectional-speed"
	ipv4UDPUnidirectionalSpeedID = "ipv4-udp-unidirectional-speed"
	speedServerIPv6              = "2001:db8:20::2"
	speedBenchmarkDuration       = 60 * time.Second
	speedParallelUDP             = 16
	speedUDPGSOShortDuration     = 10 * time.Second
	speedUDPGSOPort              = 5209
	speedUDPGSOOverheadV6        = 60
	speedUDPGSOOverheadV4        = 40
	phaseNameUpload              = "upload"
	phaseNameDownload            = "download"
	phaseNameBidirectional       = "bidirectional"
	phaseNameGSOBidirectional    = "gso-bidirectional"
	protocolNameTCP              = "tcp"
	protocolNameUDP              = "udp"
)

// IPv6NPTv6TCPSpeed returns the
// ipv6-nptv6-tcp-speed scenario definition
// (MWAN-772).
//
// Callstack: cli > tests > [ipv6-nptv6-tcp-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA config
//     with /56 NPTv6 translation (fd00:10::/56
//     to 2001:db8:10::/56) and starts BIRD on
//     probe.
//  2. Runs 60-second upload, download (-R), and
//     bidirectional 16-stream TCP iperf3 phases
//     at MTU 1500 and 1600 and verifies hardware
//     offload and zero IPv6 BGP route removal.
//
// Example:
//
//	The returned Test has ID
//	"ipv6-nptv6-tcp-speed" and reports Mbps and
//	PPS for upload, download, and bidirectional
//	phases alongside card offload metrics.
func IPv6NPTv6TCPSpeed() runner.Test {
	return newSpeedBenchmarkTest(
		ipv6NPTv6TCPSpeedID,
		"Measure 60-second uncapped IPv6 /56 NPTv6 TCP speed "+
			"(upload, download, bidirectional) with OVS-DOCA hardware offload",
		speedNPTv656NetworkJSON,
		netip.MustParsePrefix("::/0"),
		runner.ThroughputSpec{
			Protocol:        protocolNameTCP,
			Bidirectional:   false,
			Reverse:         false,
			ParallelStreams: speedParallelTCP,
			Duration:        speedBenchmarkDuration,
			Bitrate:         "",
			PayloadBytes:    0,
			ServerNS:        ispNamespace,
			ServerBind:      speedServerIPv6,
			ClientNS:        probeNamespace,
			ClientBind:      "",
			TargetAddr:      speedServerIPv6,
			Port:            speedIPerf3Port,
			MTUPortStride:   0,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          fullDirectionPhases(),
		},
	)
}

// IPv6NPTv6UDPSpeed returns the
// ipv6-nptv6-udp-speed scenario definition
// (MWAN-772).
//
// Callstack: cli > tests > [ipv6-nptv6-udp-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA config
//     with /56 NPTv6 translation (fd00:10::/56
//     to 2001:db8:10::/56) and starts BIRD on
//     probe.
//  2. Runs 60-second upload, download (-R), and
//     bidirectional uncapped UDP iperf3 phases
//     at MTU 1500 and 1600 and verifies hardware
//     offload and zero IPv6 BGP route removal.
//
// Example:
//
//	The returned Test has ID
//	"ipv6-nptv6-udp-speed" and reports Mbps and
//	PPS for upload, download, and bidirectional
//	phases alongside card offload metrics.
func IPv6NPTv6UDPSpeed() runner.Test {
	gsoSpec := runner.ThroughputSpec{
		Protocol:        protocolNameUDP,
		Bidirectional:   true,
		Reverse:         false,
		ParallelStreams: 0,
		Duration:        speedUDPGSOShortDuration,
		Bitrate:         udpUncappedBit,
		PayloadBytes:    0,
		ServerNS:        ispNamespace,
		ServerBind:      speedServerIPv6,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      speedServerIPv6,
		Port:            speedUDPGSOPort,
		MTUPortStride:   0,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPNIC,
		Phases:          nil,
	}

	phases := append(
		fullDirectionPhases(),
		runner.ThroughputPhase{
			Name:            phaseNameGSOBidirectional,
			Bidirectional:   true,
			Reverse:         false,
			Port:            speedUDPGSOPort,
			PayloadBytes:    0,
			PayloadMTUMinus: speedUDPGSOOverheadV6,
			Spec:            &gsoSpec,
			Driver:          runner.UDPGSOThroughputDriver{},
		},
	)

	return newSpeedBenchmarkTest(
		ipv6NPTv6UDPSpeedID,
		"Measure 60-second uncapped IPv6 /56 NPTv6 UDP speed "+
			"(upload, download, bidirectional) with OVS-DOCA hardware offload",
		speedNPTv656NetworkJSON,
		netip.MustParsePrefix("::/0"),
		runner.ThroughputSpec{
			Protocol:        protocolNameUDP,
			Bidirectional:   false,
			Reverse:         false,
			ParallelStreams: speedParallelUDP,
			Duration:        speedBenchmarkDuration,
			Bitrate:         udpUncappedBit,
			PayloadBytes:    0,
			ServerNS:        ispNamespace,
			ServerBind:      speedServerIPv6,
			ClientNS:        probeNamespace,
			ClientBind:      "",
			TargetAddr:      speedServerIPv6,
			Port:            speedIPerf3Port,
			MTUPortStride:   0,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          phases,
		},
	)
}

// IPv4TCPUnidirectionalSpeed returns the
// ipv4-tcp-unidirectional-speed scenario
// definition (MWAN-772).
//
// Callstack: cli > tests > [ipv4-tcp-unidirectional-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA NAT44
//     speed config on BlueField-2 and starts
//     BIRD on probe.
//  2. Runs 60-second uncapped 16-stream TCP
//     upload and reverse download (-R) iperf3
//     phases at MTU 1500 and 1600 so conntrack
//     enters established state from probe, and
//     verifies hardware offload and zero IPv4
//     BGP route removal.
//
// Example:
//
//	The returned Test has ID
//	"ipv4-tcp-unidirectional-speed" and reports
//	upload and download Mbps and PPS alongside
//	card offload metrics.
func IPv4TCPUnidirectionalSpeed() runner.Test {
	return newSpeedBenchmarkTest(
		ipv4TCPUnidirectionalSpeedID,
		"Measure 60-second uncapped IPv4 NAT44 unidirectional TCP speed "+
			"(upload and download) with OVS-DOCA hardware offload",
		speedNetworkJSON,
		netip.MustParsePrefix("0.0.0.0/0"),
		runner.ThroughputSpec{
			Protocol:        protocolNameTCP,
			Bidirectional:   false,
			Reverse:         false,
			ParallelStreams: speedParallelTCP,
			Duration:        speedBenchmarkDuration,
			Bitrate:         "",
			PayloadBytes:    0,
			ServerNS:        ispNamespace,
			ServerBind:      speedServerIP,
			ClientNS:        probeNamespace,
			ClientBind:      "",
			TargetAddr:      speedServerIP,
			Port:            speedIPerf3Port,
			MTUPortStride:   0,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          unidirectionalPhases(),
		},
	)
}

// IPv4UDPUnidirectionalSpeed returns the
// ipv4-udp-unidirectional-speed scenario
// definition (MWAN-772).
//
// Callstack: cli > tests > [ipv4-udp-unidirectional-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA NAT44
//     speed config on BlueField-2 and starts
//     BIRD on probe.
//  2. Runs 60-second uncapped UDP upload and
//     reverse download (-R) iperf3 phases at MTU
//     1500 and 1600; each phase completes the
//     iperf3 UDP reply handshake so OVS-DOCA
//     conntrack enters established state before
//     hardware offload (MWAN-762).
//
// Example:
//
//	The returned Test has ID
//	"ipv4-udp-unidirectional-speed" and reports
//	upload and download Mbps and PPS alongside
//	card offload metrics.
func IPv4UDPUnidirectionalSpeed() runner.Test {
	return newSpeedBenchmarkTest(
		ipv4UDPUnidirectionalSpeedID,
		"Measure 60-second uncapped IPv4 NAT44 unidirectional UDP speed "+
			"(upload and download) with OVS-DOCA hardware offload",
		speedNetworkJSON,
		netip.MustParsePrefix("0.0.0.0/0"),
		runner.ThroughputSpec{
			Protocol:        protocolNameUDP,
			Bidirectional:   false,
			Reverse:         false,
			ParallelStreams: speedParallelUDP,
			Duration:        speedBenchmarkDuration,
			Bitrate:         udpUncappedBit,
			PayloadBytes:    0,
			ServerNS:        ispNamespace,
			ServerBind:      speedServerIP,
			ClientNS:        probeNamespace,
			ClientBind:      "",
			TargetAddr:      speedServerIP,
			Port:            speedIPerf3Port,
			MTUPortStride:   0,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          unidirectionalPhases(),
		},
	)
}

func newSpeedBenchmarkTest(
	testID string,
	summary string,
	networkJSON []byte,
	watchedRoute netip.Prefix,
	throughput runner.ThroughputSpec,
) runner.Test {
	return runner.Test{
		ID:          testID,
		Summary:     summary,
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: networkJSON,
			ConfigTOML:  speedConfigTOML,
		},
		Ports:        speedGatewayPorts(),
		BIRDConfig:   speedBIRDConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             watchedRoute,
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput:               &throughput,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   nil,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func fullDirectionPhases() []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            phaseNameUpload,
			Bidirectional:   false,
			Reverse:         false,
			Port:            0,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameDownload,
			Bidirectional:   false,
			Reverse:         true,
			Port:            0,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameBidirectional,
			Bidirectional:   true,
			Reverse:         false,
			Port:            0,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
	}
}

func unidirectionalPhases() []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            phaseNameUpload,
			Bidirectional:   false,
			Reverse:         false,
			Port:            0,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameDownload,
			Bidirectional:   false,
			Reverse:         true,
			Port:            0,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
	}
}
