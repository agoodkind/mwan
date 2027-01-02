package ovs

// Shared uncapped TCP, UDP, UDP GSO/GRO, and 60-second
// sustained throughput phase builders for OVS
// forwarding scenarios.

import (
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	forwardingPhaseDuration      = 10 * time.Second
	forwardingSustainedDuration  = 60 * time.Second
	forwardingMTUPortStride      = 20
	forwardingPhaseCount         = 8
	forwardingPortOffsetTCPDown  = 1
	forwardingPortOffsetTCPBidir = 2
	forwardingPortOffsetUDPUp    = 3
	forwardingPortOffsetUDPDown  = 4
	forwardingPortOffsetUDPBidir = 5
	forwardingPortOffsetUDPGSO   = 6
	forwardingPortOffsetSustain  = 7
	forwardingStreamOffsetISPV4  = 1000
	forwardingStreamOffsetV6     = 1
	forwardingStreamOffsetV6In   = 2
)

func singleISPForwardingThroughputSpec(basePort int) *runner.ThroughputSpec {
	return forwardingThroughputSpec(
		ispNamespace,
		linkISPNIC,
		speedServerIP,
		basePort,
		speedUDPGSOOverheadV4,
	)
}

func multiISPForwardingThroughputSpec(
	serverNS string,
	downloadLink string,
	targetAddr string,
	basePort int,
) *runner.ThroughputSpec {
	return forwardingThroughputSpec(
		serverNS,
		downloadLink,
		targetAddr,
		basePort,
		speedUDPGSOOverheadV4,
	)
}

func forwardingThroughputSpec(
	serverNS string,
	downloadLink string,
	targetAddr string,
	basePort int,
	udpGSOOverhead int,
) *runner.ThroughputSpec {
	tcpSpec := runner.ThroughputSpec{
		Protocol:        protocolNameTCP,
		Bidirectional:   false,
		Reverse:         false,
		ParallelStreams: speedParallelTCP,
		Duration:        forwardingPhaseDuration,
		Bitrate:         "",
		PayloadBytes:    0,
		ServerNS:        serverNS,
		ServerBind:      targetAddr,
		ClientNS:        probeNamespace,
		ClientBind:      "",
		TargetAddr:      targetAddr,
		Port:            basePort,
		MTUPortStride:   forwardingMTUPortStride,
		UploadLink:      linkProbeNIC,
		DownloadLink:    downloadLink,
		Phases:          nil,
	}

	spec := tcpSpec
	spec.Phases = make([]runner.ThroughputPhase, 0, forwardingPhaseCount)
	spec.Phases = append(spec.Phases, forwardingTCPPhases(basePort)...)
	spec.Phases = append(spec.Phases, forwardingUDPPhases(tcpSpec, basePort, udpGSOOverhead)...)
	spec.Phases = append(spec.Phases, forwardingSustainedPhase(tcpSpec, basePort))

	return &spec
}

func forwardingTCPPhases(basePort int) []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            "tcp-upload",
			Bidirectional:   false,
			Reverse:         false,
			Port:            basePort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            "tcp-download",
			Bidirectional:   false,
			Reverse:         true,
			Port:            basePort + forwardingPortOffsetTCPDown,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            "tcp-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            basePort + forwardingPortOffsetTCPBidir,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
	}
}

func forwardingUDPPhases(
	tcpSpec runner.ThroughputSpec,
	basePort int,
	udpGSOOverhead int,
) []runner.ThroughputPhase {
	udpSpec := tcpSpec
	udpSpec.Protocol = protocolNameUDP
	udpSpec.ParallelStreams = speedParallelUDP
	udpSpec.Bitrate = udpUncappedBit

	udpGSOSpec := udpSpec
	udpGSOSpec.ParallelStreams = 0

	return []runner.ThroughputPhase{
		{
			Name:            "udp-upload",
			Bidirectional:   false,
			Reverse:         false,
			Port:            basePort + forwardingPortOffsetUDPUp,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            &udpSpec,
			Driver:          nil,
		},
		{
			Name:            "udp-download",
			Bidirectional:   false,
			Reverse:         true,
			Port:            basePort + forwardingPortOffsetUDPDown,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            &udpSpec,
			Driver:          nil,
		},
		{
			Name:            "udp-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            basePort + forwardingPortOffsetUDPBidir,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            &udpSpec,
			Driver:          nil,
		},
		{
			Name:            "udp-gso-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            basePort + forwardingPortOffsetUDPGSO,
			PayloadBytes:    0,
			PayloadMTUMinus: udpGSOOverhead,
			Spec:            &udpGSOSpec,
			Driver:          runner.UDPGSOThroughputDriver{},
		},
	}
}

func forwardingSustainedPhase(
	tcpSpec runner.ThroughputSpec,
	basePort int,
) runner.ThroughputPhase {
	sustainedTCPSpec := tcpSpec
	sustainedTCPSpec.Duration = forwardingSustainedDuration

	return runner.ThroughputPhase{
		Name:            "tcp-sustained-60s",
		Bidirectional:   true,
		Reverse:         false,
		Port:            basePort + forwardingPortOffsetSustain,
		PayloadBytes:    0,
		PayloadMTUMinus: 0,
		Spec:            &sustainedTCPSpec,
		Driver:          nil,
	}
}

func singleISPDualStackSpec(basePort uint16) dualStackSpec {
	return dualStackSpec{
		namePrefix:    "",
		sendNS:        probeNamespace,
		recvNS:        ispNamespace,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr("203.0.113.10"),
		ispV4:         netip.MustParseAddr("198.51.100.2"),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
		ispV6:         netip.MustParseAddr("2001:db8:20::2"),
		portProbeV4:   basePort,
		portISPV4:     basePort + forwardingStreamOffsetISPV4,
		portProbeV6:   basePort + forwardingStreamOffsetV6,
		portISPV6:     basePort + forwardingStreamOffsetISPV4 + forwardingStreamOffsetV6,
		portProbeV6In: basePort + forwardingStreamOffsetV6In,
		portISPV6In:   basePort + forwardingStreamOffsetISPV4 + forwardingStreamOffsetV6In,
	}
}

func multiISPTargetDualStackSpec(
	recvNS string,
	translatedV4 string,
	outerV6Prefix string,
	ispV4 string,
	ispV6 string,
	basePort uint16,
) dualStackSpec {
	return dualStackSpec{
		namePrefix:    "",
		sendNS:        probeNamespace,
		recvNS:        recvNS,
		probeV4:       netip.MustParseAddr("10.0.0.2"),
		translatedV4:  netip.MustParseAddr(translatedV4),
		ispV4:         netip.MustParseAddr(ispV4),
		innerV6:       netip.MustParseAddr("fd00:10::2"),
		innerV6Prefix: netip.MustParseAddr("fd00:10::"),
		outerV6Prefix: netip.MustParseAddr(outerV6Prefix),
		ispV6:         netip.MustParseAddr(ispV6),
		portProbeV4:   basePort,
		portISPV4:     basePort + forwardingStreamOffsetISPV4,
		portProbeV6:   basePort + forwardingStreamOffsetV6,
		portISPV6:     basePort + forwardingStreamOffsetISPV4 + forwardingStreamOffsetV6,
		portProbeV6In: basePort + forwardingStreamOffsetV6In,
		portISPV6In:   basePort + forwardingStreamOffsetISPV4 + forwardingStreamOffsetV6In,
	}
}
