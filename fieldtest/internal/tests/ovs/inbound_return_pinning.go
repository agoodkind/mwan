package ovs

// Inbound return pinning scenario verifies that internet-initiated flows
// arriving on secondary isp-b commit conntrack mark 2 and pin replies back out
// isp-b even when default outbound policy uses primary isp-a. Both IPv4
// (1-to-1 DNAT with conntrack zone 4) and IPv6 (NPTv6 with conntrack zone 6)
// run alongside normal outbound streams initiated from the downstream router
// over isp-a, with zero packet loss and >= 90% OVS-DOCA hardware offload at
// MTU 1500 and 1600.
//
// Example:
//
//	Running inbound-return-pinning initiates IPv4 UDP traffic from isp-b to
//	198.51.101.10 and IPv6 UDP traffic to 2001:db8:11::/48, verifies replies
//	exit isp-b with isp-b's source addresses, and simultaneously verifies
//	outbound streams from probe exit isp-a.

import (
	_ "embed"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/inbound_return_pinning_network.json
var inboundReturnPinningNetworkJSON []byte

const (
	inboundReturnPinningID = "inbound-return-pinning"

	portPinISPBInProbeV4 = 46401
	portPinISPBInISPV4   = 47401
	portPinDefOutProbeV4 = 46402
	portPinDefOutISPV4   = 47402

	portPinISPBInProbeV6 = 46403
	portPinISPBInISPV6   = 47403
	portPinDefOutProbeV6 = 46404
	portPinDefOutISPV6   = 47404

	pinSpeedDuration      = 10 * time.Second
	pinSpeedMTUPortStride = 20
	pinSpeedUDPMTUMinus   = 60
	pinSpeedPortTCPUpload = 5501
	pinSpeedPortTCPDown   = 5502
	pinSpeedPortTCPBidir  = 5503
	pinSpeedPortUDPUpload = 5504
	pinSpeedPortUDPDown   = 5505
	pinSpeedPortUDPBidir  = 5506
	pinSpeedPortOutTCP    = 5507
	pinSpeedPortOutUDP    = 5508
	pinSpeedPortSustained = 5509
	pinSpeedPortUDPGSO    = 5510
	pinSpeedPhaseCount    = 10
)

// InboundReturnPinning returns the
// inbound-return-pinning scenario definition.
//
// Callstack: cli > tests > [inbound-return-pinning]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - multiISPPorts (multi_isp.go)
//   - inboundReturnPinningStreams (inbound_return_pinning.go)
//
// What it does:
//  1. Installs a two-ISP OVS-DOCA config where
//     new outbound traffic uses isp-a while
//     inbound traffic on isp-b commits ct-mark 2.
//  2. Sends inbound-initiated IPv4 and IPv6
//     streams from isp-b and verifies replies
//     exit isp-b with isp-b's public addresses.
//  3. Simultaneously sends outbound IPv4 and
//     IPv6 streams from probe and verifies they
//     exit isp-a with >= 90% hardware offload.
//
// Example:
//
//	The returned Test has ID
//	"inbound-return-pinning" and runs across
//	MTU 1500 and 1600.
func InboundReturnPinning() runner.Test {
	return runner.Test{
		ID:          inboundReturnPinningID,
		Summary:     "Pin replies to inbound isp-b IPv4/IPv6 flows via ct-mark while outbound flows use isp-a",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: inboundReturnPinningNetworkJSON,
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
		MTUs:                     []int{1500, 1600},
		Streams:                  inboundReturnPinningStreams(),
		Throughput:               inboundReturnPinningThroughputSpec(),
		Offload:                  defaultOffloadCheck(nil),
		Action:                   nil,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func inboundReturnPinningThroughputSpec() *runner.ThroughputSpec {
	innerV6 := netip.MustParseAddr("fd00:10::2")
	translatedV6B := translateNPTv648(
		innerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:11::"),
	)

	ispBInTCP := runner.ThroughputSpec{
		Protocol:        protocolNameTCP,
		Bidirectional:   false,
		Reverse:         false,
		ParallelStreams: speedParallelTCP,
		Duration:        pinSpeedDuration,
		Bitrate:         "",
		PayloadBytes:    0,
		ServerNS:        probeNamespace,
		ServerBind:      innerV6.String(),
		ClientNS:        ispBNamespace,
		ClientBind:      mixedNAT64NativeTargetV6,
		TargetAddr:      translatedV6B.String(),
		Port:            pinSpeedPortTCPUpload,
		MTUPortStride:   pinSpeedMTUPortStride,
		UploadLink:      linkISPB,
		DownloadLink:    linkProbeNIC,
		Phases:          nil,
	}

	ispBInUDP := ispBInTCP
	ispBInUDP.Protocol = protocolNameUDP
	ispBInUDP.ParallelStreams = speedParallelUDP
	ispBInUDP.Bitrate = udpUncappedBit

	ispBInUDPGSO := ispBInUDP
	ispBInUDPGSO.ParallelStreams = 0

	ispBInSustainedTCP := ispBInTCP
	ispBInSustainedTCP.Duration = speedBenchmarkDuration

	spec := ispBInTCP
	spec.Phases = make([]runner.ThroughputPhase, 0, pinSpeedPhaseCount)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"isp-b-in-v6-tcp",
			pinSpeedPortTCPUpload,
			pinSpeedPortTCPDown,
			pinSpeedPortTCPBidir,
			0,
			nil,
		)...,
	)
	spec.Phases = append(
		spec.Phases,
		mixedNAT64DirectionPhases(
			"isp-b-in-v6-udp",
			pinSpeedPortUDPUpload,
			pinSpeedPortUDPDown,
			pinSpeedPortUDPBidir,
			pinSpeedUDPMTUMinus,
			&ispBInUDP,
		)...,
	)
	spec.Phases = append(spec.Phases, inboundReturnPinningOutboundPhases(innerV6.String())...)
	spec.Phases = append(
		spec.Phases,
		runner.ThroughputPhase{
			Name:            "isp-b-in-v6-tcp-sustained-60s",
			Bidirectional:   true,
			Reverse:         false,
			Port:            pinSpeedPortSustained,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            &ispBInSustainedTCP,
			Driver:          nil,
		},
		runner.ThroughputPhase{
			Name:            "isp-b-in-v6-udp-gso-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            pinSpeedPortUDPGSO,
			PayloadBytes:    0,
			PayloadMTUMinus: pinSpeedUDPMTUMinus,
			Spec:            &ispBInUDPGSO,
			Driver:          runner.UDPGSOThroughputDriver{},
		},
	)

	return &spec
}

func inboundReturnPinningOutboundPhases(clientV6 string) []runner.ThroughputPhase {
	ispAOutTCP := runner.ThroughputSpec{
		Protocol:        protocolNameTCP,
		Bidirectional:   false,
		Reverse:         false,
		ParallelStreams: speedParallelTCP,
		Duration:        pinSpeedDuration,
		Bitrate:         "",
		PayloadBytes:    0,
		ServerNS:        ispANamespace,
		ServerBind:      mixedNAT64NativeTargetV6,
		ClientNS:        probeNamespace,
		ClientBind:      clientV6,
		TargetAddr:      mixedNAT64NativeTargetV6,
		Port:            pinSpeedPortOutTCP,
		MTUPortStride:   pinSpeedMTUPortStride,
		UploadLink:      linkProbeNIC,
		DownloadLink:    linkISPA,
		Phases:          nil,
	}

	ispAOutUDP := ispAOutTCP
	ispAOutUDP.Protocol = protocolNameUDP
	ispAOutUDP.ParallelStreams = speedParallelUDP
	ispAOutUDP.Bitrate = udpUncappedBit

	return []runner.ThroughputPhase{
		{
			Name:            "isp-a-out-v6-tcp-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            pinSpeedPortOutTCP,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            &ispAOutTCP,
			Driver:          nil,
		},
		{
			Name:            "isp-a-out-v6-udp-bidirectional",
			Bidirectional:   true,
			Reverse:         false,
			Port:            pinSpeedPortOutUDP,
			PayloadBytes:    0,
			PayloadMTUMinus: pinSpeedUDPMTUMinus,
			Spec:            &ispAOutUDP,
			Driver:          nil,
		},
	}
}

func inboundReturnPinningStreams() []runner.Stream {
	return append(inboundReturnPinningV4Streams(), inboundReturnPinningV6Streams()...)
}

func inboundReturnPinningV4Streams() []runner.Stream {
	probeV4 := netip.MustParseAddr("10.0.0.2")
	ispAV4 := netip.MustParseAddr("203.0.113.10")
	ispBV4 := netip.MustParseAddr("198.51.101.10")
	remoteV4 := netip.MustParseAddr("198.51.103.2")

	pinV4InName := "pin-isp-b-ipv4-in"
	defV4OutName := "default-isp-a-ipv4-out"

	return []runner.Stream{
		udpStream(
			pinV4InName,
			ispBNamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV4, portPinISPBInISPV4),
			netip.AddrPortFrom(ispBV4, portPinISPBInProbeV4),
			netip.AddrPortFrom(remoteV4, portPinISPBInISPV4),
			netip.AddrPortFrom(probeV4, portPinISPBInProbeV4),
			"",
		),
		udpStream(
			"pin-isp-b-ipv4-reply",
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(probeV4, portPinISPBInProbeV4),
			netip.AddrPortFrom(remoteV4, portPinISPBInISPV4),
			netip.AddrPortFrom(ispBV4, portPinISPBInProbeV4),
			netip.AddrPortFrom(remoteV4, portPinISPBInISPV4),
			pinV4InName,
		),
		udpStream(
			defV4OutName,
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(probeV4, portPinDefOutProbeV4),
			netip.AddrPortFrom(remoteV4, portPinDefOutISPV4),
			netip.AddrPortFrom(ispAV4, 0),
			netip.AddrPortFrom(remoteV4, portPinDefOutISPV4),
			"",
		),
		udpStream(
			"default-isp-a-ipv4-reply",
			ispANamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV4, portPinDefOutISPV4),
			netip.AddrPortFrom(ispAV4, 0),
			netip.AddrPortFrom(remoteV4, portPinDefOutISPV4),
			netip.AddrPortFrom(probeV4, portPinDefOutProbeV4),
			defV4OutName,
		),
	}
}

func inboundReturnPinningV6Streams() []runner.Stream {
	innerV6 := netip.MustParseAddr("fd00:10::2")
	remoteV6 := netip.MustParseAddr("2001:db8:22::2")
	translatedV6A := translateNPTv648(
		innerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:10::"),
	)
	translatedV6B := translateNPTv648(
		innerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:11::"),
	)

	pinV6InName := "pin-isp-b-ipv6-in"
	defV6OutName := "default-isp-a-ipv6-out"

	return []runner.Stream{
		udpStream(
			pinV6InName,
			ispBNamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV6, portPinISPBInISPV6),
			netip.AddrPortFrom(translatedV6B, portPinISPBInProbeV6),
			netip.AddrPortFrom(remoteV6, portPinISPBInISPV6),
			netip.AddrPortFrom(innerV6, portPinISPBInProbeV6),
			"",
		),
		udpStream(
			"pin-isp-b-ipv6-reply",
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(innerV6, portPinISPBInProbeV6),
			netip.AddrPortFrom(remoteV6, portPinISPBInISPV6),
			netip.AddrPortFrom(translatedV6B, portPinISPBInProbeV6),
			netip.AddrPortFrom(remoteV6, portPinISPBInISPV6),
			pinV6InName,
		),
		udpStream(
			defV6OutName,
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(innerV6, portPinDefOutProbeV6),
			netip.AddrPortFrom(remoteV6, portPinDefOutISPV6),
			netip.AddrPortFrom(translatedV6A, portPinDefOutProbeV6),
			netip.AddrPortFrom(remoteV6, portPinDefOutISPV6),
			"",
		),
		udpStream(
			"default-isp-a-ipv6-reply",
			ispANamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV6, portPinDefOutISPV6),
			netip.AddrPortFrom(translatedV6A, portPinDefOutProbeV6),
			netip.AddrPortFrom(remoteV6, portPinDefOutISPV6),
			netip.AddrPortFrom(innerV6, portPinDefOutProbeV6),
			defV6OutName,
		),
	}
}
