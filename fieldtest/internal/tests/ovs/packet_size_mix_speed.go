package ovs

// Packet-size mix speed benchmark (MWAN-789) measures uncapped 30-second
// bidirectional IPv4 UDP throughput and packet rate across three packet sizes
// on BlueField-2 with OVS-DOCA hardware offload. The scenario uses the
// single-ISP NAT44 speed topology on the card's current baseline Poll Mode
// Driver (PMD) settings at MTU 1500 and MTU 1600 without restarting OVS.
//
// Example:
//
//	Running packet-size-mix-speed sends bidirectional UDP traffic between
//	probe (10.0.0.2) and isp (198.51.100.2) across 22-byte (64-byte Ethernet
//	frame), 576-byte (IMIX), and MTU-minus-28-byte (1472-byte or 1572-byte)
//	payloads on ports 5341, 5342, and 5343 at MTU 1500 and ports 5351, 5352,
//	and 5353 at MTU 1600.

import (
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	packetSizeMixSpeedID       = "packet-size-mix-speed"
	packetSizeMixDuration      = 30 * time.Second
	packetSizeMixPayload64B    = 22
	packetSizeMixPort64B       = 5341
	packetSizeMixPortIMIX      = 5342
	packetSizeMixPortFull      = 5343
	packetSizeMixMTUPortStride = 10
	phaseName64B               = "64b"
	phaseNameIMIX              = "imix"
	phaseNameFull              = "full"
)

// PacketSizeMixSpeed returns the
// packet-size-mix-speed scenario definition
// (MWAN-789).
//
// Callstack: cli > tests > [packet-size-mix-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - speedGatewayPorts (udp_both_ways.go)
//   - defaultOffloadCheck (streams.go)
//   - packetSizeMixPhases (packet_size_mix_speed.go)
//
// What it does:
//  1. Installs the single-ISP OVS-DOCA NAT44
//     speed config on BlueField-2 and starts
//     BIRD on probe without changing PMD settings.
//  2. Runs three uncapped 30-second bidirectional
//     UDP iperf3 phases per MTU pass at MTU 1500
//     and MTU 1600: 64-byte Ethernet frames
//     (22-byte payload), 576-byte IMIX payload,
//     and MTU-minus-28-byte full payload on
//     distinct ports per phase and MTU pass.
//  3. Verifies non-zero upload and download Mbps
//     and PPS in every phase, at least 90%
//     OVS-DOCA hardware offload, zero stuck drop
//     flows, and zero IPv4 BGP default route
//     withdrawals.
//
// Example:
//
//	The returned Test has ID
//	"packet-size-mix-speed" and evaluates 64b,
//	imix, and full UDP packet sizes across six
//	unique UDP ports.
func PacketSizeMixSpeed() runner.Test {
	return runner.Test{
		ID: packetSizeMixSpeedID,
		Summary: "Measure 30-second uncapped bidirectional IPv4 NAT44 UDP speed across " +
			"64-byte, IMIX, and full-MTU packet sizes with OVS-DOCA hardware offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: speedNetworkJSON,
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
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  nil,
		Throughput: &runner.ThroughputSpec{
			Protocol:        protocolNameUDP,
			Bidirectional:   true,
			Reverse:         false,
			ParallelStreams: speedParallelUDP,
			Duration:        packetSizeMixDuration,
			Bitrate:         udpUncappedBit,
			PayloadBytes:    0,
			ServerNS:        ispNamespace,
			ServerBind:      speedServerIP,
			ClientNS:        probeNamespace,
			ClientBind:      "",
			TargetAddr:      speedServerIP,
			Port:            packetSizeMixPort64B,
			MTUPortStride:   packetSizeMixMTUPortStride,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          packetSizeMixPhases(),
		},
		Offload:             defaultOffloadCheck(nil),
		Action:              nil,
		ActionBeforeTraffic: false,
		ActionCleanup:       nil,
		WatchAfterAction:    false,
	}
}

func packetSizeMixPhases() []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            phaseName64B,
			Bidirectional:   true,
			Reverse:         false,
			Port:            packetSizeMixPort64B,
			PayloadBytes:    packetSizeMixPayload64B,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameIMIX,
			Bidirectional:   true,
			Reverse:         false,
			Port:            packetSizeMixPortIMIX,
			PayloadBytes:    pmd56PayloadIMIX,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameFull,
			Bidirectional:   true,
			Reverse:         false,
			Port:            packetSizeMixPortFull,
			PayloadBytes:    0,
			PayloadMTUMinus: ipv4UDPHeaderBytes,
			Spec:            nil,
			Driver:          nil,
		},
	}
}
