package ovs

// Bidirectional UDP speed test (MWAN-735) measures uncapped bidirectional UDP
// throughput and packet rate through OVS-DOCA NAT44 on BlueField-2 alongside
// hardware-offload verification from GetCardMetrics.
//
// Example:
//
//	Running udp-both-ways runs iperf3 -u --bidir -b 0 between probe (nic0) and
//	isp (nic1) at MTU 1500 and 1600 and checks hardware offload on the card.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/speed_network.json
var speedNetworkJSON []byte

//go:embed configs/speed_config.toml
var speedConfigTOML []byte

//go:embed configs/speed_bird.conf
var speedBIRDConf []byte

const (
	udpBothWaysID  = "udp-both-ways"
	speedServerIP  = "198.51.100.2"
	speedProbeMAC  = "00:00:5e:00:53:01"
	udpUncappedBit = "0"
)

// UDPBothWays returns the udp-both-ways speed
// scenario definition (MWAN-735).
//
// Callstack: cli > tests > [udp-both-ways]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Installs the YANG-validated OVS-DOCA speed
//     config on BlueField-2 and starts BIRD on
//     probe.
//  2. Runs bidirectional uncapped UDP iperf3
//     (-u --bidir -b 0) at MTU 1500 and 1600 and
//     verifies hardware offload via CardMetrics.
//
// Example:
//
//	The returned Test has ID "udp-both-ways" and
//	reports Upload, Download, and Total Mbps and
//	PPS alongside card offload metrics.
func UDPBothWays() runner.Test {
	return runner.Test{
		ID:          udpBothWaysID,
		Summary:     "Measure uncapped bidirectional UDP throughput and PPS with OVS-DOCA hardware offload",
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
		MTUs:                     []int{1500, 1600},
		Streams:                  nil,
		Throughput: &runner.ThroughputSpec{
			Protocol:        "udp",
			Bidirectional:   true,
			Reverse:         false,
			ParallelStreams: speedParallelUDP,
			Duration:        speedDefaultDuration,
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
			Phases: []runner.ThroughputPhase{
				{
					Name:            phaseNameBidirectional,
					Bidirectional:   true,
					Reverse:         false,
					Port:            speedIPerf3Port,
					PayloadBytes:    0,
					PayloadMTUMinus: 0,
					Spec:            nil,
					Driver:          nil,
				},
				{
					Name:            phaseNameGSOBidirectional,
					Bidirectional:   true,
					Reverse:         false,
					Port:            speedUDPGSOPort,
					PayloadBytes:    0,
					PayloadMTUMinus: speedUDPGSOOverheadV4,
					Spec:            nil,
					Driver:          runner.UDPGSOThroughputDriver{},
				},
			},
		},
		Offload:             defaultOffloadCheck(nil),
		Action:              nil,
		ActionBeforeTraffic: false,
		ActionCleanup:       nil,
		WatchAfterAction:    false,
	}
}

func speedGatewayPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        speedProbeMAC,
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		{
			Namespace:  ispNamespace,
			Link:       linkISPNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.1/24"),
				netip.MustParsePrefix("2001:db8:30::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.2/32"),
				netip.MustParsePrefix("2001:db8:20::2/128"),
			},
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("2001:db8:10::/48"),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			},
			Neighbors: nil,
		},
	}
}
