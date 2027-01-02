package ovs

// Single-ISP VXLAN speed benchmark (MWAN-788) measures uncapped 60-second
// upload, download, and bidirectional 16-stream IPv4 TCP throughput through
// OVS-DOCA VXLAN encapsulation and decapsulation with NAT44 on BlueField-2 at
// MTU 1500 and MTU 1600. Outbound IPv4 packets from probe (10.0.0.2) leave
// br-mwan through VXLAN port vxlan0 (VNI 100, local 203.0.113.10, remote
// 203.0.113.1) with NAT44 source 198.51.103.10, and return packets from isp
// (198.51.100.2) re-enter br-mwan over vxlan0 before un-NATting to probe.
//
// Example:
//
//	Running single-isp-vxlan-speed runs 60-second 16-stream TCP upload,
//	download, and bidirectional iperf3 phases on ports 5321, 5322, and 5323 at
//	MTU 1500 (vxlan0 MTU 1450) and ports 5331, 5332, and 5333 at MTU 1600
//	(vxlan0 MTU 1550), verifying at least 90% hardware offload, zero stuck drop
//	flows, and zero IPv4 BGP route removals.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/vxlan_speed_network.json
var vxlanSpeedNetworkJSON []byte

const (
	singleISPVXLANSpeedID   = "single-isp-vxlan-speed"
	vxlanSpeedPeerMAC       = "00:00:5e:00:53:31"
	vxlanSpeedGatewayMAC    = "00:00:5e:00:53:32"
	vxlanSpeedUploadPort    = 5321
	vxlanSpeedDownloadPort  = 5322
	vxlanSpeedBidirPort     = 5323
	vxlanSpeedMTUPortStride = 10
)

// SingleISPVXLANSpeed returns the
// single-isp-vxlan-speed scenario definition
// (MWAN-788).
//
// Callstack: cli > tests > [single-isp-vxlan-speed]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - vxlanSpeedPorts (vxlan_speed.go)
//   - defaultOffloadCheck (streams.go)
//   - vxlanSpeedPhases (vxlan_speed.go)
//
// What it does:
//  1. Installs the single-ISP VXLAN OVS-DOCA
//     config on BlueField-2 and starts BIRD on
//     probe.
//  2. Configures vxlan0 (VNI 100) over nic1 in
//     namespace isp with a static neighbor for
//     NAT44 address 198.51.103.10 so return
//     traffic traverses the VXLAN tunnel.
//  3. Runs 60-second uncapped 16-stream TCP
//     upload, download (-R), and bidirectional
//     (--bidir) iperf3 phases from probe to
//     198.51.100.2 on distinct ports per phase
//     and MTU pass (MTU 1500 and 1600).
//  4. Verifies non-zero Mbps and PPS in every
//     phase, at least 90% OVS-DOCA hardware
//     offload, zero stuck drop flows, and zero
//     IPv4 BGP default route withdrawals.
//
// Example:
//
//	The returned Test has ID
//	"single-isp-vxlan-speed" and exercises
//	single-ISP VXLAN encap/decap with NAT44
//	across six unique TCP ports.
func SingleISPVXLANSpeed() runner.Test {
	return runner.Test{
		ID: singleISPVXLANSpeedID,
		Summary: "Measure 60-second uncapped single-ISP VXLAN TCP speed " +
			"(upload, download, bidirectional) with OVS-DOCA hardware offload",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: vxlanSpeedNetworkJSON,
			ConfigTOML:  speedConfigTOML,
		},
		Ports:        vxlanSpeedPorts(),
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
			Port:            vxlanSpeedUploadPort,
			MTUPortStride:   vxlanSpeedMTUPortStride,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          vxlanSpeedPhases(),
		},
		Offload:             defaultOffloadCheck(nil),
		Action:              nil,
		ActionBeforeTraffic: false,
		ActionCleanup:       nil,
		WatchAfterAction:    false,
	}
}

func vxlanSpeedPorts() []runner.HostPort {
	ports := speedGatewayPorts()

	return append(
		ports,
		runner.HostPort{
			Namespace:  ispNamespace,
			Link:       table0VXLANLink,
			ParentLink: linkISPNIC,
			VLANID:     0,
			Tunnel: &runner.HostTunnel{
				Type:   tunnelTypeVXLAN,
				VNI:    table0VXLANVNI,
				Local:  netip.MustParseAddr("203.0.113.1"),
				Remote: netip.MustParseAddr("203.0.113.10"),
				Port:   table0VXLANPort,
			},
			MAC: vxlanSpeedPeerMAC,
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.103.1/24"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors: []runner.HostNeighbor{
				{
					IP:  netip.MustParseAddr("198.51.103.10"),
					MAC: vxlanSpeedGatewayMAC,
				},
			},
		},
	)
}

func vxlanSpeedPhases() []runner.ThroughputPhase {
	return []runner.ThroughputPhase{
		{
			Name:            phaseNameUpload,
			Bidirectional:   false,
			Reverse:         false,
			Port:            vxlanSpeedUploadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameDownload,
			Bidirectional:   false,
			Reverse:         true,
			Port:            vxlanSpeedDownloadPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
		{
			Name:            phaseNameBidirectional,
			Bidirectional:   true,
			Reverse:         false,
			Port:            vxlanSpeedBidirPort,
			PayloadBytes:    0,
			PayloadMTUMinus: 0,
			Spec:            nil,
			Driver:          nil,
		},
	}
}
