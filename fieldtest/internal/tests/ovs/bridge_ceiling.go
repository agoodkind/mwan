package ovs

// Bridge ceiling speed test (MWAN-735) measures the uncapped bidirectional TCP
// throughput across BlueField-2 while mwan-daemon is stopped and the card runs
// as a plain L2 bridge between p1 and p0.
//
// Example:
//
//	Running bridge-ceiling sends 16 parallel bidirectional TCP streams between
//	probe (nic0, 10.99.0.2/24) and isp (nic1, 10.99.0.1/24) at MTU 1500 and
//	1600, counting packets and bytes only on xr11 namespaces.

import (
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	bridgeCeilingID      = "bridge-ceiling"
	bridgeCeilingSummary = "Measure uncapped bidirectional TCP ceiling " +
		"across L2-bridged BlueField-2 with mwan-daemon stopped"
	speedParallelTCP       = 16
	speedDefaultDuration   = 10 * time.Second
	speedIPerf3Port        = 5201
	bridgeCeilingServerIP  = "10.99.0.1"
	bridgeCeilingServerCID = "10.99.0.1/24"
	bridgeCeilingClientCID = "10.99.0.2/24"
)

// BridgeCeiling returns the bridge-ceiling speed
// scenario definition (MWAN-735).
//
// Callstack: cli > tests > [bridge-ceiling]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Sets SkipGateway true so mwan-daemon stays
//     stopped and no gateway config, BIRD, route
//     watch, or card metrics RPC runs.
//  2. Runs uncapped bidirectional 16-stream TCP
//     iperf3 at MTU 1500 and 1600, counting
//     packets and bytes on xr11 namespaces only.
//
// Example:
//
//	The returned Test has ID "bridge-ceiling" and
//	reports Upload, Download, and Total Mbps and
//	PPS across nic0 and nic1.
func BridgeCeiling() runner.Test {
	return runner.Test{
		ID:                       bridgeCeilingID,
		Summary:                  bridgeCeilingSummary,
		SkipGateway:              true,
		Gateway:                  runner.GatewayConfig{NetworkJSON: nil, ConfigTOML: nil},
		Ports:                    bridgeCeilingPorts(),
		BIRDConfig:               nil,
		DHCPv4Server:             nil,
		DHCPv6Server:             nil,
		RequiredRoutes:           nil,
		WatchNS:                  "",
		WatchedRoute:             netip.Prefix{},
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{1500, 1600},
		Streams:                  nil,
		Throughput: &runner.ThroughputSpec{
			Protocol:        "tcp",
			Bidirectional:   true,
			Reverse:         false,
			ParallelStreams: speedParallelTCP,
			Duration:        speedDefaultDuration,
			Bitrate:         "",
			PayloadBytes:    0,
			ServerNS:        ispNamespace,
			ServerBind:      bridgeCeilingServerIP,
			ClientNS:        probeNamespace,
			ClientBind:      "",
			TargetAddr:      bridgeCeilingServerIP,
			Port:            speedIPerf3Port,
			MTUPortStride:   0,
			UploadLink:      linkProbeNIC,
			DownloadLink:    linkISPNIC,
			Phases:          nil,
		},
		Offload:             nil,
		Action:              nil,
		ActionBeforeTraffic: false,
		ActionCleanup:       nil,
		WatchAfterAction:    false,
	}
}

func bridgeCeilingPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:     probeNamespace,
			Link:          linkProbeNIC,
			ParentLink:    "",
			VLANID:        0,
			Tunnel:        nil,
			MAC:           "",
			Addrs:         []netip.Prefix{netip.MustParsePrefix(bridgeCeilingClientCID)},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		{
			Namespace:     ispNamespace,
			Link:          linkISPNIC,
			ParentLink:    "",
			VLANID:        0,
			Tunnel:        nil,
			MAC:           "",
			Addrs:         []netip.Prefix{netip.MustParsePrefix(bridgeCeilingServerCID)},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
	}
}
