package ovs

// Bidirectional TCP speed test (MWAN-735) measures uncapped 16-stream
// bidirectional TCP throughput and packet rate through OVS-DOCA NAT44 on
// BlueField-2 alongside hardware-offload verification from GetCardMetrics.
//
// Example:
//
//	Running tcp-both-ways runs iperf3 -P 16 --bidir between probe (nic0) and
//	isp (nic1) at MTU 1500 and 1600 and checks hardware offload on the card.

import (
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const tcpBothWaysID = "tcp-both-ways"

// TCPBothWays returns the tcp-both-ways speed
// scenario definition (MWAN-735).
//
// Callstack: cli > tests > [tcp-both-ways]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Installs the YANG-validated OVS-DOCA speed
//     config on BlueField-2 and starts BIRD on
//     probe.
//  2. Runs uncapped bidirectional 16-stream TCP
//     iperf3 (-P 16 --bidir) at MTU 1500 and
//     1600 and verifies hardware offload.
//
// Example:
//
//	The returned Test has ID "tcp-both-ways" and
//	reports Upload, Download, and Total Mbps and
//	PPS alongside card offload metrics.
func TCPBothWays() runner.Test {
	return runner.Test{
		ID:          tcpBothWaysID,
		Summary:     "Measure uncapped bidirectional 16-stream TCP throughput and PPS with OVS-DOCA hardware offload",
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
			Protocol:        "tcp",
			Bidirectional:   true,
			Reverse:         false,
			ParallelStreams: speedParallelTCP,
			Duration:        speedDefaultDuration,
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
			Phases:          nil,
		},
		Offload:             defaultOffloadCheck(nil),
		Action:              nil,
		ActionBeforeTraffic: false,
		ActionCleanup:       nil,
		WatchAfterAction:    false,
	}
}
