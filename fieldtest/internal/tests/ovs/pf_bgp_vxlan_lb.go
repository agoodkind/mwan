package ovs

// Multi-ISP port forwarding behind BGP route expansion, VXLAN tunnels, VLAN
// tags, and OpenFlow select load balancing (MWAN-880) verifies external TCP
// and UDP port forwards on isp-a (VLAN 101) and isp-b (VLAN 102) expanded via
// BGP for-each-route communities onto internal hosts behind VXLAN tunnel
// vxlan0, alongside 2:1 select group load balancing, ct_mark return-path
// pinning, >= 90% OVS-DOCA hardware offload at MTU 1500 and MTU 1600, and
// intact ARP, ICMP, and health probes.
//
// Example:
//
//	Running multi-isp-port-forwarding-bgp-vxlan-lb announces 10.10.0.2/32
//	(65000:101), 10.10.0.3/32 (65000:102), and 10.10.0.0/24 via BIRD, checks
//	10 TCP and 10 UDP port forwards through vxlan0 with return-path pinning,
//	verifies 2:1 select load balancing across both ISPs, and checks >= 90%
//	hardware offload with zero drops at MTU 1500 and MTU 1600.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/multi_isp_port_forwarding_bgp_vxlan_lb_network.json
var multiISPPortForwardingBGPVXLANLBNetworkJSON []byte

//go:embed configs/pf_bgp_vxlan_lb_bird.conf
var pfBGPVXLANLBBIRDConf []byte

const (
	multiISPPortForwardingBGPVXLANLBID = "multi-isp-port-forwarding-bgp-vxlan-lb"

	pfVXLANHostA           = "10.10.0.2"
	pfVXLANHostB           = "10.10.0.3"
	pfVXLANHostV6          = "fd00:10:0:1::2/128"
	pfVXLANPeerMAC         = "00:00:5e:00:53:31"
	pfVXLANGatewayMAC      = "00:00:5e:00:53:32"
	pfVXLANPayloadMTUMinus = 82

	pfVXLANTCPBaseSrcISPA = 26000
	pfVXLANTCPBaseSrcISPB = 26100
	pfVXLANUDPRemoteISPA  = 26200
	pfVXLANUDPRemoteISPB  = 26300
	pfVXLANLBBaseSrcPort  = 26400
	pfVXLANLBBaseDstPort  = 46400
	pfVXLANLBFlowCount    = 30
	pfVXLANLBPacketsFlow  = 200
	pfVXLANLBRatePPSFlow  = 100
	pfVXLANLBPayloadBytes = 1200
	pfVXLANPassSrcStride  = 500
	pfVXLANFlowWaitLimit  = 30 * time.Second
	pfVXLANFlowPollPeriod = 250 * time.Millisecond
	pfVXLANSpeedDuration  = 30 * time.Second
)

var errPFBGPVXLANFlowsTimeout = errors.New(
	"BGP-expanded port-forward DNAT rules did not install on br-mwan",
)

type pfBGPVXLANTiming struct {
	waitTimeout  time.Duration
	pollInterval time.Duration
	wait         func(ctx context.Context, dur time.Duration) error
	runUDPPhase  func(ctx context.Context, host runner.Host, streams []runner.Stream) error
}

func defaultPFBGPVXLANTiming() pfBGPVXLANTiming {
	return pfBGPVXLANTiming{
		waitTimeout:  pfVXLANFlowWaitLimit,
		pollInterval: pfVXLANFlowPollPeriod,
		wait:         sleepWithContext,
		runUDPPhase:  verifyMultiISPPhaseStreams,
	}
}

func pfBGPVXLANTCPMappings() []portForwardMapping {
	return []portForwardMapping{
		{
			name:       "tcp-8080",
			extPort:    pfPortTCPHTTP,
			internalIP: pfVXLANHostA,
			intPort:    pfPortTCPHTTP,
		},
		{
			name:       "tcp-8443",
			extPort:    pfPortTCPHTTPS,
			internalIP: pfVXLANHostA,
			intPort:    pfPortTCPHTTPS,
		},
		{
			name:       "tcp-2222",
			extPort:    pfPortTCPSSH,
			internalIP: pfVXLANHostA,
			intPort:    pfPortTCPSSH,
		},
		{
			name:       "tcp-9001",
			extPort:    pfPortTCPApp,
			internalIP: pfVXLANHostB,
			intPort:    pfPortTCPApp,
		},
		{
			name:       "tcp-9002-to-9102",
			extPort:    pfPortTCPRemapExt,
			internalIP: pfVXLANHostB,
			intPort:    pfPortTCPRemapInt,
		},
	}
}

func pfBGPVXLANUDPMappings() []portForwardMapping {
	return []portForwardMapping{
		{
			name:       "udp-123",
			extPort:    pfPortUDPNTP,
			internalIP: pfVXLANHostB,
			intPort:    pfPortUDPNTP,
		},
		{
			name:       "udp-51820",
			extPort:    pfPortUDPWGA,
			internalIP: pfVXLANHostA,
			intPort:    pfPortUDPWGA,
		},
		{
			name:       "udp-51821",
			extPort:    pfPortUDPWGB,
			internalIP: pfVXLANHostA,
			intPort:    pfPortUDPWGB,
		},
		{
			name:       "udp-5353",
			extPort:    pfPortUDPMDNS,
			internalIP: pfVXLANHostB,
			intPort:    pfPortUDPMDNS,
		},
		{
			name:       "udp-4500-to-4501",
			extPort:    pfPortUDPNATTExt,
			internalIP: pfVXLANHostA,
			intPort:    pfPortUDPNATTInt,
		},
	}
}

// MultiISPPortForwardingBGPVXLANLB returns the
// multi-isp-port-forwarding-bgp-vxlan-lb P0
// scenario definition (MWAN-880).
//
// Callstack: cli > tests > [multi-isp-port-forwarding-bgp-vxlan-lb]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newMultiISPPortForwardingBGPVXLANLB (pf_bgp_vxlan_lb.go)
//   - defaultPFBGPVXLANTiming (pf_bgp_vxlan_lb.go)
//
// What it does:
//  1. Configures two VLAN-tagged WANs (isp-a
//     VLAN 101, isp-b VLAN 102), a VXLAN tunnel
//     (vxlan0, VNI 100) to the downstream router
//     namespace probe, OpenFlow select group 1
//     (2:1 weighted load balancing), and 20
//     for-each-route BGP-expanded TCP/UDP port
//     forwards targeting 10.10.0.2 and 10.10.0.3.
//  2. Verifies BGP route expansion on br-mwan,
//     all 10 inbound TCP port forwards and all 10
//     inbound UDP port forwards through vxlan0
//     with return-path pinning, 2:1 select group
//     load balancing, and intact ISP health
//     probes.
//  3. Runs uncapped 16-stream TCP iperf3 upload
//     (8080), download (8443), and bidirectional
//     (2222) phases through the BGP-expanded
//     isp-b port forwards over VLAN 102 and
//     vxlan0, verifying >= 90% hardware offload
//     and zero BGP route withdrawal at MTU 1500
//     and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"multi-isp-port-forwarding-bgp-vxlan-lb" and
//	runs at MTU 1500 and MTU 1600.
func MultiISPPortForwardingBGPVXLANLB() runner.Test {
	return newMultiISPPortForwardingBGPVXLANLB(defaultPFBGPVXLANTiming())
}

func newMultiISPPortForwardingBGPVXLANLB(timing pfBGPVXLANTiming) runner.Test {
	return runner.Test{
		ID: multiISPPortForwardingBGPVXLANLBID,
		Summary: "Verify external TCP and UDP port forwards on isp-a and isp-b behind " +
			"BGP route expansion, VXLAN tunnels, VLAN tags, and OpenFlow select load balancing",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPPortForwardingBGPVXLANLBNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        pfBGPVXLANLBPorts(),
		BIRDConfig:   pfBGPVXLANLBBIRDConf,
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
		Throughput:               pfBGPVXLANThroughputSpec(),
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newPFBGPVXLANLBAction(timing),
		ActionBeforeTraffic:      true,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func pfBGPVXLANThroughputSpec() *runner.ThroughputSpec {
	return &runner.ThroughputSpec{
		Protocol:        protocolNameTCP,
		Bidirectional:   false,
		Reverse:         false,
		ParallelStreams: speedParallelTCP,
		Duration:        pfVXLANSpeedDuration,
		Bitrate:         "",
		PayloadBytes:    0,
		ServerNS:        probeNamespace,
		ServerBind:      pfVXLANHostA,
		ClientNS:        ispBNamespace,
		ClientBind:      pfRemoteClient,
		TargetAddr:      pfISPBPublicV4,
		Port:            pfPortTCPHTTP,
		MTUPortStride:   0,
		UploadLink:      linkISPB,
		DownloadLink:    linkProbeNIC,
		Phases: []runner.ThroughputPhase{
			{
				Name:            phaseNameUpload,
				Bidirectional:   false,
				Reverse:         false,
				Port:            pfPortTCPHTTP,
				PayloadBytes:    0,
				PayloadMTUMinus: 0,
				Spec:            nil,
				Driver:          nil,
			},
			{
				Name:            phaseNameDownload,
				Bidirectional:   false,
				Reverse:         true,
				Port:            pfPortTCPHTTPS,
				PayloadBytes:    0,
				PayloadMTUMinus: 0,
				Spec:            nil,
				Driver:          nil,
			},
			{
				Name:            phaseNameBidirectional,
				Bidirectional:   true,
				Reverse:         false,
				Port:            pfPortTCPSSH,
				PayloadBytes:    0,
				PayloadMTUMinus: 0,
				Spec:            nil,
				Driver:          nil,
			},
		},
	}
}

func pfBGPVXLANLBPorts() []runner.HostPort {
	ports := multiISPPorts()
	for idx := range ports {
		if ports[idx].Namespace == probeNamespace && ports[idx].Link == linkProbeNIC {
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(pfVXLANHostA+"/32"),
				netip.MustParsePrefix(pfVXLANHostB+"/32"),
				netip.MustParsePrefix(pfVXLANHostV6),
			)
		}
	}

	return append(
		ports,
		runner.HostPort{
			Namespace:  probeNamespace,
			Link:       table0VXLANLink,
			ParentLink: linkProbeNIC,
			VLANID:     0,
			Tunnel: &runner.HostTunnel{
				Type:   tunnelTypeVXLAN,
				VNI:    table0VXLANVNI,
				Local:  netip.MustParseAddr("10.0.0.2"),
				Remote: netip.MustParseAddr("10.0.0.1"),
				Port:   table0VXLANPort,
			},
			MAC: pfVXLANPeerMAC,
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.250.0.2/24"),
			},
			LoopbackAddrs: nil,
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("198.51.100.0/24"),
					Via: netip.MustParseAddr("10.250.0.1"),
				},
				{
					Dst: netip.MustParsePrefix("198.51.102.0/24"),
					Via: netip.MustParseAddr("10.250.0.1"),
				},
				{
					Dst: netip.MustParsePrefix("198.51.103.0/24"),
					Via: netip.MustParseAddr("10.250.0.1"),
				},
			},
			Neighbors: []runner.HostNeighbor{
				{
					IP:  netip.MustParseAddr("10.250.0.1"),
					MAC: pfVXLANGatewayMAC,
				},
			},
		},
	)
}

func pfBGPVXLANUDPStreams(
	ispNS string,
	ispLabel string,
	publicV4 netip.Addr,
	remoteBasePort uint16,
) []runner.Stream {
	remoteV4 := netip.MustParseAddr(pfRemoteClient)
	mappings := pfBGPVXLANUDPMappings()
	streams := make([]runner.Stream, 0, len(mappings)*pfDirectionsPerRule)

	for idx, rule := range mappings {
		remotePort := remoteBasePort + uint16(idx)
		internalIP := netip.MustParseAddr(rule.internalIP)
		inName := fmt.Sprintf("pfvxlan-%s-%s-in", ispLabel, rule.name)

		inStream := udpStream(
			inName,
			ispNS,
			probeNamespace,
			netip.AddrPortFrom(remoteV4, remotePort),
			netip.AddrPortFrom(publicV4, rule.extPort),
			netip.AddrPortFrom(remoteV4, remotePort),
			netip.AddrPortFrom(internalIP, rule.intPort),
			"",
		)
		inStream.PayloadMTUMinus = pfVXLANPayloadMTUMinus

		replyStream := udpStream(
			fmt.Sprintf("pfvxlan-%s-%s-reply", ispLabel, rule.name),
			probeNamespace,
			ispNS,
			netip.AddrPortFrom(internalIP, rule.intPort),
			netip.AddrPortFrom(remoteV4, remotePort),
			netip.AddrPortFrom(publicV4, rule.extPort),
			netip.AddrPortFrom(remoteV4, remotePort),
			inName,
		)
		replyStream.PayloadMTUMinus = pfVXLANPayloadMTUMinus

		streams = append(streams, inStream, replyStream)
	}

	return streams
}

func newPFBGPVXLANLBAction(
	timing pfBGPVXLANTiming,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var pass uint16

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := pass
		pass++
		srcOffset := passIdx * pfVXLANPassSrcStride

		if err := waitBGPPFFlows(ctx, gatewayClient, timing); err != nil {
			return err
		}

		if err := verifyBGPVXLANTCPForwards(
			ctx,
			host,
			ispANamespace,
			"isp-a",
			netip.MustParseAddr(pfISPAPublicV4),
			pfVXLANTCPBaseSrcISPA+srcOffset,
		); err != nil {
			return err
		}

		if err := verifyBGPVXLANTCPForwards(
			ctx,
			host,
			ispBNamespace,
			"isp-b",
			netip.MustParseAddr(pfISPBPublicV4),
			pfVXLANTCPBaseSrcISPB+srcOffset,
		); err != nil {
			return err
		}

		ispAUDP := pfBGPVXLANUDPStreams(
			ispANamespace,
			"isp-a",
			netip.MustParseAddr(pfISPAPublicV4),
			pfVXLANUDPRemoteISPA,
		)
		if err := timing.runUDPPhase(ctx, host, ispAUDP); err != nil {
			slog.Error("isp-a BGP/VXLAN UDP port-forward check failed", "err", err)

			return fmt.Errorf("verify isp-a BGP/VXLAN UDP port forwards: %w", err)
		}

		ispBUDP := pfBGPVXLANUDPStreams(
			ispBNamespace,
			"isp-b",
			netip.MustParseAddr(pfISPBPublicV4),
			pfVXLANUDPRemoteISPB,
		)
		if err := timing.runUDPPhase(ctx, host, ispBUDP); err != nil {
			slog.Error("isp-b BGP/VXLAN UDP port-forward check failed", "err", err)

			return fmt.Errorf("verify isp-b BGP/VXLAN UDP port forwards: %w", err)
		}

		if err := verifyBGPVXLANWeightedLB(ctx, host, srcOffset); err != nil {
			return err
		}

		return verifyPortForwardProviderHealth(ctx, gatewayClient)
	}
}

func waitBGPPFFlows(
	ctx context.Context,
	gatewayClient runner.Gateway,
	timing pfBGPVXLANTiming,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timing.waitTimeout)
	defer cancel()

	pollInterval := timing.pollInterval
	if pollInterval <= 0 {
		pollInterval = pfVXLANFlowPollPeriod
	}

	wantHostA := "nat(dst=" + pfVXLANHostA
	wantHostB := "nat(dst=" + pfVXLANHostB

	for {
		flows, err := gatewayClient.DumpFlows(waitCtx, ovsBridgeNameMWAN)
		if err == nil &&
			strings.Contains(flows, wantHostA) &&
			strings.Contains(flows, wantHostB) {
			break
		}

		if waitErr := timing.wait(waitCtx, pollInterval); waitErr != nil {
			slog.Error(
				"timed out waiting for BGP-expanded port-forward rules",
				"dump_err",
				err,
				"err",
				errPFBGPVXLANFlowsTimeout,
			)

			return fmt.Errorf("%w: %w", errPFBGPVXLANFlowsTimeout, waitErr)
		}
	}

	slog.Info("verified BGP for-each-route port-forward DNAT rules installed on br-mwan")

	return nil
}

func verifyBGPVXLANTCPForwards(
	ctx context.Context,
	host runner.Host,
	ispNS string,
	ispLabel string,
	publicV4 netip.Addr,
	baseSrcPort uint16,
) error {
	return verifyISPPortForwardTCPMappings(
		ctx,
		host,
		ispNS,
		"pfvxlan-"+ispLabel,
		publicV4,
		baseSrcPort,
		pfBGPVXLANTCPMappings(),
	)
}

func verifyBGPVXLANWeightedLB(
	ctx context.Context,
	host runner.Host,
	srcOffset uint16,
) error {
	spec := runner.WeightedLBSpec{
		SendNS:         probeNamespace,
		SrcIP:          netip.MustParseAddr(pfVXLANHostA),
		DstIP:          netip.MustParseAddr(pfRemoteClient),
		BaseSrcPort:    pfVXLANLBBaseSrcPort + srcOffset,
		BaseDstPort:    pfVXLANLBBaseDstPort + srcOffset,
		FlowCount:      pfVXLANLBFlowCount,
		PacketsPerFlow: pfVXLANLBPacketsFlow,
		RatePPSPerFlow: pfVXLANLBRatePPSFlow,
		PayloadBytes:   pfVXLANLBPayloadBytes,
		SendTTL:        defaultSendTTL,
		ExpectedTTL:    routedExpectTTL,
		SendReply:      true,
		Targets: []runner.WeightedLBTarget{
			{
				Namespace:     ispANamespace,
				ExpectedSrcIP: netip.MustParseAddr(pfISPAPublicV4),
			},
			{
				Namespace:     ispBNamespace,
				ExpectedSrcIP: netip.MustParseAddr(pfISPBPublicV4),
			},
		},
	}

	report, err := host.RunWeightedLB(ctx, spec)
	if err != nil {
		slog.Error("BGP/VXLAN select load-balancing check failed", "err", err)

		return fmt.Errorf("BGP/VXLAN select load-balancing check: %w", err)
	}

	if err := ValidateWeightedLBReport(report); err != nil {
		return err
	}

	slog.Info(
		"verified OpenFlow select load balancing through VXLAN and VLANs",
		"total_sent",
		report.TotalSent,
		"total_received",
		report.TotalReceived,
		"replies",
		report.RepliesReceived,
	)

	return nil
}
