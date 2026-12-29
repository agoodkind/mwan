package ovs

// Multi-ISP IPv4 port-forwarding scenario (MWAN-878) verifies O(10) external
// TCP and UDP port forwards from all public IPv4 interfaces (isp-a and isp-b)
// to specific internal IPv4 hosts (10.0.0.2 and 10.0.0.3), including both
// same-port forwarding and port remapping (TCP 9002 -> 9102, UDP 4500 -> 4501),
// return-path pinning on the non-default ISP, >= 90% OVS-DOCA hardware offload
// at MTU 1500 and MTU 1600, and zero ARP, ICMP, or health-probe hijacking.
//
// Example:
//
//	Running multi-isp-port-forwarding verifies 5 TCP ports and 5 UDP ports on
//	both isp-a (203.0.113.10) and isp-b (198.51.101.10) across 10.0.0.2 and
//	10.0.0.3, confirms both ISPs stay healthy, and verifies >= 90% chip offload
//	with zero packet loss and zero BGP route withdrawal.

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/multi_isp_port_forwarding_network.json
var multiISPPortForwardingNetworkJSON []byte

const (
	multiISPPortForwardingID = "multi-isp-port-forwarding"

	pfDialTimeout        = 3 * time.Second
	pfEchoTimeout        = 2 * time.Second
	pfTCPConnsPerPort    = 2
	pfTCPBaseSrcISPAPort = 52000
	pfTCPBaseSrcISPBPort = 52100
	pfUDPRemoteBaseISPA  = 52200
	pfUDPRemoteBaseISPB  = 52300
	pfPassSrcStride      = 300
	pfDefOutProbePort    = 52500
	pfDefOutRemotePort   = 52501
	pfDirectionsPerRule  = 2

	pfPortTCPHTTP     = 8080
	pfPortTCPHTTPS    = 8443
	pfPortTCPSSH      = 2222
	pfPortTCPApp      = 9001
	pfPortTCPRemapExt = 9002
	pfPortTCPRemapInt = 9102
	pfPortUDPNTP      = 123
	pfPortUDPWGA      = 51820
	pfPortUDPWGB      = 51821
	pfPortUDPMDNS     = 5353
	pfPortUDPNATTExt  = 4500
	pfPortUDPNATTInt  = 4501

	pfInternalHostA = "10.0.0.2"
	pfInternalHostB = "10.0.0.3"
	pfRemoteClient  = "198.51.103.2"
	pfISPAPublicV4  = "203.0.113.10"
	pfISPBPublicV4  = "198.51.101.10"
)

var (
	errPortForwardTCPFailed  = errors.New("inbound port-forward TCP echo failed")
	errPortForwardHealthLost = errors.New("ISP health check failed under port-forward rules")
)

type portForwardMapping struct {
	name       string
	extPort    uint16
	internalIP string
	intPort    uint16
}

func portForwardTCPMappings() []portForwardMapping {
	return []portForwardMapping{
		{
			name:       "tcp-8080",
			extPort:    pfPortTCPHTTP,
			internalIP: pfInternalHostA,
			intPort:    pfPortTCPHTTP,
		},
		{
			name:       "tcp-8443",
			extPort:    pfPortTCPHTTPS,
			internalIP: pfInternalHostA,
			intPort:    pfPortTCPHTTPS,
		},
		{
			name:       "tcp-2222",
			extPort:    pfPortTCPSSH,
			internalIP: pfInternalHostA,
			intPort:    pfPortTCPSSH,
		},
		{
			name:       "tcp-9001",
			extPort:    pfPortTCPApp,
			internalIP: pfInternalHostB,
			intPort:    pfPortTCPApp,
		},
		{
			name:       "tcp-9002-to-9102",
			extPort:    pfPortTCPRemapExt,
			internalIP: pfInternalHostB,
			intPort:    pfPortTCPRemapInt,
		},
	}
}

func portForwardUDPMappings() []portForwardMapping {
	return []portForwardMapping{
		{
			name:       "udp-123",
			extPort:    pfPortUDPNTP,
			internalIP: pfInternalHostB,
			intPort:    pfPortUDPNTP,
		},
		{
			name:       "udp-51820",
			extPort:    pfPortUDPWGA,
			internalIP: pfInternalHostA,
			intPort:    pfPortUDPWGA,
		},
		{
			name:       "udp-51821",
			extPort:    pfPortUDPWGB,
			internalIP: pfInternalHostA,
			intPort:    pfPortUDPWGB,
		},
		{
			name:       "udp-5353",
			extPort:    pfPortUDPMDNS,
			internalIP: pfInternalHostB,
			intPort:    pfPortUDPMDNS,
		},
		{
			name:       "udp-4500-to-4501",
			extPort:    pfPortUDPNATTExt,
			internalIP: pfInternalHostA,
			intPort:    pfPortUDPNATTInt,
		},
	}
}

// MultiISPPortForwarding returns the
// multi-isp-port-forwarding P0 scenario
// definition (MWAN-878).
//
// Callstack: cli > tests > [multi-isp-port-forwarding]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newMultiISPPortForwarding (port_forwarding.go)
//   - verifyMultiISPPhaseStreams (multi_isp.go)
//
// What it does:
//  1. Installs 20 inbound IPv4 port-forward rules
//     (5 TCP + 5 UDP on isp-a and isp-b) targeting
//     10.0.0.2 and 10.0.0.3 with ct_mark return
//     pinning while keeping ARP and ICMP at higher
//     priority.
//  2. Verifies all 10 TCP port-forward paths and
//     all 5 isp-a UDP port-forward paths in Action,
//     and confirms both ISPs remain healthy.
//  3. Runs all 5 isp-b UDP port-forward paths plus
//     a default isp-a outbound stream in steady
//     state verifying zero loss, >= 90% OVS-DOCA
//     offload, and zero BGP route withdrawal at
//     MTU 1500 and MTU 1600.
//
// Example:
//
//	The returned Test has ID
//	"multi-isp-port-forwarding" and verifies O(10)
//	TCP and UDP port forwards across both ISPs at
//	MTU 1500 and MTU 1600.
func MultiISPPortForwarding() runner.Test {
	return newMultiISPPortForwarding(verifyMultiISPPhaseStreams)
}

func newMultiISPPortForwarding(
	runUDPPhase func(ctx context.Context, host runner.Host, streams []runner.Stream) error,
) runner.Test {
	return runner.Test{
		ID: multiISPPortForwardingID,
		Summary: "Verify O(10) TCP and UDP port forwards across isp-a and isp-b with " +
			"return-path pinning, hardware offload, and zero ARP/ICMP hijacking",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: multiISPPortForwardingNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        portForwardingPorts(),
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
		MTUs:                     []int{mtuStandard, mtuJumbo},
		Streams:                  portForwardingSteadyStreams(),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   newPortForwardingAction(runUDPPhase),
		ActionBeforeTraffic:      true,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func portForwardingPorts() []runner.HostPort {
	ports := multiISPPorts()
	for idx := range ports {
		if ports[idx].Namespace == probeNamespace && ports[idx].Link == linkProbeNIC {
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(pfInternalHostB+"/32"),
			)
		}
	}

	return ports
}

func portForwardUDPStreams(
	ispNS string,
	ispLabel string,
	publicV4 netip.Addr,
	remoteBasePort uint16,
) []runner.Stream {
	remoteV4 := netip.MustParseAddr(pfRemoteClient)
	mappings := portForwardUDPMappings()
	streams := make([]runner.Stream, 0, len(mappings)*pfDirectionsPerRule)

	for idx, rule := range mappings {
		remotePort := remoteBasePort + uint16(idx)
		internalIP := netip.MustParseAddr(rule.internalIP)
		inName := fmt.Sprintf("pf-%s-%s-in", ispLabel, rule.name)

		streams = append(
			streams,
			udpStream(
				inName,
				ispNS,
				probeNamespace,
				netip.AddrPortFrom(remoteV4, remotePort),
				netip.AddrPortFrom(publicV4, rule.extPort),
				netip.AddrPortFrom(remoteV4, remotePort),
				netip.AddrPortFrom(internalIP, rule.intPort),
				"",
			),
			udpStream(
				fmt.Sprintf("pf-%s-%s-reply", ispLabel, rule.name),
				probeNamespace,
				ispNS,
				netip.AddrPortFrom(internalIP, rule.intPort),
				netip.AddrPortFrom(remoteV4, remotePort),
				netip.AddrPortFrom(publicV4, rule.extPort),
				netip.AddrPortFrom(remoteV4, remotePort),
				inName,
			),
		)
	}

	return streams
}

func portForwardingSteadyStreams() []runner.Stream {
	probeV4 := netip.MustParseAddr(pfInternalHostA)
	remoteV4 := netip.MustParseAddr(pfRemoteClient)
	ispAPub := netip.MustParseAddr(pfISPAPublicV4)
	ispBPub := netip.MustParseAddr(pfISPBPublicV4)

	streams := portForwardUDPStreams(ispBNamespace, "isp-b", ispBPub, pfUDPRemoteBaseISPB)
	defOutName := "pf-default-isp-a-out"

	return append(
		streams,
		udpStream(
			defOutName,
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(probeV4, pfDefOutProbePort),
			netip.AddrPortFrom(remoteV4, pfDefOutRemotePort),
			netip.AddrPortFrom(ispAPub, 0),
			netip.AddrPortFrom(remoteV4, pfDefOutRemotePort),
			"",
		),
		udpStream(
			"pf-default-isp-a-reply",
			ispANamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV4, pfDefOutRemotePort),
			netip.AddrPortFrom(ispAPub, 0),
			netip.AddrPortFrom(remoteV4, pfDefOutRemotePort),
			netip.AddrPortFrom(probeV4, pfDefOutProbePort),
			defOutName,
		),
	)
}

func newPortForwardingAction(
	runUDPPhase func(ctx context.Context, host runner.Host, streams []runner.Stream) error,
) func(ctx context.Context, host runner.Host, gw runner.Gateway) error {
	var pass uint16

	return func(
		ctx context.Context,
		host runner.Host,
		gatewayClient runner.Gateway,
	) error {
		passIdx := pass
		pass++
		srcOffset := passIdx * pfPassSrcStride

		if err := verifyISPPortForwardTCP(
			ctx,
			host,
			ispANamespace,
			"isp-a",
			netip.MustParseAddr(pfISPAPublicV4),
			pfTCPBaseSrcISPAPort+srcOffset,
		); err != nil {
			return err
		}

		if err := verifyISPPortForwardTCP(
			ctx,
			host,
			ispBNamespace,
			"isp-b",
			netip.MustParseAddr(pfISPBPublicV4),
			pfTCPBaseSrcISPBPort+srcOffset,
		); err != nil {
			return err
		}

		ispAUDPStreams := portForwardUDPStreams(
			ispANamespace,
			"isp-a",
			netip.MustParseAddr(pfISPAPublicV4),
			pfUDPRemoteBaseISPA,
		)
		if err := runUDPPhase(ctx, host, ispAUDPStreams); err != nil {
			slog.Error("isp-a UDP port-forward verification failed", "err", err)

			return fmt.Errorf("verify isp-a UDP port forwards: %w", err)
		}

		return verifyPortForwardProviderHealth(ctx, gatewayClient)
	}
}

func verifyISPPortForwardTCP(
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
		"pf-"+ispLabel,
		publicV4,
		baseSrcPort,
		portForwardTCPMappings(),
	)
}

func verifyISPPortForwardTCPMappings(
	ctx context.Context,
	host runner.Host,
	ispNS string,
	labelPrefix string,
	publicV4 netip.Addr,
	baseSrcPort uint16,
	mappings []portForwardMapping,
) error {
	remoteV4 := netip.MustParseAddr(pfRemoteClient)

	for idx, rule := range mappings {
		label := fmt.Sprintf("%s-%s", labelPrefix, rule.name)
		handle, err := host.OpenActiveTCP(
			ctx,
			runner.ActiveTCPSpec{
				SendNS:      ispNS,
				RecvNS:      probeNamespace,
				SrcIP:       remoteV4,
				Dst:         netip.AddrPortFrom(publicV4, rule.extPort),
				ListenAddr:  netip.AddrPortFrom(netip.MustParseAddr(rule.internalIP), rule.intPort),
				BaseSrcPort: baseSrcPort + uint16(idx)*pfTCPConnsPerPort,
				Connections: pfTCPConnsPerPort,
				DialTimeout: pfDialTimeout,
				IOTimeout:   pfEchoTimeout,
			},
		)
		if err != nil {
			slog.Error("inbound port-forward TCP open failed", "label", label, "err", err)

			return fmt.Errorf("%w (%s): %w", errPortForwardTCPFailed, label, err)
		}

		echoErr := verifyHandleEcho(ctx, label, handle, remoteV4)
		_ = handle.Close()
		if echoErr != nil {
			slog.Error("inbound port-forward TCP echo failed", "label", label, "err", echoErr)

			return fmt.Errorf("%w (%s): %w", errPortForwardTCPFailed, label, echoErr)
		}
	}

	slog.Info(
		"verified inbound TCP port forwards with return-path pinning",
		"label_prefix",
		labelPrefix,
		"ports",
		len(mappings),
	)

	return nil
}

func verifyPortForwardProviderHealth(
	ctx context.Context,
	gatewayClient runner.Gateway,
) error {
	statuses, err := gatewayClient.ProviderStatuses(ctx)
	if err != nil {
		slog.Error("read provider health statuses failed", "err", err)

		return fmt.Errorf("read provider health statuses: %w", err)
	}

	if !bothISPsHealthy(statuses) {
		slog.Error(
			"ISP health probe hijacked or unhealthy under port-forward rules",
			"statuses",
			statuses,
			"err",
			errPortForwardHealthLost,
		)

		return fmt.Errorf("%w: %+v", errPortForwardHealthLost, statuses)
	}

	slog.Info("verified both ISPs remain healthy with port-forward rules installed")

	return nil
}

func bothISPsHealthy(statuses []runner.ProviderStatus) bool {
	var seenA, seenB bool

	for _, status := range statuses {
		switch status.Name {
		case ispANamespace:
			seenA = status.LinkUp && status.IPv4Healthy && status.IPv6Healthy
		case ispBNamespace:
			seenB = status.LinkUp && status.IPv4Healthy && status.IPv6Healthy
		}
	}

	return seenA && seenB
}
