package ovs

// ICMPv6 error offload scenario (MWAN-713) verifies that NPTv6 ICMPv6 Packet
// Too Big errors translate both outer and quoted IPv6 addresses through the
// OVS packet-trap eBPF handler while ordinary dual-stack UDP streams remain
// offloaded on the BlueField-2 chip, including during a 2,000 pps trap flood.
//
// Example:
//
//	Running icmpv6-error-offload verifies outbound (probe -> isp) and inbound
//	(isp -> probe) ICMPv6 Type 2 translation and runs a 2s 2,000 pps flood
//	against the 1,000 pps trap meter with zero ordinary-stream packet loss.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/icmpv6_errors_network.json
var icmpv6ErrorsNetworkJSON []byte

//go:embed configs/icmpv6_errors_config.toml
var icmpv6ErrorsConfigTOML []byte

//go:embed configs/icmpv6_errors_bird.conf
var icmpv6ErrorsBIRDConf []byte

const (
	icmpv6ErrorOffloadID = "icmpv6-error-offload"
	portICMPProbeV4      = 41501
	portICMPISPV4        = 42501
	portICMPProbeV6      = 41502
	portICMPISPV6        = 42502
	portICMPProbeV6In    = 41503
	portICMPISPV6In      = 42503
	portICMPOutInnerSrc  = 42511
	portICMPOutInnerDst  = 41511
	portICMPInInnerSrc   = 41512
	portICMPInInnerDst   = 42512
	icmpv6ReportedMTU    = 1280
	icmpv6ProbeInnerV6   = "fd00:10::3"
	icmpv6ProbeISPV6     = "2001:db8:20::3"
	icmpv6ProbeTimeout   = 5 * time.Second
	icmpv6FloodPPS       = 2000
	icmpv6FloodDuration  = 2 * time.Second
)

// ICMPv6ErrorOffload returns the
// icmpv6-error-offload scenario definition
// (MWAN-713).
//
// Callstack: cli > tests > [icmpv6-error-offload]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//
// What it does:
//  1. Installs an OVS-DOCA config with NPTv6
//     and packet-trap (rate-limit-pps 1000) on
//     connection isp.
//  2. Runs dual-stack UDP streams with hardware
//     offload checks while probing outbound and
//     inbound ICMPv6 Packet Too Big translation
//     and a 2s 2,000 pps ICMPv6 error flood.
//
// Example:
//
//	The returned Test has ID
//	"icmpv6-error-offload" and checks >= 90%
//	chip offload with zero lost ordinary packets.
func ICMPv6ErrorOffload() runner.Test {
	return newDualStackTest(dualStackTestSpec{
		id:          icmpv6ErrorOffloadID,
		summary:     "Verify NPTv6 ICMPv6 Packet Too Big translation via OVS packet-trap and meter resilience under flood",
		networkJSON: icmpv6ErrorsNetworkJSON,
		configTOML:  icmpv6ErrorsConfigTOML,
		birdConf:    icmpv6ErrorsBIRDConf,
		ports:       icmpv6ErrorsPorts(),
		streams: dualStackSpec{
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
			portProbeV4:   portICMPProbeV4,
			portISPV4:     portICMPISPV4,
			portProbeV6:   portICMPProbeV6,
			portISPV6:     portICMPISPV6,
			portProbeV6In: portICMPProbeV6In,
			portISPV6In:   portICMPISPV6In,
		},
		action: icmpv6ErrorsAction,
	})
}

func icmpv6ErrorsPorts() []runner.HostPort {
	ports := speedGatewayPorts()
	for idx := range ports {
		switch ports[idx].Namespace {
		case probeNamespace:
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(icmpv6ProbeInnerV6+"/128"),
			)
		case ispNamespace:
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(icmpv6ProbeISPV6+"/128"),
			)
		}
	}

	return ports
}

func icmpv6ErrorsAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	innerV6 := netip.MustParseAddr(icmpv6ProbeInnerV6)
	translatedV6 := translateNPTv648(
		innerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:10::"),
	)
	ispV6 := netip.MustParseAddr(icmpv6ProbeISPV6)

	outboundSpec := runner.ICMPv6ErrorSpec{
		SendNS:             probeNamespace,
		RecvNS:             ispNamespace,
		SrcIP:              innerV6,
		DstIP:              ispV6,
		ExpectedSrcIP:      translatedV6,
		ExpectedDstIP:      ispV6,
		InnerSrcIP:         ispV6,
		InnerDstIP:         innerV6,
		ExpectedInnerSrcIP: ispV6,
		ExpectedInnerDstIP: translatedV6,
		InnerSrcPort:       portICMPOutInnerSrc,
		InnerDstPort:       portICMPOutInnerDst,
		ReportedMTU:        icmpv6ReportedMTU,
		Timeout:            icmpv6ProbeTimeout,
	}
	if err := host.SendAndVerifyICMPv6Error(ctx, outboundSpec); err != nil {
		slog.Error("outbound ICMPv6 PTB translation failed", "err", err)

		return fmt.Errorf("outbound ICMPv6 PTB translation: %w", err)
	}

	inboundSpec := runner.ICMPv6ErrorSpec{
		SendNS:             ispNamespace,
		RecvNS:             probeNamespace,
		SrcIP:              ispV6,
		DstIP:              translatedV6,
		ExpectedSrcIP:      ispV6,
		ExpectedDstIP:      innerV6,
		InnerSrcIP:         translatedV6,
		InnerDstIP:         ispV6,
		ExpectedInnerSrcIP: innerV6,
		ExpectedInnerDstIP: ispV6,
		InnerSrcPort:       portICMPInInnerSrc,
		InnerDstPort:       portICMPInInnerDst,
		ReportedMTU:        icmpv6ReportedMTU,
		Timeout:            icmpv6ProbeTimeout,
	}
	if err := host.SendAndVerifyICMPv6Error(ctx, inboundSpec); err != nil {
		slog.Error("inbound ICMPv6 PTB translation failed", "err", err)

		return fmt.Errorf("inbound ICMPv6 PTB translation: %w", err)
	}

	if err := host.SendICMPv6ErrorFlood(
		ctx,
		inboundSpec,
		icmpv6FloodPPS,
		icmpv6FloodDuration,
	); err != nil {
		slog.Error("ICMPv6 error flood failed", "err", err)

		return fmt.Errorf("ICMPv6 error flood: %w", err)
	}

	return nil
}
