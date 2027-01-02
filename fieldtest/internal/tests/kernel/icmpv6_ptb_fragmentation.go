package kernel

// ICMPv6 Packet Too Big and IP fragmentation
// scenario (MWAN-854) verifies Linux kernel NPTv6
// ICMPv6 error translation and fragmented IPv4 and
// IPv6 UDP forwarding at MTU 1500 and 1600.
//
// Example:
//
//	Running kernel-icmpv6-ptb-and-fragmentation
//	verifies outbound and inbound ICMPv6 Type 2
//	translation plus 2,400-byte fragmented UDP.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	icmpv6PTBFragID       = "kernel-icmpv6-ptb-and-fragmentation"
	icmpv6PTBFragBasePort = 6360
	icmpv6ReportedMTU     = 1280
	icmpv6ProbeInnerV6    = "fd00:10::3"
	icmpv6ProbeISPV6      = "2001:db8:20::3"
	icmpv6ProbeTimeout    = 5 * time.Second
	fragPayloadBytes      = 2400
	fragDatagramCount     = 10
	fragVerifyTimeout     = 5 * time.Second

	portICMPFragProbeV4   = 51941
	portICMPFragISPV4     = 52941
	portICMPFragProbeV6   = 51942
	portICMPFragISPV6     = 52942
	portICMPFragProbeV6In = 51943
	portICMPFragISPV6In   = 52943
	portICMPOutInnerSrc   = 52951
	portICMPOutInnerDst   = 51951
	portICMPInInnerSrc    = 51952
	portICMPInInnerDst    = 52952
	portFragV4OutSrc      = 51961
	portFragV4OutDst      = 52961
	portFragV6OutSrc      = 51962
	portFragV6OutDst      = 52962
	portFragV6InSrc       = 52963
	portFragV6InDst       = 51963
)

// ICMPv6PTBAndFragmentation returns the
// kernel-icmpv6-ptb-and-fragmentation scenario
// definition (MWAN-854).
//
// Callstack: cli > tests > [kernel-icmp-frag]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - icmpv6PTBFragPorts (icmpv6_ptb_fragmentation.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Sends outbound and inbound ICMPv6 Packet Too
//     Big (Type 2) probes and verifies outer and
//     quoted NPTv6 address translation.
//  2. Sends 2,400-byte fragmented UDP datagrams
//     for IPv4 outbound, IPv6 outbound, and IPv6
//     inbound and verifies clean reassembly.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-icmpv6-ptb-and-fragmentation and checks
//	ICMPv6 PTB translation and IP fragmentation.
func ICMPv6PTBAndFragmentation() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          icmpv6PTBFragID,
		summary:     "Verify Linux kernel NPTv6 ICMPv6 PTB translation and fragmented IPv4/IPv6 UDP forwarding",
		networkJSON: singleISPNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       icmpv6PTBFragPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(ispAV4NATAddr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portICMPFragProbeV4,
			portISPV4:     portICMPFragISPV4,
			portProbeV6:   portICMPFragProbeV6,
			portISPV6:     portICMPFragISPV6,
			portProbeV6In: portICMPFragProbeV6In,
			portISPV6In:   portICMPFragISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			icmpv6PTBFragBasePort,
		),
		action:              icmpv6PTBFragAction,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func icmpv6PTBFragPorts() []runner.HostPort {
	ports := singleISPPorts()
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

func icmpv6PTBFragAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	if err := verifyKernelICMPv6PTB(ctx, host); err != nil {
		return err
	}

	return verifyKernelFragmentedUDP(ctx, host)
}

func verifyKernelICMPv6PTB(ctx context.Context, host runner.Host) error {
	innerV6 := netip.MustParseAddr(icmpv6ProbeInnerV6)
	translatedV6 := translateNPTv648(
		innerV6,
		netip.MustParseAddr(innerV6Prefix48),
		netip.MustParseAddr(ispAV6Prefix48),
	)
	ispV6 := netip.MustParseAddr(icmpv6ProbeISPV6)

	outbound := runner.ICMPv6ErrorSpec{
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
	if err := host.SendAndVerifyICMPv6Error(ctx, outbound); err != nil {
		slog.Error("kernel outbound ICMPv6 PTB failed", "err", err)

		return fmt.Errorf("kernel outbound ICMPv6 PTB: %w", err)
	}

	inbound := runner.ICMPv6ErrorSpec{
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
	if err := host.SendAndVerifyICMPv6Error(ctx, inbound); err != nil {
		slog.Error("kernel inbound ICMPv6 PTB failed", "err", err)

		return fmt.Errorf("kernel inbound ICMPv6 PTB: %w", err)
	}

	return nil
}

func verifyKernelFragmentedUDP(ctx context.Context, host runner.Host) error {
	probeV4 := netip.MustParseAddr(probeV4Addr)
	translatedV4 := netip.MustParseAddr(ispAV4NATAddr)
	ispV4 := netip.MustParseAddr(ispAV4Target)
	innerV6 := netip.MustParseAddr(probeV6Addr)
	translatedV6 := translateNPTv648(
		innerV6,
		netip.MustParseAddr(innerV6Prefix48),
		netip.MustParseAddr(ispAV6Prefix48),
	)
	ispV6 := netip.MustParseAddr(ispAV6Target)

	probes := []struct {
		label string
		spec  runner.FragmentedUDPSpec
	}{
		{
			label: "ipv4-outbound",
			spec: runner.FragmentedUDPSpec{
				SendNS:       probeNamespace,
				RecvNS:       ispNamespace,
				Src:          netip.AddrPortFrom(probeV4, portFragV4OutSrc),
				Dst:          netip.AddrPortFrom(ispV4, portFragV4OutDst),
				ExpectedSrc:  netip.AddrPortFrom(translatedV4, 0),
				ExpectedDst:  netip.AddrPortFrom(ispV4, portFragV4OutDst),
				PayloadBytes: fragPayloadBytes,
				Count:        fragDatagramCount,
				Timeout:      fragVerifyTimeout,
			},
		},
		{
			label: "ipv6-outbound",
			spec: runner.FragmentedUDPSpec{
				SendNS:       probeNamespace,
				RecvNS:       ispNamespace,
				Src:          netip.AddrPortFrom(innerV6, portFragV6OutSrc),
				Dst:          netip.AddrPortFrom(ispV6, portFragV6OutDst),
				ExpectedSrc:  netip.AddrPortFrom(translatedV6, portFragV6OutSrc),
				ExpectedDst:  netip.AddrPortFrom(ispV6, portFragV6OutDst),
				PayloadBytes: fragPayloadBytes,
				Count:        fragDatagramCount,
				Timeout:      fragVerifyTimeout,
			},
		},
		{
			label: "ipv6-inbound",
			spec: runner.FragmentedUDPSpec{
				SendNS:       ispNamespace,
				RecvNS:       probeNamespace,
				Src:          netip.AddrPortFrom(ispV6, portFragV6InSrc),
				Dst:          netip.AddrPortFrom(translatedV6, portFragV6InDst),
				ExpectedSrc:  netip.AddrPortFrom(ispV6, portFragV6InSrc),
				ExpectedDst:  netip.AddrPortFrom(innerV6, portFragV6InDst),
				PayloadBytes: fragPayloadBytes,
				Count:        fragDatagramCount,
				Timeout:      fragVerifyTimeout,
			},
		},
	}

	for _, probe := range probes {
		if err := host.SendAndVerifyFragmentedUDP(ctx, probe.spec); err != nil {
			slog.Error("kernel fragmented UDP failed", "label", probe.label, "err", err)

			return fmt.Errorf("kernel fragmented UDP %s: %w", probe.label, err)
		}
	}

	return nil
}
