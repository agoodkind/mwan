package ovs

// IP fragmentation scenario (MWAN-713) verifies that fragmented IPv4 NAT44
// outbound datagrams and fragmented IPv6 NPTv6 outbound and inbound datagrams
// traverse OVS-DOCA and reassemble cleanly without disrupting ordinary
// offloaded dual-stack UDP streams.
//
// Example:
//
//	Running ip-fragmentation sends 2,400-byte UDP datagrams with DF cleared
//	across MTU 1500 and 1600 links for IPv4 outbound, IPv6 outbound, and IPv6
//	inbound while dual-stack streams stay >= 90% offloaded.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	ipFragmentationID = "ip-fragmentation"
	portFragProbeV4   = 41601
	portFragISPV4     = 42601
	portFragProbeV6   = 41602
	portFragISPV6     = 42602
	portFragProbeV6In = 41603
	portFragISPV6In   = 42603
	portFragV4OutSrc  = 41611
	portFragV4OutDst  = 42611
	portFragV6OutSrc  = 41612
	portFragV6OutDst  = 42612
	portFragV6InSrc   = 42613
	portFragV6InDst   = 41613
	fragPayloadBytes  = 2400
	fragDatagramCount = 10
	fragVerifyTimeout = 5 * time.Second
)

// IPFragmentation returns the ip-fragmentation
// scenario definition (MWAN-713).
//
// Callstack: cli > tests > [ip-fragmentation]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//
// What it does:
//  1. Reuses the single-ISP OVS-DOCA NAT44 and
//     NPTv6 configuration.
//  2. Runs dual-stack UDP streams with hardware
//     offload checks while sending 2,400-byte
//     fragmented UDP datagrams for IPv4
//     outbound, IPv6 outbound, and IPv6 inbound.
//
// Example:
//
//	The returned Test has ID "ip-fragmentation"
//	and checks reassembled delivery at MTU 1500
//	and 1600.
func IPFragmentation() runner.Test {
	return newDualStackTest(dualStackTestSpec{
		id:          ipFragmentationID,
		summary:     "Verify fragmented IPv4 NAT44 and IPv6 NPTv6 UDP datagrams reassemble cleanly with offload",
		networkJSON: speedNetworkJSON,
		configTOML:  speedConfigTOML,
		birdConf:    speedBIRDConf,
		ports:       speedGatewayPorts(),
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
			portProbeV4:   portFragProbeV4,
			portISPV4:     portFragISPV4,
			portProbeV6:   portFragProbeV6,
			portISPV6:     portFragISPV6,
			portProbeV6In: portFragProbeV6In,
			portISPV6In:   portFragISPV6In,
		},
		action: fragmentationAction,
	})
}

func fragmentationAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	probeV4 := netip.MustParseAddr("10.0.0.2")
	translatedV4 := netip.MustParseAddr("203.0.113.10")
	ispV4 := netip.MustParseAddr("198.51.100.2")
	innerV6 := netip.MustParseAddr("fd00:10::2")
	translatedV6 := translateNPTv648(
		innerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:10::"),
	)
	ispV6 := netip.MustParseAddr("2001:db8:20::2")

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
			slog.Error("fragmented UDP probe failed", "label", probe.label, "err", err)

			return fmt.Errorf("fragmented UDP %s: %w", probe.label, err)
		}
	}

	return nil
}
