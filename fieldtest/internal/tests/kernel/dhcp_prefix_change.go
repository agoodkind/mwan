package kernel

// DHCPv4 lease and DHCPv6-PD prefix change
// scenario (MWAN-853) acquires leases, flushes
// conntrack on IPv4 change, and updates Linux
// NPTv6 rules on IPv6 prefix change.
//
// Example:
//
//	Running kernel-dhcpv4-dhcpv6-prefix-change
//	rotates 203.0.113.10 to 203.0.113.20 and
//	2001:db8:10::/48 to 2001:db8:11::/48 live.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/dhcp_prefix_change_network.json
var dhcpPrefixChangeNetworkJSON []byte

const (
	dhcpPrefixChangeID       = "kernel-dhcpv4-dhcpv6-prefix-change"
	dhcpPrefixChangeBasePort = 6340

	dhcpV4LeaseDuration = 12 * time.Second
	dhcpV4PrefixLen     = 24
	dhcpV6T1            = 6 * time.Second
	dhcpV6T2            = 10 * time.Second
	dhcpV6PrefLT        = 16 * time.Second
	dhcpV6ValidLT       = 20 * time.Second
	dhcpWaitTimeout     = 45 * time.Second
	dhcpSettleDelay     = 2 * time.Second

	dhcpInitialV4Addr  = "203.0.113.10"
	dhcpRotatedV4Addr  = "203.0.113.20"
	dhcpInitialV6Pfx   = "2001:db8:10::/48"
	dhcpRotatedV6Pfx   = "2001:db8:11::/48"
	dhcpActiveTCPCount = 4
	dhcpActiveTCPPort  = 24100
	dhcpActiveTCPDst   = 53100
	dhcpActiveTCPWait  = 5 * time.Second

	portDHCPP1ProbeV4   = 51921
	portDHCPP1ISPV4     = 52921
	portDHCPP1ProbeV6   = 51922
	portDHCPP1ISPV6     = 52922
	portDHCPP1ProbeV6In = 51923
	portDHCPP1ISPV6In   = 52923
	portDHCPP2ProbeV4   = 51931
	portDHCPP2ISPV4     = 52931
	portDHCPP2ProbeV6   = 51932
	portDHCPP2ISPV6     = 52932
	portDHCPP2ProbeV6In = 51933
	portDHCPP2ISPV6In   = 52933
)

func dhcpv6ServerDUID() []byte {
	return []byte{0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0xfe}
}

// DHCPv4DHCPv6PrefixChange returns the
// kernel-dhcpv4-dhcpv6-prefix-change scenario
// definition (MWAN-853).
//
// Callstack: cli > tests > [kernel-dhcp-change]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - dhcpPrefixChangePorts (dhcp_prefix_change.go)
//   - dualStackStreams (shared.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Starts DHCPv4 (203.0.113.10/24) and
//     DHCPv6-PD (2001:db8:10::/48) responders in
//     namespace isp.
//  2. Opens active TCP sessions, verifies initial
//     NAT44 and NPTv6 streams, rotates both leases
//     to 203.0.113.20 and 2001:db8:11::/48, and
//     verifies post-rotation forwarding.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-dhcpv4-dhcpv6-prefix-change and checks
//	live lease rotation on Linux kernel dataplane.
func DHCPv4DHCPv6PrefixChange() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          dhcpPrefixChangeID,
		summary:     "Acquire DHCPv4/DHCPv6-PD leases, flush conntrack on IPv4 change, and update Linux NPTv6 rules",
		networkJSON: dhcpPrefixChangeNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       dhcpPrefixChangePorts(),
		dhcpv4: &runner.DHCPv4ServerSpec{
			Namespace:     ispNamespace,
			Link:          linkISPNIC,
			ServerIP:      netip.MustParseAddr("203.0.113.1"),
			ClientIP:      netip.MustParseAddr(dhcpInitialV4Addr),
			PrefixLen:     dhcpV4PrefixLen,
			RouterIP:      netip.MustParseAddr("203.0.113.1"),
			LeaseDuration: dhcpV4LeaseDuration,
			InitialDelay:  0,
		},
		dhcpv6: &runner.DHCPv6ServerSpec{
			Namespace:         ispNamespace,
			Link:              linkISPNIC,
			ServerDUID:        dhcpv6ServerDUID(),
			DelegatedPrefix:   netip.MustParsePrefix(dhcpInitialV6Pfx),
			T1:                dhcpV6T1,
			T2:                dhcpV6T2,
			PreferredLifetime: dhcpV6PrefLT,
			ValidLifetime:     dhcpV6ValidLT,
		},
		streams: dualStackStreams(dualStackStreamSpec{
			namePrefix:    "rotated-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr(probeV4Addr),
			translatedV4:  netip.MustParseAddr(dhcpRotatedV4Addr),
			ispV4:         netip.MustParseAddr(ispAV4Target),
			innerV6:       netip.MustParseAddr(probeV6Addr),
			innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
			outerV6Prefix: netip.MustParseAddr(ispBV6Prefix48),
			ispV6:         netip.MustParseAddr(ispAV6Target),
			portProbeV4:   portDHCPP2ProbeV4,
			portISPV4:     portDHCPP2ISPV4,
			portProbeV6:   portDHCPP2ProbeV6,
			portISPV6:     portDHCPP2ISPV6,
			portProbeV6In: portDHCPP2ProbeV6In,
			portISPV6In:   portDHCPP2ISPV6In,
		}),
		throughput: dualStackThroughput(
			ispNamespace,
			linkISPNIC,
			ispAV4Target,
			ispAV6Target,
			dhcpPrefixChangeBasePort,
		),
		action:              dhcpPrefixChangeAction,
		actionBeforeTraffic: true,
		actionCleanup:       restoreDHCPPrefixCleanup,
		watchAfterAction:    false,
	})
}

func dhcpPrefixChangePorts() []runner.HostPort {
	ports := singleISPPorts()
	for idx := range ports {
		if ports[idx].Namespace == ispNamespace {
			ports[idx].Routes = append(
				ports[idx].Routes,
				runner.HostRoute{
					Dst: netip.MustParsePrefix(dhcpRotatedV6Pfx),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			)
		}
	}

	return ports
}

func dhcpPrefixChangeAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	initialStreams := dualStackStreams(dualStackStreamSpec{
		namePrefix:    "initial-",
		sendNS:        probeNamespace,
		recvNS:        ispNamespace,
		probeV4:       netip.MustParseAddr(probeV4Addr),
		translatedV4:  netip.MustParseAddr(dhcpInitialV4Addr),
		ispV4:         netip.MustParseAddr(ispAV4Target),
		innerV6:       netip.MustParseAddr(probeV6Addr),
		innerV6Prefix: netip.MustParseAddr(innerV6Prefix48),
		outerV6Prefix: netip.MustParseAddr(ispAV6Prefix48),
		ispV6:         netip.MustParseAddr(ispAV6Target),
		portProbeV4:   portDHCPP1ProbeV4,
		portISPV4:     portDHCPP1ISPV4,
		portProbeV6:   portDHCPP1ProbeV6,
		portISPV6:     portDHCPP1ISPV6,
		portProbeV6In: portDHCPP1ProbeV6In,
		portISPV6In:   portDHCPP1ISPV6In,
	})
	if err := verifyPhaseStreams(ctx, host, initialStreams); err != nil {
		slog.Error("initial DHCP lease streams failed", "err", err)

		return fmt.Errorf("initial DHCP lease streams: %w", err)
	}

	tcpHandle, err := host.OpenActiveTCP(
		ctx,
		runner.ActiveTCPSpec{
			SendNS:      probeNamespace,
			RecvNS:      ispNamespace,
			SrcIP:       netip.MustParseAddr(probeV4Addr),
			Dst:         netip.AddrPortFrom(netip.MustParseAddr(ispAV4Target), dhcpActiveTCPDst),
			ListenAddr:  netip.AddrPortFrom(netip.MustParseAddr(ispAV4Target), dhcpActiveTCPDst),
			BaseSrcPort: dhcpActiveTCPPort,
			Connections: dhcpActiveTCPCount,
			DialTimeout: dhcpActiveTCPWait,
			IOTimeout:   dhcpActiveTCPWait,
		},
	)
	if err != nil {
		slog.Error("open active TCP before lease rotation failed", "err", err)

		return fmt.Errorf("open active TCP before lease rotation: %w", err)
	}

	defer func() { _ = tcpHandle.Close() }()

	newV4 := netip.MustParseAddr(dhcpRotatedV4Addr)
	newV6 := netip.MustParsePrefix(dhcpRotatedV6Pfx)
	host.SetDHCPv4ClientIP(newV4)
	host.SetDHCPv6Prefix(newV6)

	waitCtx, cancel := context.WithTimeout(ctx, dhcpWaitTimeout)
	defer cancel()

	if err := host.WaitDHCPv4ClientIP(waitCtx, newV4); err != nil {
		slog.Error("wait DHCPv4 rotated IP failed", "ip", newV4, "err", err)

		return fmt.Errorf("wait DHCPv4 rotated IP %s: %w", newV4, err)
	}

	if err := host.WaitDHCPv6Prefix(waitCtx, newV6); err != nil {
		slog.Error("wait DHCPv6 rotated prefix failed", "prefix", newV6, "err", err)

		return fmt.Errorf("wait DHCPv6 rotated prefix %s: %w", newV6, err)
	}

	return sleepWithContext(ctx, dhcpSettleDelay)
}

func restoreDHCPPrefixCleanup(
	_ context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	host.SetDHCPv4ClientIP(netip.MustParseAddr(dhcpInitialV4Addr))
	host.SetDHCPv6Prefix(netip.MustParsePrefix(dhcpInitialV6Pfx))

	return nil
}
