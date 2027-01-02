package kernel

// Static 1-to-1 DNAT, native routing, and IPv6
// masquerade scenario (MWAN-858) verifies static
// SNAT/DNAT precedence over NAPT44, untranslated
// native mode, and IPv6 masquerade on Linux.
//
// Example:
//
//	Running kernel-1to1-dnat-native-v6-masq checks
//	1-to-1 mapping 203.0.113.20 <-> 10.30.0.10,
//	native IPv6 on isp-a, and IPv6 masquerade on
//	isp-b.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/dnat_native_v6_masq_network.json
var dnatNativeV6MasqNetworkJSON []byte

const (
	dnatNativeV6MasqID       = "kernel-1to1-dnat-native-v6-masq"
	dnatNativeV6MasqBasePort = 6420
	dnatHostV4Addr           = "10.30.0.10"
	dnatPublicV4Addr         = "203.0.113.20"
	ispBV6WANAddr            = "2001:db8:31::1"

	portDNATOutProbeV4 = 53001
	portDNATOutISPV4   = 54001
	portDNATInProbeV4  = 53002
	portDNATInISPV4    = 54002
	portNativeV6Probe  = 53003
	portNativeV6ISP    = 54003
	portMasqV6Probe    = 53004
	portMasqV6ISP      = 54004
)

// OneToOneDNATNativeV6Masq returns the
// kernel-1to1-dnat-native-v6-masq scenario
// definition (MWAN-858).
//
// Callstack: cli > tests > [kernel-dnat-masq]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newKernelTest (shared.go)
//   - dnatNativeV6MasqPorts (dnat_native_v6_masq.go)
//   - dnatNativeV6MasqStreams (dnat_native_v6_masq.go)
//   - dualStackThroughput (shared.go)
//
// What it does:
//  1. Configures static-mapping 203.0.113.20 to
//     10.30.0.10 and native IPv6 on isp-a plus
//     IPv6 masquerade on isp-b.
//  2. Verifies 1-to-1 SNAT/DNAT precedence, native
//     IPv6 forwarding, and IPv6 masquerade.
//  3. Runs uncapped dual-stack throughput phases
//     at MTU 1500 and 1600.
//
// Example:
//
//	The returned test has ID
//	kernel-1to1-dnat-native-v6-masq and checks
//	static 1-to-1 NAT, native, and v6 masquerade.
func OneToOneDNATNativeV6Masq() runner.Test {
	return newKernelTest(kernelTestSpec{
		id:          dnatNativeV6MasqID,
		summary:     "Verify static 1-to-1 SNAT/DNAT precedence, untranslated native mode, and IPv6 masquerade",
		networkJSON: dnatNativeV6MasqNetworkJSON,
		configTOML:  nil,
		birdConf:    nil,
		ports:       dnatNativeV6MasqPorts(),
		dhcpv4:      nil,
		dhcpv6:      nil,
		streams:     dnatNativeV6MasqStreams(),
		throughput: dualStackThroughput(
			ispANamespace,
			linkISPA,
			ispAV4Target,
			ispAV6Target,
			dnatNativeV6MasqBasePort,
		),
		action:              nil,
		actionBeforeTraffic: false,
		actionCleanup:       nil,
		watchAfterAction:    false,
	})
}

func dnatNativeV6MasqPorts() []runner.HostPort {
	ports := multiISPPorts()
	for idx := range ports {
		switch ports[idx].Namespace {
		case probeNamespace:
			ports[idx].LoopbackAddrs = append(
				ports[idx].LoopbackAddrs,
				netip.MustParsePrefix(dnatHostV4Addr+"/32"),
			)
		case ispANamespace:
			ports[idx].Routes = append(
				ports[idx].Routes,
				runner.HostRoute{
					Dst: netip.MustParsePrefix("fd00:10::/48"),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			)
		}
	}

	return ports
}

func dnatNativeV6MasqStreams() []runner.Stream {
	hostV4 := netip.MustParseAddr(dnatHostV4Addr)
	publicV4 := netip.MustParseAddr(dnatPublicV4Addr)
	remoteV4 := netip.MustParseAddr(ispAV4Target)
	innerV6 := netip.MustParseAddr(probeV6Addr)
	nativeTargetV6 := netip.MustParseAddr(ispAV6Target)
	masqTargetV6 := netip.MustParseAddr(ispBV6Target)
	masqSrcV6 := netip.MustParseAddr(ispBV6WANAddr)

	return []runner.Stream{
		udpStream(
			"static-1to1-snat-v4",
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(hostV4, portDNATOutProbeV4),
			netip.AddrPortFrom(remoteV4, portDNATOutISPV4),
			netip.AddrPortFrom(publicV4, 0),
			netip.AddrPortFrom(remoteV4, portDNATOutISPV4),
			"",
		),
		udpStream(
			"static-1to1-dnat-v4",
			ispANamespace,
			probeNamespace,
			netip.AddrPortFrom(remoteV4, portDNATInISPV4),
			netip.AddrPortFrom(publicV4, portDNATInProbeV4),
			netip.AddrPortFrom(remoteV4, portDNATInISPV4),
			netip.AddrPortFrom(hostV4, portDNATInProbeV4),
			"",
		),
		udpStream(
			"native-v6-untranslated",
			probeNamespace,
			ispANamespace,
			netip.AddrPortFrom(innerV6, portNativeV6Probe),
			netip.AddrPortFrom(nativeTargetV6, portNativeV6ISP),
			netip.AddrPortFrom(innerV6, portNativeV6Probe),
			netip.AddrPortFrom(nativeTargetV6, portNativeV6ISP),
			"",
		),
		udpStream(
			"masquerade-v6-isp-b",
			probeNamespace,
			ispBNamespace,
			netip.AddrPortFrom(innerV6, portMasqV6Probe),
			netip.AddrPortFrom(masqTargetV6, portMasqV6ISP),
			netip.AddrPortFrom(masqSrcV6, 0),
			netip.AddrPortFrom(masqTargetV6, portMasqV6ISP),
			"",
		),
	}
}
