package ovs

// IPv4 1:1 DNAT scenario (MWAN-739) verifies that a /32 host route announced
// over iBGP expands 1:1 SNAT and DNAT rules mapped to a public IPv4 on isp-b
// using ${route-addr} and ${route-next-hop-mac}, and duplicate /32 claims
// trigger the ovs_route_conflict alert.
//
// Example:
//
//	Running ipv4-1to1-dnat announces 10.30.0.10/32 with community 65000:201 and
//	verifies bidirectional 1:1 SNAT/DNAT with public IPv4 198.51.101.20.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/ipv4_1to1_dnat_network.json
var ipv41to1DNATNetworkJSON []byte

//go:embed configs/ipv4_1to1_dnat_config.toml
var ipv41to1DNATConfigTOML []byte

//go:embed configs/ipv4_1to1_dnat_bird.conf
var ipv41to1DNATBIRDConf []byte

const (
	ipv41to1DNATID   = "ipv4-1to1-dnat"
	portDNATProbeOut = 41401
	portDNATISPOut   = 42401
	portDNATProbeIn  = 41402
	portDNATISPIn    = 42402
)

// IPv41to1DNAT returns the ipv4-1to1-dnat
// scenario definition (MWAN-739).
//
// Callstack: cli > tests > [ipv4-1to1-dnat]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// What it does:
//  1. Announces 10.30.0.10/32 with community
//     65000:201 to expand 1:1 SNAT and DNAT rules
//     mapped to 198.51.101.20 on isp-b.
//  2. Verifies outbound 1:1 SNAT and direct
//     inbound 1:1 DNAT using ${route-addr} and
//     ${route-next-hop-mac}.
//
// Example:
//
//	The returned Test has ID "ipv4-1to1-dnat" and
//	verifies 1:1 SNAT/DNAT on 198.51.101.20.
func IPv41to1DNAT() runner.Test {
	return runner.Test{
		ID:          ipv41to1DNATID,
		Summary:     "Map iBGP /32 host routes 1:1 to public IPv4 on isp-b with ovs_route_conflict protection",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: ipv41to1DNATNetworkJSON,
			ConfigTOML:  ipv41to1DNATConfigTOML,
		},
		Ports:        ipv41to1DNATPorts(),
		BIRDConfig:   ipv41to1DNATBIRDConf,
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
		Streams:                  ipv41to1DNATStreams(),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck([]string{"ovs_route_conflict"}),
		Action:                   nil,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func ipv41to1DNATStreams() []runner.Stream {
	hostV4 := netip.MustParseAddr("10.30.0.10")
	publicV4 := netip.MustParseAddr("198.51.101.20")
	remoteV4 := netip.MustParseAddr("198.51.100.2")

	return []runner.Stream{
		{
			Name:   "dnat-1to1-out",
			SendNS: probeNamespace,
			RecvNS: ispBNamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(hostV4, portDNATProbeOut),
				Dst:  netip.AddrPortFrom(remoteV4, portDNATISPOut),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(publicV4, 0),
				Dst:  netip.AddrPortFrom(remoteV4, portDNATISPOut),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS:         defaultRatePPS,
			ReplyTo:         "",
			PayloadMTUMinus: 0,
		},
		{
			Name:   "dnat-1to1-in",
			SendNS: ispBNamespace,
			RecvNS: probeNamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(remoteV4, portDNATISPIn),
				Dst:  netip.AddrPortFrom(publicV4, portDNATProbeIn),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(remoteV4, portDNATISPIn),
				Dst:  netip.AddrPortFrom(hostV4, portDNATProbeIn),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS:         defaultRatePPS,
			ReplyTo:         "",
			PayloadMTUMinus: 0,
		},
	}
}

func ipv41to1DNATPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "00:00:5e:00:53:14",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("10.30.0.10/32"),
			},
			Routes:    nil,
			Neighbors: nil,
		},
		{
			Namespace:  ispBNamespace,
			Link:       linkISPNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.101.1/24"),
				netip.MustParsePrefix("2001:db8:31::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.2/32"),
				netip.MustParsePrefix("2001:db8:20::2/128"),
			},
			Routes:    nil,
			Neighbors: nil,
		},
	}
}
