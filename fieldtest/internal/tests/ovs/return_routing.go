package ovs

// Return routing scenario (MWAN-736) verifies that a dynamic iBGP router can
// announce internal IPv4 and IPv6 prefixes and receive translated return
// packets with destination MAC rewritten via ${route-next-hop-mac}.
//
// Example:
//
//	Running bgp-return-routing sends 10.10.0.2 and fd00:10:0:1::2 traffic through
//	BlueField-2 and verifies NAT44 and NPTv6 return delivery to MAC
//	00:00:5e:00:53:11 learned over iBGP.

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/bgp_return_routing_network.json
var bgpReturnRoutingNetworkJSON []byte

//go:embed configs/bgp_return_routing_config.toml
var bgpReturnRoutingConfigTOML []byte

//go:embed configs/bgp_return_routing_bird.conf
var bgpReturnRoutingBIRDConf []byte

const (
	bgpReturnRoutingID  = "bgp-return-routing"
	portReturnProbeV4   = 41101
	portReturnISPV4     = 42101
	portReturnProbeV6   = 41102
	portReturnISPV6     = 42102
	portReturnProbeV6In = 41103
	portReturnISPV6In   = 42103
)

// BGPReturnRouting returns the bgp-return-routing
// scenario definition (MWAN-736).
//
// Callstack: cli > tests > [bgp-return-routing]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - dualStackStreams (streams.go)
//
// What it does:
//  1. Configures a dynamic iBGP peer announcing
//     10.10.0.0/24 and fd00:10:0:1::/64 without a
//     static router MAC in network.json.
//  2. Verifies NAT44 and NPTv6 outbound and
//     return traffic with ${route-next-hop-mac}.
//
// Example:
//
//	The returned Test has ID "bgp-return-routing"
//	and verifies IPv4 and IPv6 return delivery.
func BGPReturnRouting() runner.Test {
	return newDualStackTest(dualStackTestSpec{
		id:          bgpReturnRoutingID,
		summary:     "Verify dynamic iBGP return routing with NPTv6 and NAT44 using ${route-next-hop-mac}",
		networkJSON: bgpReturnRoutingNetworkJSON,
		configTOML:  bgpReturnRoutingConfigTOML,
		birdConf:    bgpReturnRoutingBIRDConf,
		ports:       bgpReturnRoutingPorts(),
		streams: dualStackSpec{
			namePrefix:    "",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.10.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10:0:1::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portReturnProbeV4,
			portISPV4:     portReturnISPV4,
			portProbeV6:   portReturnProbeV6,
			portISPV6:     portReturnISPV6,
			portProbeV6In: portReturnProbeV6In,
			portISPV6In:   portReturnISPV6In,
		},
		action: nil,
	})
}

func bgpReturnRoutingPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			// Dynamic router MAC learned via ARP/ND, not listed in network.json.
			MAC: "00:00:5e:00:53:11",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("10.10.0.2/32"),
				netip.MustParsePrefix("fd00:10:0:1::2/128"),
			},
			Routes:    nil,
			Neighbors: nil,
		},
		{
			Namespace:  ispNamespace,
			Link:       linkISPNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.1/24"),
				netip.MustParsePrefix("2001:db8:30::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.2/32"),
				netip.MustParsePrefix("2001:db8:20::2/128"),
			},
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("2001:db8:10::/48"),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			},
			Neighbors: nil,
		},
	}
}
