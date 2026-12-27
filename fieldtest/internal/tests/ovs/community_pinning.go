package ovs

// Community pinning scenario (MWAN-737) verifies that a downstream router can
// tag prefixes with BGP community 65000:1 to pin traffic to isp-a while
// healthy and fall back to isp-b when isp-a becomes unhealthy.
//
// Example:
//
//	Running bgp-community-pinning announces 10.20.0.0/24 and fd00:20::/64 with
//	community 65000:1 and verifies egress over VLAN 101 (isp-a).

import (
	_ "embed"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/bgp_community_pinning_network.json
var bgpCommunityPinningNetworkJSON []byte

//go:embed configs/bgp_community_pinning_config.toml
var bgpCommunityPinningConfigTOML []byte

//go:embed configs/bgp_community_pinning_bird.conf
var bgpCommunityPinningBIRDConf []byte

const (
	bgpCommunityPinningID = "bgp-community-pinning"
	ispParentNamespace    = "isp-parent"
	ispANamespace         = "isp-a"
	ispBNamespace         = "isp-b"
	linkISPA              = "nic1.101"
	linkISPB              = "nic1.102"
	vlanISPA              = 101
	vlanISPB              = 102
	portPinProbeV4        = 41201
	portPinISPAV4         = 42201
	portPinProbeV6        = 41202
	portPinISPAV6         = 42202
	portPinProbeV6In      = 41203
	portPinISPAV6In       = 42203
)

// BGPCommunityPinning returns the
// bgp-community-pinning scenario definition
// (MWAN-737).
//
// Callstack: cli > tests > [bgp-community-pinning]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - dualStackStreams (streams.go)
//
// What it does:
//  1. Announces 10.20.0.0/24 and fd00:20::/64
//     with BGP community 65000:1.
//  2. Verifies health-gated pinning to isp-a
//     with fallback rules targeting isp-b.
//
// Example:
//
//	The returned Test has ID
//	"bgp-community-pinning" and verifies pinned
//	streams exit isp-a.
func BGPCommunityPinning() runner.Test {
	return newDualStackTest(dualStackTestSpec{
		id:          bgpCommunityPinningID,
		summary:     "Pin BGP community 65000:1 prefixes to isp-a while healthy with fallback to isp-b",
		networkJSON: bgpCommunityPinningNetworkJSON,
		configTOML:  bgpCommunityPinningConfigTOML,
		birdConf:    bgpCommunityPinningBIRDConf,
		ports:       bgpCommunityPinningPorts(),
		streams: dualStackSpec{
			namePrefix:    "pinned-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr("10.20.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:20::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:20::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portPinProbeV4,
			portISPV4:     portPinISPAV4,
			portProbeV6:   portPinProbeV6,
			portISPV6:     portPinISPAV6,
			portProbeV6In: portPinProbeV6In,
			portISPV6In:   portPinISPAV6In,
		},
		action: nil,
	})
}

func bgpCommunityPinningPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "00:00:5e:00:53:12",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("10.20.0.2/32"),
				netip.MustParsePrefix("fd00:20::2/128"),
			},
			Routes:    nil,
			Neighbors: nil,
		},
		{
			Namespace:     ispParentNamespace,
			Link:          linkISPNIC,
			ParentLink:    "",
			VLANID:        0,
			Tunnel:        nil,
			MAC:           "",
			Addrs:         nil,
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		{
			Namespace:  ispANamespace,
			Link:       linkISPA,
			ParentLink: linkISPNIC,
			VLANID:     vlanISPA,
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
		{
			Namespace:  ispBNamespace,
			Link:       linkISPB,
			ParentLink: linkISPNIC,
			VLANID:     vlanISPB,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.101.1/24"),
				netip.MustParsePrefix("2001:db8:31::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.102.2/32"),
				netip.MustParsePrefix("2001:db8:21::2/128"),
			},
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("2001:db8:11::/48"),
					Via: netip.MustParseAddr("2001:db8:31::1"),
				},
			},
			Neighbors: nil,
		},
	}
}
