package ovs

// DSCP and VLAN steering scenario (MWAN-738) verifies that DSCP 10 packets
// steer out isp-a and VLAN 100 packets from a dedicated 802.1Q subinterface
// steer out isp-b.
//
// Example:
//
//	Running dscp-vlan-steering sends AF11 (DSCP 10) UDP packets from probe to
//	isp-a and VLAN 100 UDP packets from probe-vlan100 to isp-b.

import (
	_ "embed"
	"net/netip"
	"slices"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/dscp_vlan_steering_network.json
var dscpVLANSteeringNetworkJSON []byte

//go:embed configs/dscp_vlan_steering_config.toml
var dscpVLANSteeringConfigTOML []byte

//go:embed configs/dscp_vlan_steering_bird.conf
var dscpVLANSteeringBIRDConf []byte

const (
	dscpVLANSteeringID = "dscp-vlan-steering"
	probeVLANNamespace = "probe-vlan100"
	dscpAF11           = 10
	vlanSteeringID     = 100
	portDSCPProbeV4    = 41301
	portDSCPISPAV4     = 42301
	portDSCPProbeV6    = 41302
	portDSCPISPAV6     = 42302
	portVLANProbeV4    = 41303
	portVLANISPBV4     = 42303
	portVLANProbeV6    = 41304
	portVLANISPBV6     = 42304
)

// DSCPVLANSteering returns the dscp-vlan-steering
// scenario definition (MWAN-738).
//
// Callstack: cli > tests > [dscp-vlan-steering]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - translateNPTv648 (streams.go)
//
// What it does:
//  1. Sends IPv4 and IPv6 UDP streams marked
//     with DSCP 10 from probe and verifies they
//     exit isp-a.
//  2. Sends IPv4 and IPv6 UDP streams over VLAN
//     100 subinterface nic0.100 and verifies they
//     exit isp-b.
//
// Example:
//
//	The returned Test has ID "dscp-vlan-steering"
//	and verifies per-flow DSCP and VLAN steering.
func DSCPVLANSteering() runner.Test {
	return runner.Test{
		ID:          dscpVLANSteeringID,
		Summary:     "Steer DSCP 10 streams to isp-a and VLAN 100 streams to isp-b",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: dscpVLANSteeringNetworkJSON,
			ConfigTOML:  dscpVLANSteeringConfigTOML,
		},
		Ports:        dscpVLANSteeringPorts(),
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
		MTUs:                     []int{1500, 1600},
		Streams:                  dscpVLANSteeringStreams(),
		Throughput:               nil,
		Offload:                  defaultOffloadCheck(nil),
		Action:                   nil,
		ActionBeforeTraffic:      false,
		ActionCleanup:            nil,
		WatchAfterAction:         false,
	}
}

func dscpVLANSteeringStreams() []runner.Stream {
	return slices.Concat(dscp10SteeringStreams(), vlan100SteeringStreams())
}

func dscp10SteeringStreams() []runner.Stream {
	dscpInnerV6 := netip.MustParseAddr("fd00:10::2")
	dscpTranslatedV6 := translateNPTv648(
		dscpInnerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:10::"),
	)

	return []runner.Stream{
		{
			Name:   "dscp10-ipv4-out",
			SendNS: probeNamespace,
			RecvNS: ispANamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), portDSCPProbeV4),
				Dst:  netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), portDSCPISPAV4),
				TTL:  defaultSendTTL,
				DSCP: dscpAF11,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(netip.MustParseAddr("203.0.113.10"), 0),
				Dst:  netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), portDSCPISPAV4),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS:         defaultRatePPS,
			ReplyTo:         "",
			PayloadMTUMinus: 0,
		},
		udpStream(
			"dscp10-ipv4-reply",
			ispANamespace,
			probeNamespace,
			netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), portDSCPISPAV4),
			netip.AddrPortFrom(netip.MustParseAddr("203.0.113.10"), 0),
			netip.AddrPortFrom(netip.MustParseAddr("198.51.100.2"), portDSCPISPAV4),
			netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), portDSCPProbeV4),
			"dscp10-ipv4-out",
		),
		{
			Name:   "dscp10-ipv6-out",
			SendNS: probeNamespace,
			RecvNS: ispANamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(dscpInnerV6, portDSCPProbeV6),
				Dst:  netip.AddrPortFrom(netip.MustParseAddr("2001:db8:20::2"), portDSCPISPAV6),
				TTL:  defaultSendTTL,
				DSCP: dscpAF11,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(dscpTranslatedV6, portDSCPProbeV6),
				Dst:  netip.AddrPortFrom(netip.MustParseAddr("2001:db8:20::2"), portDSCPISPAV6),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS:         defaultRatePPS,
			ReplyTo:         "",
			PayloadMTUMinus: 0,
		},
	}
}

func vlan100SteeringStreams() []runner.Stream {
	vlanInnerV6 := netip.MustParseAddr("fd00:100::2")
	vlanTranslatedV6 := translateNPTv648(
		vlanInnerV6,
		netip.MustParseAddr("fd00:100::"),
		netip.MustParseAddr("2001:db8:11::"),
	)

	return []runner.Stream{
		udpStream(
			"vlan100-ipv4-out",
			probeVLANNamespace,
			ispBNamespace,
			netip.AddrPortFrom(netip.MustParseAddr("10.100.0.2"), portVLANProbeV4),
			netip.AddrPortFrom(netip.MustParseAddr("198.51.102.2"), portVLANISPBV4),
			netip.AddrPortFrom(netip.MustParseAddr("198.51.101.10"), 0),
			netip.AddrPortFrom(netip.MustParseAddr("198.51.102.2"), portVLANISPBV4),
			"",
		),
		udpStream(
			"vlan100-ipv4-reply",
			ispBNamespace,
			probeVLANNamespace,
			netip.AddrPortFrom(netip.MustParseAddr("198.51.102.2"), portVLANISPBV4),
			netip.AddrPortFrom(netip.MustParseAddr("198.51.101.10"), 0),
			netip.AddrPortFrom(netip.MustParseAddr("198.51.102.2"), portVLANISPBV4),
			netip.AddrPortFrom(netip.MustParseAddr("10.100.0.2"), portVLANProbeV4),
			"vlan100-ipv4-out",
		),
		udpStream(
			"vlan100-ipv6-out",
			probeVLANNamespace,
			ispBNamespace,
			netip.AddrPortFrom(vlanInnerV6, portVLANProbeV6),
			netip.AddrPortFrom(netip.MustParseAddr("2001:db8:21::2"), portVLANISPBV6),
			netip.AddrPortFrom(vlanTranslatedV6, portVLANProbeV6),
			netip.AddrPortFrom(netip.MustParseAddr("2001:db8:21::2"), portVLANISPBV6),
			"",
		),
	}
}

func dscpVLANSteeringPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "00:00:5e:00:53:13",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		probeVLAN100Port(),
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

func probeVLAN100Port() runner.HostPort {
	return runner.HostPort{
		Namespace:  probeVLANNamespace,
		Link:       "nic0.100",
		ParentLink: linkProbeNIC,
		VLANID:     vlanSteeringID,
		Tunnel:     nil,
		MAC:        "",
		Addrs: []netip.Prefix{
			netip.MustParsePrefix("10.100.0.2/24"),
			netip.MustParsePrefix("fd00:100::2/64"),
		},
		LoopbackAddrs: nil,
		Routes: []runner.HostRoute{
			{
				Dst: netip.MustParsePrefix("198.51.102.2/32"),
				Via: netip.MustParseAddr("10.100.0.1"),
			},
			{
				Dst: netip.MustParsePrefix("2001:db8:21::2/128"),
				Via: netip.MustParseAddr("fd00:100::1"),
			},
		},
		Neighbors: []runner.HostNeighbor{
			{
				IP:  netip.MustParseAddr("10.100.0.1"),
				MAC: "00:00:5e:00:53:04",
			},
			{
				IP:  netip.MustParseAddr("fd00:100::1"),
				MAC: "00:00:5e:00:53:04",
			},
		},
	}
}
