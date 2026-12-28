package ovs

// Table-0 refresh scenarios (MWAN-713) verify that VLAN-only OVS configurations
// produce zero OpenFlow table-0 tunnel refreshes during an ISP health flap,
// while VXLAN tunnel configurations trigger at least one table-0 refresh when
// the underlay tunnel peer MAC changes.
//
// Example:
//
//	Running table0-refresh-vlan flaps isp-b's health target loopback and checks
//	Table0RefreshDelta == 0; running table0-refresh-tunnel rotates nic1's MAC
//	and checks Table0RefreshDelta >= 1.

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/table0_refresh_tunnel_network.json
var table0RefreshTunnelNetworkJSON []byte

const (
	table0RefreshVLANID      = "table0-refresh-vlan"
	table0RefreshTunnelID    = "table0-refresh-tunnel"
	tunnelTypeVXLAN          = "vxlan"
	table0VXLANLink          = "vxlan0"
	table0VXLANVNI           = 100
	table0VXLANPort          = 4789
	table0TunnelInitialMAC   = "00:00:5e:00:53:21"
	table0TunnelRotatedMACA  = "00:00:5e:00:53:22"
	table0TunnelRotatedMACB  = "00:00:5e:00:53:23"
	table0HealthFlapDuration = 25 * time.Second
	portT0VLANProbeV4        = 41701
	portT0VLANISPAV4         = 42701
	portT0VLANProbeV6        = 41702
	portT0VLANISPAV6         = 42702
	portT0VLANProbeV6In      = 41703
	portT0VLANISPAV6In       = 42703
	portT0TunnelProbeV4      = 41801
	portT0TunnelISPV4        = 42801
	portT0TunnelProbeV6      = 41802
	portT0TunnelISPV6        = 42802
	portT0TunnelProbeV6In    = 41803
	portT0TunnelISPV6In      = 42803
)

// Table0RefreshVLAN returns the
// table0-refresh-vlan scenario definition
// (MWAN-713).
//
// Callstack: cli > tests > [table0-refresh-vlan]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//   - bgpCommunityPinningPorts (community_pinning.go)
//
// What it does:
//  1. Installs the two-ISP VLAN OVS config and
//     runs dual-stack UDP streams over isp-a.
//  2. Removes and restores isp-b's health probe
//     loopback address during traffic and checks
//     that Table0RefreshDelta remains 0.
//
// Example:
//
//	The returned Test has ID "table0-refresh-vlan"
//	and enforces MaxTable0RefreshDelta == 0.
func Table0RefreshVLAN() runner.Test {
	zero := uint64(0)
	testCase := newDualStackTest(dualStackTestSpec{
		id:          table0RefreshVLANID,
		summary:     "Verify VLAN-only OVS config performs zero table-0 refreshes during an ISP health flap",
		networkJSON: bgpCommunityPinningNetworkJSON,
		configTOML:  bgpCommunityPinningConfigTOML,
		birdConf:    bgpCommunityPinningBIRDConf,
		ports:       bgpCommunityPinningPorts(),
		streams: dualStackSpec{
			namePrefix:    "vlan-",
			sendNS:        probeNamespace,
			recvNS:        ispANamespace,
			probeV4:       netip.MustParseAddr("10.20.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:20::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:20::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portT0VLANProbeV4,
			portISPV4:     portT0VLANISPAV4,
			portProbeV6:   portT0VLANProbeV6,
			portISPV6:     portT0VLANISPAV6,
			portProbeV6In: portT0VLANProbeV6In,
			portISPV6In:   portT0VLANISPAV6In,
		},
		action: table0RefreshVLANAction,
	})
	testCase.Offload.MaxTable0RefreshDelta = &zero

	return testCase
}

// Table0RefreshTunnel returns the
// table0-refresh-tunnel scenario definition
// (MWAN-713).
//
// Callstack: cli > tests > [table0-refresh-tunnel]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newDualStackTest (streams.go)
//
// What it does:
//  1. Installs an OVS config with a VXLAN tunnel
//     port and a matching VXLAN interface on xr11
//     in namespace isp.
//  2. Rotates nic1's MAC address during traffic
//     so OVS relearns the tunnel peer MAC and
//     enforces MinTable0RefreshDelta >= 1.
//
// Example:
//
//	The returned Test has ID
//	"table0-refresh-tunnel" and requires at least
//	one table-0 refresh after the peer MAC change.
func Table0RefreshTunnel() runner.Test {
	testCase := newDualStackTest(dualStackTestSpec{
		id:          table0RefreshTunnelID,
		summary:     "Verify VXLAN OVS config triggers table-0 refresh when underlay peer MAC changes",
		networkJSON: table0RefreshTunnelNetworkJSON,
		configTOML:  bgpReturnRoutingConfigTOML,
		birdConf:    bgpReturnRoutingBIRDConf,
		ports:       table0RefreshTunnelPorts(),
		streams: dualStackSpec{
			namePrefix:    "tunnel-",
			sendNS:        probeNamespace,
			recvNS:        ispNamespace,
			probeV4:       netip.MustParseAddr("10.10.0.2"),
			translatedV4:  netip.MustParseAddr("203.0.113.10"),
			ispV4:         netip.MustParseAddr("198.51.100.2"),
			innerV6:       netip.MustParseAddr("fd00:10:0:1::2"),
			innerV6Prefix: netip.MustParseAddr("fd00:10::"),
			outerV6Prefix: netip.MustParseAddr("2001:db8:10::"),
			ispV6:         netip.MustParseAddr("2001:db8:20::2"),
			portProbeV4:   portT0TunnelProbeV4,
			portISPV4:     portT0TunnelISPV4,
			portProbeV6:   portT0TunnelProbeV6,
			portISPV6:     portT0TunnelISPV6,
			portProbeV6In: portT0TunnelProbeV6In,
			portISPV6In:   portT0TunnelISPV6In,
		},
		action: newTable0RefreshTunnelAction(),
	})
	testCase.Offload.MinTable0RefreshDelta = 1
	testCase.ActionBeforeTraffic = true

	return testCase
}

func table0RefreshTunnelPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "00:00:5e:00:53:11",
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
			MAC:        table0TunnelInitialMAC,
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
			Namespace:  ispNamespace,
			Link:       table0VXLANLink,
			ParentLink: linkISPNIC,
			VLANID:     0,
			Tunnel: &runner.HostTunnel{
				Type:   tunnelTypeVXLAN,
				VNI:    table0VXLANVNI,
				Local:  netip.MustParseAddr("203.0.113.1"),
				Remote: netip.MustParseAddr("203.0.113.10"),
				Port:   table0VXLANPort,
			},
			MAC: "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.103.1/24"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
	}
}

func table0RefreshVLANAction(
	ctx context.Context,
	host runner.Host,
	_ runner.Gateway,
) error {
	healthTarget := netip.MustParsePrefix("198.51.102.2/32")

	if err := host.SetLoopbackAddr(ctx, ispBNamespace, healthTarget, false); err != nil {
		slog.Error("remove isp-b health target failed", "addr", healthTarget, "err", err)

		return fmt.Errorf("remove isp-b health target %s: %w", healthTarget, err)
	}

	timer := time.NewTimer(table0HealthFlapDuration)
	defer timer.Stop()

	select {
	case <-timer.C:
	case <-ctx.Done():
		_ = host.SetLoopbackAddr(context.WithoutCancel(ctx), ispBNamespace, healthTarget, true)

		return fmt.Errorf("wait for health probe flap canceled: %w", ctx.Err())
	}

	if err := host.SetLoopbackAddr(ctx, ispBNamespace, healthTarget, true); err != nil {
		slog.Error("restore isp-b health target failed", "addr", healthTarget, "err", err)

		return fmt.Errorf("restore isp-b health target %s: %w", healthTarget, err)
	}

	return nil
}

func newTable0RefreshTunnelAction() func(
	ctx context.Context,
	host runner.Host,
	gw runner.Gateway,
) error {
	var rotation atomic.Uint64

	return func(
		ctx context.Context,
		host runner.Host,
		_ runner.Gateway,
	) error {
		nextMAC := table0TunnelRotatedMACA
		if rotation.Add(1)%2 == 0 {
			nextMAC = table0TunnelRotatedMACB
		}

		if err := host.SetLinkMAC(ctx, ispNamespace, linkISPNIC, nextMAC); err != nil {
			slog.Error(
				"rotate isp underlay MAC failed",
				"link",
				linkISPNIC,
				"mac",
				nextMAC,
				"err",
				err,
			)

			return fmt.Errorf("rotate %s MAC to %s: %w", linkISPNIC, nextMAC, err)
		}

		return nil
	}
}
