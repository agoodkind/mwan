package tests

import (
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/bf2_clean_restart_network.json
var bf2CleanRestartNetworkJSON []byte

//go:embed configs/bf2_clean_restart_config.toml
var bf2CleanRestartConfigTOML []byte

//go:embed configs/bf2_clean_restart_bird.conf
var bf2CleanRestartBIRDConf []byte

const (
	bf2CleanRestartID          = "bf2-clean-restart"
	defaultRatePPS             = 1000
	defaultSendTTL             = 64
	routedExpectTTL            = 63
	defaultMinChipSharePercent = 90
	probeNamespace             = "probe"
	ispNamespace               = "isp"
	portProbeV4                = 41001
	portISPV4                  = 42001
	portProbeV6                = 41002
	portISPV6                  = 42002
	portProbeV6In              = 41003
	portISPV6In                = 42003
)

// BF2CleanRestart returns the bf2-clean-restart
// scenario definition.
//
// Callstack: cli > tests > [bf2-clean-restart]
//
// Called by:
//
//	All (registry.go)
//
// Calls:
//   - TranslateNPTv648 (nptv6.go)
//
// What it does:
//  1. Declares four RFC-verified UDP streams
//     (IPv4 out, IPv4 reply, IPv6 out, IPv6 in)
//     across the probe and isp namespaces.
//  2. Declares MTU 1500 and 1600 runs with an
//     mwan-daemon restart action over SSH.
//
// Example:
//
//	The returned Test has ID "bf2-clean-restart"
//	and verifies zero packet loss across restart.
func BF2CleanRestart() runner.Test {
	return runner.Test{
		ID:          bf2CleanRestartID,
		Summary:     "Restart mwan-daemon cleanly without losing packets or withdrawing the default route",
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: bf2CleanRestartNetworkJSON,
			ConfigTOML:  bf2CleanRestartConfigTOML,
		},
		Ports:        bf2CleanRestartPorts(),
		BIRDConfig:   bf2CleanRestartBIRDConf,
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
		Streams:                  bf2CleanRestartStreams(),
		Throughput:               nil,
		Offload: &runner.OffloadCheck{
			RequireOffloadedFlows: true,
			MinChipSharePercent:   defaultMinChipSharePercent,
			MaxStuckDropFlows:     0,
			AllowAlerts:           nil,
			RequireAlerts:         nil,
			MinTable0RefreshDelta: 0,
			MaxTable0RefreshDelta: nil,
		},
		Action:              restartDaemonAction,
		ActionBeforeTraffic: false,
		WatchAfterAction:    false,
	}
}

func bf2CleanRestartStreams() []runner.Stream {
	innerV6 := netip.MustParseAddr("fd00:10::2")
	translatedV6 := TranslateNPTv648(
		innerV6,
		netip.MustParseAddr("fd00:10::"),
		netip.MustParseAddr("2001:db8:10::"),
	)
	ispV6 := netip.MustParseAddr("2001:db8:20::2")
	probeV4 := netip.MustParseAddr("10.0.0.2")
	translatedV4 := netip.MustParseAddr("203.0.113.10")
	ispV4 := netip.MustParseAddr("198.51.100.2")

	return []runner.Stream{
		{
			Name:   "ipv4-out",
			SendNS: probeNamespace,
			RecvNS: ispNamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(probeV4, portProbeV4),
				Dst:  netip.AddrPortFrom(ispV4, portISPV4),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				// NAT chooses the translated IPv4 source port (RFC 3022 Section 2.2,
				// RFC 4787 Section 4.2.1), so Expected.Src port is 0 (any port).
				Src:  netip.AddrPortFrom(translatedV4, 0),
				Dst:  netip.AddrPortFrom(ispV4, portISPV4),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS: defaultRatePPS,
			ReplyTo: "",
		},
		{
			Name:   "ipv4-reply",
			SendNS: ispNamespace,
			RecvNS: probeNamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(ispV4, portISPV4),
				Dst:  netip.AddrPortFrom(translatedV4, 0),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(ispV4, portISPV4),
				Dst:  netip.AddrPortFrom(probeV4, portProbeV4),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS: defaultRatePPS,
			ReplyTo: "ipv4-out",
		},
		{
			Name:   "ipv6-out",
			SendNS: probeNamespace,
			RecvNS: ispNamespace,
			Packet: runner.Packet{
				Src:  netip.AddrPortFrom(innerV6, portProbeV6),
				Dst:  netip.AddrPortFrom(ispV6, portISPV6),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				// NPTv6 leaves transport ports unchanged (RFC 6296 Section 6).
				Src:  netip.AddrPortFrom(translatedV6, portProbeV6),
				Dst:  netip.AddrPortFrom(ispV6, portISPV6),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS: defaultRatePPS,
			ReplyTo: "",
		},
		{
			Name:   "ipv6-in",
			SendNS: ispNamespace,
			RecvNS: probeNamespace,
			Packet: runner.Packet{
				// NPTv6 is stateless and translates inbound packets directly
				// (RFC 6296 Sections 1.2, 2.5, and 5).
				Src:  netip.AddrPortFrom(ispV6, portISPV6In),
				Dst:  netip.AddrPortFrom(translatedV6, portProbeV6In),
				TTL:  defaultSendTTL,
				DSCP: 0,
			},
			Expected: runner.Packet{
				Src:  netip.AddrPortFrom(ispV6, portISPV6In),
				Dst:  netip.AddrPortFrom(innerV6, portProbeV6In),
				TTL:  routedExpectTTL,
				DSCP: 0,
			},
			RatePPS: defaultRatePPS,
			ReplyTo: "",
		},
	}
}

// bf2CleanRestartPorts returns the xr11 ports.
// nic0 connects to BlueField-2 port p1, and nic1
// connects to p0.
func bf2CleanRestartPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       "nic0",
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			// The OpenFlow return rules in network.json send
			// packets to this address.
			MAC: "00:00:5e:00:53:01",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: nil,
			// BIRD installs the default routes. A static
			// default route hides a BGP withdrawal.
			Routes:    nil,
			Neighbors: nil,
		},
		{
			Namespace:  ispNamespace,
			Link:       "nic1",
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "",
			// The ISP link prefix is outside 2001:db8:10::/48.
			// Rule prefix-return sends all packets for that
			// translated prefix to p1.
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

func restartDaemonAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	if err := gatewayClient.RestartDaemon(ctx); err != nil {
		slog.Error("restart mwan-daemon failed", "err", err)

		return fmt.Errorf("restart mwan-daemon: %w", err)
	}

	if err := gatewayClient.WaitHealthy(ctx); err != nil {
		slog.Error("wait healthy after restart failed", "err", err)

		return fmt.Errorf("wait healthy after restart: %w", err)
	}

	return nil
}
