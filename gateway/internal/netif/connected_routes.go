package netif

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"
)

// ListConnectedIPv6Routes reads IPv6 routes for networks that connect
// directly to a selected interface.
//
// WAN routing copies 2001:db8:10::/64 into provider tables. A route
// through fe80::2 stays in Linux's main table.
//
//	2001:db8:10::/64 dev lan0
//	2001:db8:c::/64 via fe80::2 dev lan0
func ListConnectedIPv6Routes(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (map[netip.Prefix]CurrentRoute, error) {
	return listIPv6Routes(ctx, log, iface, true)
}

// ListInternalIPv6Routes reads routes to networks on an internal link
// or behind a router on that link. It skips default and link-local routes.
//
// Mwan classifies packets from 2001:db8:10::2 on lan0 and from
// 2001:db8:c::2 behind fe80::2 using these two routes.
//
//	2001:db8:10::/64 dev lan0
//	2001:db8:c::/64 via fe80::2 dev lan0
func ListInternalIPv6Routes(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (map[netip.Prefix]CurrentRoute, error) {
	return listIPv6Routes(ctx, log, iface, false)
}

func listIPv6Routes(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	onLinkOnly bool,
) (map[netip.Prefix]CurrentRoute, error) {
	main, err := ListTableRoutes(ctx, log, "inet6", unix.RT_TABLE_MAIN)
	if err != nil {
		log.WarnContext(ctx, "list internal IPv6 routes", "error", err, "interface", iface)

		return nil, fmt.Errorf("list internal IPv6 routes: %w", err)
	}

	connected := make(map[netip.Prefix]CurrentRoute)

	for _, route := range main {
		if route.Type != unix.RTN_UNICAST {
			continue
		}

		if len(route.NextHops) > 1 {
			hop := slices.IndexFunc(
				route.NextHops,
				func(hop RouteNextHop) bool {
					return hop.Dev == iface
				},
			)
			if onLinkOnly || hop < 0 {
				continue
			}

			route.Dev = iface
			route.Via = route.NextHops[hop].Via
		} else if route.Dev != iface || (onLinkOnly && route.Via != "") {
			continue
		}

		prefix, parseErr := netip.ParsePrefix(route.Dest)
		if parseErr != nil || prefix.Bits() == 0 || prefix.Addr().IsLinkLocalUnicast() {
			continue
		}

		if previous, known := connected[prefix]; !known || route.Metric < previous.Metric {
			connected[prefix] = route
		}
	}

	return connected, nil
}
