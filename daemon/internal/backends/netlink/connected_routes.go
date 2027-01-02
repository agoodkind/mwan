package netlink

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/core/netstate"

	"golang.org/x/sys/unix"
)

// ListInternalIPv6Routes reads IPv6 routes for networks on an internal link
// or behind a router on that link. It skips default and link-local routes.
//
// If Linux's main table routes 2001:db8:c::/64 via fe80::2 on toroute,
// mwan can mark packets from 2001:db8:c::2 before forwarding them over
// a WAN.
//
//	2001:db8:c::/64 via fe80::2 dev toroute
func ListInternalIPv6Routes(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (map[netip.Prefix]netstate.CurrentRoute, error) {
	return listInternalRoutes(ctx, log, "inet6", []string{iface}, false)
}

// ListConnectedRoutes reads routes to networks that connect directly to
// selected interfaces. It skips default and link-local routes.
//
// If lan0 has 192.0.2.1/29, WAN routing can copy its connected route for
// 192.0.2.0/29 into provider tables.
//
//	192.0.2.0/29 dev lan0 scope link
func ListConnectedRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	interfaces []string,
) (map[netip.Prefix]netstate.CurrentRoute, error) {
	return listInternalRoutes(ctx, log, family, interfaces, true)
}

func listInternalRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	interfaces []string,
	onLinkOnly bool,
) (map[netip.Prefix]netstate.CurrentRoute, error) {
	main, err := ListTableRoutes(ctx, log, family, unix.RT_TABLE_MAIN)
	if err != nil {
		log.WarnContext(ctx, "list internal routes", "error", err, "interfaces", interfaces)

		return nil, fmt.Errorf("list internal routes: %w", err)
	}

	routes := make(map[netip.Prefix]netstate.CurrentRoute)

	for _, route := range main {
		if route.Type != unix.RTN_UNICAST {
			continue
		}

		if len(route.NextHops) > 1 {
			firstInternal := slices.IndexFunc(
				route.NextHops,
				func(hop netstate.RouteNextHop) bool {
					return slices.Contains(interfaces, hop.Dev)
				},
			)
			if onLinkOnly || firstInternal < 0 {
				continue
			}

			route.Dev = route.NextHops[firstInternal].Dev
			route.Via = route.NextHops[firstInternal].Via
		} else if !slices.Contains(interfaces, route.Dev) || (onLinkOnly && route.Via != "") {
			continue
		}

		prefix, parseErr := netip.ParsePrefix(route.Dest)
		if parseErr != nil || prefix.Bits() == 0 || prefix.Addr().IsLinkLocalUnicast() {
			continue
		}

		if previous, known := routes[prefix]; !known || route.Metric < previous.Metric {
			routes[prefix] = route
		}
	}

	return routes, nil
}
