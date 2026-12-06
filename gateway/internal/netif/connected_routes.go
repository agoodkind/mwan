package netif

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"golang.org/x/sys/unix"
)

// ListConnectedIPv6Routes reads the main table's on-link IPv6 routes.
//
// WAN routing uses those routes to copy directly connected networks into
// provider tables. With these routes on lan0, it copies 2001:db8:10::/64.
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

// ListInternalIPv6Routes reads specific IPv6 routes through the internal link.
//
// Steering uses both of these routes to mark traffic from hosts on lan0
// and hosts behind its downstream router.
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
		if route.Dev != iface || len(route.NextHops) > 1 ||
			route.Type != unix.RTN_UNICAST || (onLinkOnly && route.Via != "") {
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
