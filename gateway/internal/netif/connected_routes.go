package netif

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"golang.org/x/sys/unix"
)

// ListConnectedIPv6Routes reads the main table's on-link routes for iface.
// It excludes default and link-local routes.
//
// Example:
//
//	connected, err := ListConnectedIPv6Routes(ctx, log, "lan0")
func ListConnectedIPv6Routes(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (map[netip.Prefix]CurrentRoute, error) {
	main, err := ListTableRoutes(ctx, log, "inet6", unix.RT_TABLE_MAIN)
	if err != nil {
		log.WarnContext(
			ctx,
			"list internal IPv6 connected routes",
			"error",
			err,
			"interface",
			iface,
		)

		return nil, fmt.Errorf("list IPv6 connected routes: %w", err)
	}

	connected := make(map[netip.Prefix]CurrentRoute)

	for _, route := range main {
		if route.Dev != iface || route.Via != "" || len(route.NextHops) > 1 ||
			route.Type != unix.RTN_UNICAST {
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
