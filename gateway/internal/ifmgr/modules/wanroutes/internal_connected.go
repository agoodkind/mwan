package wanroutes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/gateway/internal/netif"
)

// The kernel keeps connected routes in the main table.
const internalConnectedProtocol = 148

func reconcileConnectedRoutes(ctx context.Context, log *slog.Logger, cfg Config) error {
	connected, err := netif.ListConnectedIPv6Routes(ctx, log, cfg.InternalIface)
	if err != nil {
		log.WarnContext(ctx, "read connected routes for WAN tables", "error", err)

		return fmt.Errorf("read connected routes for WAN tables: %w", err)
	}

	var reconcileErr error

	for _, wan := range cfg.WANs {
		if wan.TranslationV6 == nil {
			continue
		}

		if err := reconcileConnectedTable(
			ctx,
			log,
			cfg.InternalIface,
			wan.TableID,
			connected,
		); err != nil {
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf(
					"reconcile internal IPv6 connected routes in table %d: %w",
					wan.TableID,
					err,
				),
			)
		}
	}

	return reconcileErr
}

func reconcileConnectedTable(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	table int,
	connected map[netip.Prefix]netif.CurrentRoute,
) error {
	current, err := netif.ListTableRoutes(ctx, log, familyV6, table)
	if err != nil {
		log.WarnContext(ctx, "read WAN routes", "table", table, "error", err)

		return fmt.Errorf("read WAN table %d: %w", table, err)
	}

	owned := make(map[netif.RouteSpec]bool)
	existing := make(map[string]netif.CurrentRoute)

	for _, route := range current {
		if route.Protocol == internalConnectedProtocol && route.Dev == iface && route.Via == "" {
			owned[connectedRouteSpec(route, table)] = true

			continue
		}

		if previous, known := existing[route.Dest]; !known || route.Metric < previous.Metric {
			existing[route.Dest] = route
		}
	}

	var reconcileErr error

	for _, route := range connected {
		if other, found := existing[route.Dest]; found && other.Metric <= route.Metric {
			continue
		}

		want := connectedRouteSpec(route, table)
		if owned[want] {
			delete(owned, want)

			continue
		}

		if err := netif.ReconcileTableRoute(ctx, log, want); err != nil {
			reconcileErr = errors.Join(reconcileErr, err)
		}
	}

	for stale := range owned {
		if err := netif.DeleteTableRoute(ctx, log, stale); err != nil {
			reconcileErr = errors.Join(reconcileErr, err)
		}
	}

	return reconcileErr
}

func connectedRouteSpec(route netif.CurrentRoute, tableID int) netif.RouteSpec {
	return netif.RouteSpec{
		Family:   familyV6,
		Dest:     route.Dest,
		Via:      "",
		Dev:      route.Dev,
		TableID:  tableID,
		Metric:   route.Metric,
		Protocol: internalConnectedProtocol,
	}
}
