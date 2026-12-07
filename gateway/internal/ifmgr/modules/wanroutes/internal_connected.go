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

var errUncoveredInternalIPv4Network = errors.New(
	"no directly connected route covers internal-network-v4",
)

func (m *Module) reconcileConnectedRoutes(
	ctx context.Context,
	log *slog.Logger,
	current gateways,
) error {
	var reconcileErr error

	for _, family := range []string{familyV4, familyV6} {
		connected, readErr := netif.ListConnectedRoutes(
			ctx,
			log,
			family,
			[]string{m.cfg.InternalIface},
		)
		if readErr != nil {
			log.WarnContext(ctx, "read internal connected routes", "family", family, "err", readErr)
		}

		var missingErr error
		if readErr == nil && family == familyV4 {
			connected, missingErr = selectInternalIPv4Routes(
				ctx,
				log,
				[]string{m.cfg.InternalNetV4},
				connected,
			)
		}

		reconcileErr = errors.Join(reconcileErr, readErr, missingErr)

		for _, wan := range m.cfg.WANs {
			if !familyConfigured(wan, family) {
				continue
			}

			var tableErr error
			if readErr == nil {
				tableErr = reconcileConnectedTable(ctx, log, family, wan.TableID, connected)
				reconcileErr = errors.Join(reconcileErr, tableErr)
			}

			if family == familyV4 && (readErr != nil || missingErr != nil || tableErr != nil) {
				gateway := current[wan.Key()]
				gateway.internalV4Unavailable = true
				current[wan.Key()] = gateway
			}
		}
	}

	return reconcileErr
}

func selectInternalIPv4Routes(
	ctx context.Context,
	log *slog.Logger,
	networks []string,
	connected map[netip.Prefix]netif.CurrentRoute,
) (map[netip.Prefix]netif.CurrentRoute, error) {
	internal := make(map[netip.Prefix]netif.CurrentRoute, len(networks))
	var missingErr error

	for _, network := range networks {
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			log.WarnContext(ctx, "invalid internal IPv4 network", "network", network, "err", err)
			missingErr = errors.Join(
				missingErr,
				fmt.Errorf("parse internal-network-v4 %q: %w", network, err),
			)

			continue
		}

		prefix = prefix.Masked()

		var selected netip.Prefix
		var route netif.CurrentRoute

		for candidate, current := range connected {
			if candidate.Bits() <= prefix.Bits() && candidate.Bits() > selected.Bits() &&
				candidate.Contains(prefix.Addr()) {
				selected = candidate
				route = current
			}
		}

		if !selected.IsValid() {
			log.WarnContext(
				ctx,
				"internal IPv4 network lacks a covering connected route",
				"network",
				prefix,
			)
			missingErr = errors.Join(
				missingErr,
				fmt.Errorf("%w %s", errUncoveredInternalIPv4Network, prefix),
			)

			continue
		}

		route.Dest = prefix.String()
		internal[prefix] = route
	}

	return internal, missingErr
}

func reconcileConnectedTable(
	ctx context.Context,
	log *slog.Logger,
	family string,
	table int,
	connected map[netip.Prefix]netif.CurrentRoute,
) error {
	current, err := netif.ListTableRoutes(ctx, log, family, table)
	if err != nil {
		log.WarnContext(ctx, "read WAN routes", "table", table, "error", err)

		return fmt.Errorf("read WAN table %d: %w", table, err)
	}

	owned := make(map[netif.RouteSpec]bool)
	existing := make(map[string]netif.CurrentRoute)

	for _, route := range current {
		if route.Protocol == internalConnectedProtocol && route.Via == "" {
			owned[connectedRouteSpec(route, family, table)] = true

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

		want := connectedRouteSpec(route, family, table)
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

func connectedRouteSpec(route netif.CurrentRoute, family string, tableID int) netif.RouteSpec {
	return netif.RouteSpec{
		Family:   family,
		Dest:     route.Dest,
		Via:      "",
		Dev:      route.Dev,
		TableID:  tableID,
		Metric:   route.Metric,
		Protocol: internalConnectedProtocol,
	}
}
