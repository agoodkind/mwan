package wanroutes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

const bgpUnreachableMetric = 1024

// A lookup without a match in the provider table continues with the main
// table, where another provider's default route can match. The two routes
// cover every IPv6 destination. The provider table default reconciliation
// deletes default routes and does not delete these two routes.
func unreachableHalves() []string {
	return []string{"::/1", "8000::/1"}
}

func (m *Module) reconcileBGPTables(
	ctx context.Context,
	log *slog.Logger,
	current gateways,
	health netstate.HealthStates,
	translations map[string]wanstate.MemberTranslation,
) error {
	var reconcileErr error

	for _, wan := range m.cfg.WANs {
		if !familyConfigured(wan, familyV6) {
			continue
		}

		wanGateways := current[wan.Key()]
		ready := wan.requiresBGP() &&
			familyReady(wan, wanGateways, health, translations[wan.Key()], familyV6)
		err := m.reconcileBGPTable(ctx, log, wan, ready)
		if err == nil {
			err = m.backend.SetUnreachableRoutes(
				ctx,
				log,
				wan.TableID,
				bgpUnreachableMetric,
				netstate.EBGPRouteProtocol,
				unreachableHalves(),
				ready && wanGateways.V6 == "",
			)
		}

		if err != nil {
			m.excludeRouteFamily(current, wan.TableID, familyV6)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf("reconcile BGP routes table=%d: %w", wan.TableID, err),
			)
		}
	}

	return reconcileErr
}

func bgpTableRouteKey(route netstate.CurrentRoute) string {
	return fmt.Sprintf("%s metric %d via %s", route.Dest, route.Metric, route.Via)
}

func (m *Module) reconcileBGPTable(
	ctx context.Context,
	log *slog.Logger,
	wan WAN,
	ready bool,
) error {
	desired := make(map[string]bool)

	if ready {
		learned, err := m.backend.ListRoutes(
			ctx,
			log,
			familyV6,
			rtTableMain,
			netstate.EBGPRouteProtocol,
		)
		if err != nil {
			log.WarnContext(ctx, "wan.routes: main-table BGP route read failed", "err", err)

			return fmt.Errorf("list main-table BGP routes: %w", err)
		}

		for _, route := range learned {
			if route.Dev != wan.Iface || route.Dest == defaultDestination ||
				!slices.Contains(wan.BGPRouteMetrics, route.Metric) {
				continue
			}

			copied := netstate.RouteSpec{
				Family:   familyV6,
				Dest:     route.Dest,
				Via:      route.Via,
				Dev:      route.Dev,
				TableID:  wan.TableID,
				Metric:   route.Metric,
				Protocol: netstate.EBGPRouteProtocol,
			}
			if err := m.backend.SetTableRoute(ctx, log, copied, true); err != nil {
				log.WarnContext(
					ctx,
					"wan.routes: BGP route copy failed",
					"dest",
					route.Dest,
					"table_id",
					wan.TableID,
					"err",
					err,
				)

				return fmt.Errorf("install %s: %w", route.Dest, err)
			}

			desired[bgpTableRouteKey(route)] = true
		}
	}

	return m.pruneStaleBGPTableRoutes(ctx, log, wan, desired)
}

func (m *Module) pruneStaleBGPTableRoutes(
	ctx context.Context,
	log *slog.Logger,
	wan WAN,
	desired map[string]bool,
) error {
	installed, err := m.backend.ListRoutes(
		ctx,
		log,
		familyV6,
		wan.TableID,
		netstate.EBGPRouteProtocol,
	)
	if err != nil {
		log.WarnContext(
			ctx,
			"wan.routes: provider-table BGP route read failed",
			"table_id",
			wan.TableID,
			"err",
			err,
		)

		return fmt.Errorf("list provider-table BGP routes: %w", err)
	}

	for _, route := range installed {
		// The agent BGP route installer adds internal return routes on other devices.
		if route.Dev != wan.Iface || route.Type == rtnUnreachable ||
			desired[bgpTableRouteKey(route)] {
			continue
		}

		stale := netstate.RouteSpec{
			Family:   familyV6,
			Dest:     route.Dest,
			Via:      route.Via,
			Dev:      route.Dev,
			TableID:  wan.TableID,
			Metric:   route.Metric,
			Protocol: netstate.EBGPRouteProtocol,
		}
		if err := m.backend.SetTableRoute(ctx, log, stale, false); err != nil {
			log.WarnContext(
				ctx,
				"wan.routes: BGP route copy removal failed",
				"dest",
				route.Dest,
				"table_id",
				wan.TableID,
				"err",
				err,
			)

			return fmt.Errorf("remove %s: %w", route.Dest, err)
		}
	}

	return nil
}
