package wanroutes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/netstate"
)

func endpointDestination(wan WAN) string {
	return netip.PrefixFrom(wan.Tunnel.Remote, wan.Tunnel.Remote.BitLen()).String()
}

func endpointRoutes(cfg Config, current gateways) map[string]netstate.RouteSpec {
	routes := make(map[string]netstate.RouteSpec)

	for _, wan := range cfg.WANs {
		underlay, found := tunnelUnderlay(cfg, wan)
		if !found {
			continue
		}

		gateway := current[underlay.Key()].V4
		if gateway == "" {
			continue
		}

		routes[wan.Key()] = netstate.RouteSpec{
			Family:   familyV4,
			Dest:     endpointDestination(wan),
			Via:      gateway,
			Dev:      underlay.Iface,
			TableID:  underlay.TableID,
			Metric:   0,
			Protocol: netstate.TunnelEndpointRouteProtocol,
		}
	}

	return routes
}

var errEndpointRoutesRequireJournal = errors.New(
	"tunnel endpoint routes require the address ownership journal",
)

// Callers must lock the module.
func (m *Module) reconcileEndpointRoutes(
	ctx context.Context,
	log *slog.Logger,
	current gateways,
) error {
	desired := endpointRoutes(m.cfg, current)
	installed := make(map[string]netstate.RouteSpec, len(desired))
	watched := make(map[string]netstate.RouteSpec, len(desired))
	previous := m.endpointWatch
	m.endpointRoutes, m.endpointWatch = installed, watched
	var journal controller.TunnelEndpointRoutes
	if m.Env != nil {
		journal = m.Env.TunnelEndpointRoutes
	}

	if journal == nil {
		if len(desired) == 0 {
			return nil
		}

		return errEndpointRoutesRequireJournal
	}

	var reconcileErr error

	keep := make(map[string]bool, len(desired))
	for key, want := range desired {
		keep[key] = true
		if err := journal.EnsureTunnelEndpointRoute(ctx, log, key, want); err != nil {
			log.WarnContext(
				ctx,
				"wan.routes: tunnel endpoint route write failed",
				"table_id",
				want.TableID,
				"dest",
				want.Dest,
				"err",
				err,
			)
			reconcileErr = errors.Join(
				reconcileErr,
				fmt.Errorf(
					"install tunnel endpoint route table=%d dest=%s: %w",
					want.TableID,
					want.Dest,
					err,
				),
			)
			if last, known := previous[key]; known {
				watched[key] = last
			}

			continue
		}

		installed[key] = want
		watched[key] = want
	}

	if err := journal.ReleaseTunnelEndpointRoutes(ctx, log, keep); err != nil {
		log.WarnContext(ctx, "wan.routes: tunnel endpoint route removal failed", "err", err)
		reconcileErr = errors.Join(
			reconcileErr,
			fmt.Errorf("release tunnel endpoint routes: %w", err),
		)
	}

	return reconcileErr
}

func (m *Module) ownsEndpointRouteDeletion(event netstate.Event) bool {
	if event.Family != familyV4 || event.Protocol != netstate.TunnelEndpointRouteProtocol {
		return false
	}

	m.Lock()
	defer m.Unlock()

	for _, installed := range m.endpointWatch {
		if event.Iface == installed.Dev && event.TableID == installed.TableID &&
			event.Dest == installed.Dest &&
			event.Via == installed.Via &&
			event.Metric == installed.Metric {
			return true
		}
	}

	return false
}
