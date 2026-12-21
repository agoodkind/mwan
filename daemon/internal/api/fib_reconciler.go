package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/networkload"
)

const staleSweepReconcileInterval = time.Minute

var errStaleSweepPanic = errors.New("BGP stale sweep panic")

type staleSweeper interface {
	SweepStale(ctx context.Context) error
}

type staleSweepTicker struct {
	channel <-chan time.Time
	stop    func()
}

func (t staleSweepTicker) Channel() <-chan time.Time {
	return t.channel
}

func (t staleSweepTicker) Stop() {
	if t.stop != nil {
		t.stop()
	}
}

type staleSweepClock interface {
	NewTicker(interval time.Duration) staleSweepTicker
}

type realStaleSweepClock struct{}

func (realStaleSweepClock) NewTicker(interval time.Duration) staleSweepTicker {
	ticker := time.NewTicker(interval)

	return staleSweepTicker{
		channel: ticker.C,
		stop:    ticker.Stop,
	}
}

type staleSweepReconciler struct {
	sweeper staleSweeper
	clock   staleSweepClock
	log     *slog.Logger
}

// configureBGPFIB loads provider routing tables before starting route
// installation.
func configureBGPFIB(
	ctx context.Context,
	cfg *config.Config,
	speaker *ibgp.Speaker,
	log *slog.Logger,
	networkPath string,
	schemaDir string,
) error {
	if err := networkload.ApplyFrom(cfg, networkPath, schemaDir); err != nil {
		log.ErrorContext(
			ctx,
			"network configuration unusable, BGP route installer cannot own the per-provider tables",
			"path",
			networkPath,
			"schema_dir",
			schemaDir,
			"error",
			err,
		)

		return fmt.Errorf("load network configuration: %w", err)
	}

	if cfg.BGP.LearnedRouteIface == "" {
		return nil
	}

	staticRoutes := configuredInternalRoutes(cfg)
	fib := bgp.NewFIB(
		bgp.FIBConfig{
			Tables:              tablesFromConfig(cfg),
			InternalIface:       cfg.BGP.LearnedRouteIface,
			Metric:              0,
			ResolveNextHop:      false,
			ProviderNextHops:    true,
			ProtectedMainRoutes: staticRoutes,
		},
		log,
	)
	speaker.SetFIB(fib)
	controller.StartIfaceMonitors(
		ctx,
		log,
		"BGP next hops",
		[]string{cfg.BGP.LearnedRouteIface},
		cfg.Daemon.Connections,
		func(ctx context.Context, log *slog.Logger, event netif.Event) {
			if !affectsBGPNextHops(event, staticRoutes) {
				return
			}

			if _, err := fib.Refresh(ctx); err != nil {
				log.WarnContext(ctx, "refresh BGP next hops", "error", err)
			}
		},
	)
	startStaleSweepReconciler(ctx, speaker, log, realStaleSweepClock{})

	return nil
}

func affectsBGPNextHops(event netif.Event, staticRoutes []netif.OwnedRoute) bool {
	switch event.Kind {
	case netif.EvResync, netif.EvLinkUp, netif.EvLinkDown:
		return true
	case netif.EvRouteAdded, netif.EvRouteDeleted:
		if event.Family != "inet6" || event.TableID != unix.RT_TABLE_MAIN {
			return false
		}

		if event.Protocol != unix.RTPROT_BGP {
			return true
		}

		for _, route := range staticRoutes {
			if route.Destination.String() == event.Dest {
				return true
			}
		}

		return false
	case netif.EvUnknown,
		netif.EvAddrAdded,
		netif.EvAddrDeleted,
		netif.EvObservationStale,
		netif.EvObservationFailed,
		netif.EvUplinkReturned,
		netif.EvNeighUpdated,
		netif.EvNeighDeleted:
		return false
	default:
		return false
	}
}

func configuredInternalRoutes(cfg *config.Config) []netif.OwnedRoute {
	var routes []netif.OwnedRoute

	for _, connection := range cfg.Daemon.Connections {
		if connection.Name != cfg.BGP.LearnedRouteIface || connection.IPv6 == nil {
			continue
		}

		routes = append(routes, netif.OwnedRoutesFromIntent(connection.IPv6.Routes)...)
		if connection.IPv6.Gateway.IsValid() {
			var metric uint32
			if connection.IPv6.RouteMetric != nil {
				metric = *connection.IPv6.RouteMetric
			}

			routes = append(
				routes,
				netif.OwnedRoute{
					Destination: netip.PrefixFrom(netip.IPv6Unspecified(), 0),
					Gateway:     connection.IPv6.Gateway,
					Metric:      metric,
				},
			)
		}
	}

	return routes
}

func startStaleSweepReconciler(
	ctx context.Context,
	sweeper staleSweeper,
	log *slog.Logger,
	clock staleSweepClock,
) {
	reconciler := staleSweepReconciler{sweeper: sweeper, clock: clock, log: log}
	go func() {
		// Last resort only: each tick recovers its own sweep panic in
		// sweep(), so this catches nothing short of a loop-level failure.
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(
					ctx,
					"BGP stale sweep reconciler crashed",
					"error",
					fmt.Errorf("%w: %v", errStaleSweepPanic, recovered),
				)
			}
		}()
		reconciler.run(ctx)
	}()
}

func (r staleSweepReconciler) run(ctx context.Context) {
	ticker := r.clock.NewTicker(staleSweepReconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.Channel():
			r.sweep(ctx)
		}
	}
}

func (r staleSweepReconciler) sweep(ctx context.Context) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.log.ErrorContext(
				ctx,
				"BGP stale sweep reconcile panic",
				"error",
				fmt.Errorf("%w: %v", errStaleSweepPanic, recovered),
			)
		}
	}()

	if err := r.sweeper.SweepStale(ctx); err != nil {
		r.log.ErrorContext(ctx, "reconcile BGP stale routes", "error", err)
	}
}

func tablesFromConfig(cfg *config.Config) []int {
	wanNames := make([]string, 0, len(cfg.Daemon.WAN))

	for wanName := range cfg.Daemon.WAN {
		wanNames = append(wanNames, wanName)
	}

	sort.Strings(wanNames)

	tables := make([]int, 0, 1+len(wanNames))
	tables = append(tables, unix.RT_TABLE_MAIN)

	for _, wanName := range wanNames {
		tables = append(tables, cfg.Daemon.WAN[wanName].TableID)
	}

	return tables
}
