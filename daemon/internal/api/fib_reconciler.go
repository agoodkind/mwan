package api

import (
	"context"
	"log/slog"
	"sort"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/netif"
)

// configureBGPFIB attaches a kernel FIB built from the already-validated cfg
// before starting learned-route installation.
func configureBGPFIB(
	ctx context.Context,
	cfg *config.Config,
	speaker *ibgp.Speaker,
	log *slog.Logger,
) {
	if cfg.BGP.LearnedRouteIface == "" {
		return
	}

	fib := bgp.NewFIB(
		bgp.FIBConfig{
			Tables:           tablesFromConfig(cfg),
			InternalIface:    cfg.BGP.LearnedRouteIface,
			Metric:           0,
			Protocol:         netif.IBGPRouteProtocol,
			ResolveNextHop:   false,
			ProviderNextHops: true,
		},
		log,
	)
	speaker.SetFIB(fib)
	controller.StartIfaceMonitors(
		ctx,
		log,
		nlbackend.MonitorFactory(),
		"BGP next hops",
		[]string{cfg.BGP.LearnedRouteIface},
		cfg.Daemon.Connections,
		func(ctx context.Context, log *slog.Logger, event netif.Event) {
			if !affectsBGPNextHops(event) {
				return
			}

			if _, err := fib.Refresh(ctx); err != nil {
				log.WarnContext(ctx, "refresh BGP next hops", "error", err)
			}
		},
	)
}

func affectsBGPNextHops(event netif.Event) bool {
	switch event.Kind {
	case netif.EvResync, netif.EvLinkUp, netif.EvLinkDown:
		return true
	case netif.EvRouteAdded, netif.EvRouteDeleted:
		if event.Family != "inet6" || event.TableID != unix.RT_TABLE_MAIN {
			return false
		}

		return event.Protocol != netif.IBGPRouteProtocol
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
