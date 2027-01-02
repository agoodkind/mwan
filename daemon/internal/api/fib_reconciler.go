package api

import (
	"context"
	"log/slog"
	"sort"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/netstate"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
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
			Protocol:         netstate.IBGPRouteProtocol,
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
		func(ctx context.Context, log *slog.Logger, event netstate.Event) {
			if !affectsBGPNextHops(event) {
				return
			}

			if _, err := fib.Refresh(ctx); err != nil {
				log.WarnContext(ctx, "refresh BGP next hops", "error", err)
			}
		},
	)
}

func affectsBGPNextHops(event netstate.Event) bool {
	switch event.Kind {
	case netstate.EvResync, netstate.EvLinkUp, netstate.EvLinkDown:
		return true
	case netstate.EvRouteAdded, netstate.EvRouteDeleted:
		if event.Family != "inet6" || event.TableID != unix.RT_TABLE_MAIN {
			return false
		}

		return event.Protocol != netstate.IBGPRouteProtocol
	case netstate.EvUnknown,
		netstate.EvAddrAdded,
		netstate.EvAddrDeleted,
		netstate.EvObservationStale,
		netstate.EvObservationFailed,
		netstate.EvUplinkReturned,
		netstate.EvNeighUpdated,
		netstate.EvNeighDeleted:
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
