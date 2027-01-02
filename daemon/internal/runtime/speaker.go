package runtime

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"sync"

	"golang.org/x/sys/unix"

	coreapi "goodkind.io/mwan/core/api"
	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/daemon/internal/backends/gobgp"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

type bgpSpeakerHandle struct {
	mu      sync.Mutex
	speaker *bgp.Speaker
	cfg     bgp.Config
	log     *slog.Logger
}

func newBGPSpeaker(
	ctx context.Context,
	cfg *config.Config,
	preserved forwarding.State,
	log *slog.Logger,
) (*bgpSpeakerHandle, error) {
	if !cfg.BGP.Enabled {
		return nil, nil
	}

	bgpCfg, err := BGPConfigFromConfig(cfg, preserved, log)
	if err != nil {
		return nil, err
	}

	speaker := bgp.NewSpeaker(
		bgpCfg,
		log,
		bgp.SpeakerDependencies{
			Speaker: gobgp.NewSpeaker(log),
			Alerts:  nil,
			Clock:   bgp.SystemClock{},
		},
	)
	configureBGPFIB(ctx, cfg, speaker, log)
	if err := speaker.Start(ctx); err != nil {
		log.ErrorContext(ctx, "start BGP speaker failed", "err", err)

		return nil, fmt.Errorf("start BGP speaker: %w", err)
	}

	return &bgpSpeakerHandle{
		mu:      sync.Mutex{},
		speaker: speaker,
		cfg:     bgpCfg,
		log:     log,
	}, nil
}

// BGPConfigFromConfig converts the daemon's BGP section into a core/bgp speaker
// Config and validates dynamic neighbor prefixes and BFD timers.
//
// Runtime startup and reload call BGPConfigFromConfig before creating or
// updating the internal BGP speaker.
//
// Example:
//
//	Invalid dynamic_bfd timers return a wrapped validation error before
//	any GoBGP server starts.
func BGPConfigFromConfig(
	cfg *config.Config,
	preserved forwarding.State,
	log *slog.Logger,
) (bgp.Config, error) {
	bgpCfg := bgp.Config{
		Enabled:                 cfg.BGP.Enabled,
		RequireReady:            true,
		ASN:                     cfg.BGP.ASN,
		RouterID:                cfg.BGP.RouterID,
		NextHopV6:               cfg.BGP.NextHopV6,
		KeepaliveSeconds:        cfg.BGP.KeepaliveSeconds,
		HoldSeconds:             cfg.BGP.HoldSeconds,
		ListenPort:              cfg.BGP.ListenPort,
		Neighbors:               nil,
		NeighborsV6:             nil,
		DynamicNeighborPrefixes: nil,
		DynamicBFD:              cloneBFDTimers(cfg.BGP.DynamicBFD),
		LearnedRouteIface:       cfg.BGP.LearnedRouteIface,
		Announce: bgp.AnnounceConfig{
			IPv4: cfg.BGP.Announce.IPv4,
			IPv6: cfg.BGP.Announce.IPv6,
		},
		GracefulRestart: bgp.GracefulRestartConfig{
			Enabled:             cfg.BGP.GracefulRestart.Enabled,
			RestartTime:         cfg.BGP.GracefulRestart.RestartTime,
			NotificationEnabled: cfg.BGP.GracefulRestart.NotificationEnabled,
		},
		PreservedForwarding: preserved,
	}

	if cfg.BGP.DynamicBFD != nil {
		if err := cfg.BGP.DynamicBFD.Validate(); err != nil {
			if log != nil {
				log.Error("validate BGP dynamic_bfd failed", "error", err)
			}

			return bgp.Config{}, fmt.Errorf("validate BGP dynamic_bfd: %w", err)
		}
	}

	neighbors, err := buildNeighborConfigs(cfg.BGP.Neighbors, "ipv4", log)
	if err != nil {
		return bgp.Config{}, err
	}

	neighborsV6, err := buildNeighborConfigs(cfg.BGP.NeighborsV6, "ipv6", log)
	if err != nil {
		return bgp.Config{}, err
	}

	bgpCfg.Neighbors = neighbors
	bgpCfg.NeighborsV6 = neighborsV6

	for _, prefixText := range cfg.BGP.DynamicNeighbors {
		prefix, err := netip.ParsePrefix(prefixText)
		if err != nil {
			if log != nil {
				log.Error(
					"parse BGP dynamic neighbor failed",
					"dynamic_neighbor",
					prefixText,
					"error",
					err,
				)
			}

			return bgp.Config{}, fmt.Errorf("parse BGP dynamic neighbor %q: %w", prefixText, err)
		}

		bgpCfg.DynamicNeighborPrefixes = append(bgpCfg.DynamicNeighborPrefixes, prefix.Masked())
	}

	return bgpCfg, nil
}

func buildNeighborConfigs(
	neighbors []config.BGPNeighbor,
	family string,
	log *slog.Logger,
) ([]bgp.NeighborConfig, error) {
	result := make([]bgp.NeighborConfig, 0, len(neighbors))
	for index, neighbor := range neighbors {
		if neighbor.BFD != nil {
			if err := neighbor.BFD.Validate(); err != nil {
				if log != nil {
					log.Error(
						"validate BGP neighbor BFD failed",
						"family",
						family,
						"index",
						index,
						"peer",
						neighbor.Address,
						"error",
						err,
					)
				}

				return nil, fmt.Errorf(
					"validate BGP %s neighbor %q BFD: %w",
					family,
					neighbor.Address,
					err,
				)
			}
		}

		result = append(
			result,
			bgp.NeighborConfig{
				Address:   neighbor.Address,
				Interface: neighbor.Interface,
				BFD:       cloneBFDTimers(neighbor.BFD),
			},
		)
	}

	return result, nil
}

func cloneBFDTimers(timers *bfd.Timers) *bfd.Timers {
	if timers == nil {
		return nil
	}

	copied := *timers

	return &copied
}

func configureBGPFIB(
	ctx context.Context,
	cfg *config.Config,
	speaker *bgp.Speaker,
	log *slog.Logger,
) {
	if cfg.BGP.LearnedRouteIface == "" {
		return
	}

	adapter := nlbackend.NewBGPFIBAdapter()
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
		adapter,
		adapter,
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

			if err := fib.Refresh(ctx); err != nil {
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

func (h *bgpSpeakerHandle) SetRouteSink(sink bgpsession.LearnedRouteSink) {
	h.mu.Lock()
	speaker := h.speaker
	h.mu.Unlock()

	if speaker != nil {
		speaker.SetRouteSink(sink)
	}
}

func (h *bgpSpeakerHandle) SetAlerts(notify.Notifier) {}

func (h *bgpSpeakerHandle) Peers(ctx context.Context) ([]bgp.PeerState, error) {
	status, err := h.speaker.Status(ctx)
	if err != nil {
		h.log.WarnContext(ctx, "read BGP peer status failed", "err", err)

		return nil, fmt.Errorf("read BGP peer status: %w", err)
	}

	return status.Peers, nil
}

func (h *bgpSpeakerHandle) Status(ctx context.Context) coreapi.BGPStatus {
	status, err := h.speaker.Status(ctx)
	if err != nil {
		return coreapi.BGPStatus{
			Announcing:   false,
			AnnouncingV4: false,
			AnnouncingV6: false,
			Peers:        nil,
		}
	}

	peers := make([]coreapi.BGPPeerStatus, len(status.Peers))
	for index, peer := range status.Peers {
		peers[index] = coreapi.BGPPeerStatus{
			Address:     peer.Address,
			AFI:         peer.AFI,
			State:       peer.State,
			Established: peer.Established,
			UpSince:     peer.UpSince,
		}
	}

	return coreapi.BGPStatus{
		Announcing:   status.Announcing,
		AnnouncingV4: status.AnnouncingV4,
		AnnouncingV6: status.AnnouncingV6,
		Peers:        peers,
	}
}

func (h *bgpSpeakerHandle) IsEstablished(ctx context.Context) bool {
	status := h.Status(ctx)
	for _, peer := range status.Peers {
		if peer.Established {
			return true
		}
	}

	return false
}

func (h *bgpSpeakerHandle) AnnounceDefault() error {
	return h.SetDefaultAnnouncements(len(h.cfg.Announce.IPv4) > 0, len(h.cfg.Announce.IPv6) > 0)
}

func (h *bgpSpeakerHandle) WithdrawDefault() error {
	return h.SetDefaultAnnouncements(false, false)
}

func (h *bgpSpeakerHandle) SetDefaultAnnouncements(ipv4, ipv6 bool) error {
	statusV4 := forwarding.StatusDown
	if ipv4 {
		statusV4 = forwarding.StatusUp
	}

	statusV6 := forwarding.StatusDown
	if ipv6 {
		statusV6 = forwarding.StatusUp
	}

	if err := h.speaker.ReconcileForwarding(context.Background(), statusV4, statusV6); err != nil {
		h.log.Warn("set default BGP announcements failed", "ipv4", ipv4, "ipv6", ipv6, "err", err)

		return fmt.Errorf("set default BGP announcements: %w", err)
	}

	return nil
}

func (h *bgpSpeakerHandle) ReconcileForwarding(
	ctx context.Context,
	ipv4 forwarding.Status,
	ipv6 forwarding.Status,
) error {
	if err := h.speaker.ReconcileForwarding(ctx, ipv4, ipv6); err != nil {
		h.log.WarnContext(ctx, "reconcile BGP forwarding failed", "err", err)

		return fmt.Errorf("reconcile BGP forwarding: %w", err)
	}

	return nil
}

func (h *bgpSpeakerHandle) Reload(_ context.Context, nextCfg bgp.Config) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if err := bgp.ValidateGlobalReloadUnchanged(h.cfg, nextCfg); err != nil {
		h.log.Warn("validate BGP reload unchanged failed", "err", err)

		return fmt.Errorf("validate BGP reload: %w", err)
	}

	h.cfg = nextCfg

	return nil
}

func (h *bgpSpeakerHandle) Stop(ctx context.Context) error {
	if err := h.speaker.Stop(ctx, h.cfg.GracefulRestart.Enabled); err != nil {
		h.log.WarnContext(ctx, "stop BGP speaker failed", "err", err)

		return fmt.Errorf("stop BGP speaker: %w", err)
	}

	return nil
}
