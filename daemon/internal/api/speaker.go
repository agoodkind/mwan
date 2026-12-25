package api

import (
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

// BGPConfigFromConfig converts the daemon's BGP section into an ibgp speaker
// Config and validates dynamic neighbor prefixes.
//
// Callstack: start / reload > daemon > [bgp config]
//
// Called by:
//
//	newBGPSpeaker (speaker.go)
//	BGPRunner.ValidateReload / ApplyReload (service.go)
//
// What it does:
//  1. Maps ASN, router ID, timers, static peers,
//     announcements, and graceful restart settings.
//  2. Parses and masks dynamic neighbor prefixes.
//
// Example:
//
//	Dynamic neighbor "10.0.0.0/24" becomes masked
//	netip.Prefix 10.0.0.0/24 in bgp.Config.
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

func newBGPSpeaker(
	cfg *config.Config,
	preserved forwarding.State,
	log *slog.Logger,
) (*ibgp.Speaker, error) {
	bgpCfg, err := BGPConfigFromConfig(cfg, preserved, log)
	if err != nil {
		return nil, err
	}

	return ibgp.New(bgpCfg, log), nil
}
