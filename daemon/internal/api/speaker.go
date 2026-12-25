package api

import (
	"fmt"
	"log/slog"
	"net/netip"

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

	for _, neighbor := range cfg.BGP.Neighbors {
		bgpCfg.Neighbors = append(bgpCfg.Neighbors, bgp.NeighborConfig{Address: neighbor.Address})
	}

	for _, neighbor := range cfg.BGP.NeighborsV6 {
		bgpCfg.NeighborsV6 = append(
			bgpCfg.NeighborsV6,
			bgp.NeighborConfig{Address: neighbor.Address},
		)
	}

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
