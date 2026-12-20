package networkjson

// The gateway combines WANCONFIG and TOML settings in its runtime configuration.

import (
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
)

// Apply writes WANCONFIG values into the runtime configuration.
//
// The health and route sections keep the filesystem paths supplied by TOML.
// Apply clones interface settings before assigning them to the runtime.
//
//	loaded.Apply(&cfg)
//	// Effect:
//	// Copies WANCONFIG settings into cfg while keeping TOML file paths.
func (c *Config) Apply(cfg *config.Config) {
	cfg.Daemon.OVSDataplane = c.OVS != nil
	cfg.Daemon.Firewall = c.Firewall

	cfg.Daemon.HashMode = c.HashMode
	cfg.Daemon.ReservedTables = c.ReservedTables
	cfg.Daemon.WAN = c.WAN
	cfg.Daemon.ConnectionIDs = c.ConnectionIDs
	cfg.Daemon.ExplicitConnectionIDs = c.ExplicitConnectionIDs
	cfg.Daemon.Connections = interfaceintent.CloneNativeBindings(c.Connections)

	if cfg.Daemon.Modules.WAN != nil {
		section := *cfg.Daemon.Modules.WAN
		cfg.Daemon.Modules.WAN = &section
	} else {
		cfg.Daemon.Modules.WAN = &config.DaemonModulesWANSection{Routes: nil}
	}

	if cfg.Daemon.Modules.WAN.Routes != nil {
		routes := *cfg.Daemon.Modules.WAN.Routes
		cfg.Daemon.Modules.WAN.Routes = &routes
	} else {
		cfg.Daemon.Modules.WAN.Routes = &config.DaemonWANRoutesSection{
			InternalInterfaces: nil,
			InternalNetworksV4: nil,
			HealthStateFile:    "",
		}
	}

	cfg.Daemon.Modules.WAN.Routes.InternalInterfaces = c.InternalInterfaces
	cfg.Daemon.Modules.WAN.Routes.InternalNetworksV4 = c.InternalNetworksV4

	if cfg.Daemon.Modules.Health != nil {
		health := *cfg.Daemon.Modules.Health
		cfg.Daemon.Modules.Health = &health
	} else {
		cfg.Daemon.Modules.Health = &config.DaemonHealthSection{
			ObservationSettingsFile: "",
			StateFile:               "",
			MaxStateAge:             "",
			ProbeTimeoutMillis:      0,
			WAN:                     nil,
		}
	}

	cfg.Daemon.Modules.Health.ProbeTimeoutMillis = c.ProbeTimeoutMillis
	cfg.Daemon.Modules.Health.WAN = c.Health
}
