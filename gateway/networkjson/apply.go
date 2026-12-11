package networkjson

// The gateway combines WANCONFIG and TOML settings in its runtime configuration.

import (
	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/config"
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
	cfg.IfMgr.OVSDataplane = c.OVS != nil
	cfg.IfMgr.Firewall = c.Firewall

	cfg.IfMgr.HashMode = c.HashMode
	cfg.IfMgr.ReservedTables = c.ReservedTables
	cfg.IfMgr.WAN = c.WAN
	cfg.IfMgr.ConnectionIDs = c.ConnectionIDs
	cfg.IfMgr.ExplicitConnectionIDs = c.ExplicitConnectionIDs
	cfg.IfMgr.Connections = interfaceintent.CloneNativeBindings(c.Connections)

	if cfg.IfMgr.Modules.WAN != nil {
		section := *cfg.IfMgr.Modules.WAN
		cfg.IfMgr.Modules.WAN = &section
	} else {
		cfg.IfMgr.Modules.WAN = &config.IfMgrModulesWANSection{Routes: nil}
	}

	if cfg.IfMgr.Modules.WAN.Routes != nil {
		routes := *cfg.IfMgr.Modules.WAN.Routes
		cfg.IfMgr.Modules.WAN.Routes = &routes
	} else {
		cfg.IfMgr.Modules.WAN.Routes = &config.IfMgrWANRoutesSection{
			InternalInterfaces: nil,
			InternalNetworksV4: nil,
			HealthStateFile:    "",
		}
	}

	cfg.IfMgr.Modules.WAN.Routes.InternalInterfaces = c.InternalInterfaces
	cfg.IfMgr.Modules.WAN.Routes.InternalNetworksV4 = c.InternalNetworksV4

	if cfg.IfMgr.Modules.Health != nil {
		health := *cfg.IfMgr.Modules.Health
		cfg.IfMgr.Modules.Health = &health
	} else {
		cfg.IfMgr.Modules.Health = &config.IfMgrHealthSection{
			ObservationSettingsFile: "",
			StateFile:               "",
			MaxStateAge:             "",
			ProbeTimeoutMillis:      0,
			WAN:                     nil,
		}
	}

	cfg.IfMgr.Modules.Health.ProbeTimeoutMillis = c.ProbeTimeoutMillis
	cfg.IfMgr.Modules.Health.WAN = c.Health
}
