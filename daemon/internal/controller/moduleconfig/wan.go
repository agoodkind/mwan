package moduleconfig

// WANRefs pairs configured WAN entries with their connection intent into a
// WANInputs value. addWANRoleConfigs reads the selected module map and populates
// module configurations for health, bgp.sessions, and the kernel-only modules
// wan.routes, steering, and npt by calling HealthConfig, buildBGPSessionsConfig,
// buildWANRoutesConfig, buildSteeringConfig, and buildNPTConfig.

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/links"
	"goodkind.io/mwan/daemon/internal/controller/modules/npt"
	"goodkind.io/mwan/daemon/internal/controller/modules/steering"
	"goodkind.io/mwan/daemon/internal/controller/modules/wanroutes"
)

func addWANRoleConfigs(
	moduleConfigs controller.ModuleConfigSet,
	want map[string]bool,
	daemonCfg config.DaemonSection,
) error {
	shared := WANRefs(daemonCfg)
	var routesSection *config.DaemonWANRoutesSection
	if daemonCfg.Modules.WAN != nil {
		routesSection = daemonCfg.Modules.WAN.Routes
	}

	if want["links"] {
		linksConfig := links.Config{Connections: daemonCfg.Connections, StateFile: ""}
		if daemonCfg.Modules.Links != nil {
			linksConfig.StateFile = daemonCfg.Modules.Links.StateFile
		}

		moduleConfigs["links"] = linksConfig
	}

	if want["autoconfiguration"] {
		moduleConfigs["autoconfiguration"] = buildAutoconfigurationConfig(daemonCfg)
	}

	if want["resolver"] {
		moduleConfigs["resolver"] = buildResolverConfig(daemonCfg)
	}

	if want["addresses"] {
		addressesConfig, err := buildAddressesConfig(daemonCfg)
		if err != nil {
			return err
		}

		moduleConfigs["addresses"] = addressesConfig
	}

	healthConfig, err := HealthConfig(shared, daemonCfg.Modules.Health)
	if err != nil {
		return err
	}

	moduleConfigs["health"] = healthConfig

	if want["wan.routes"] {
		wanRoutesConfig, err := buildWANRoutesConfig(shared, routesSection)
		if err != nil {
			return err
		}

		moduleConfigs["wan.routes"] = wanRoutesConfig
	}

	if want["steering"] {
		steeringConfig, err := buildSteeringConfig(shared, daemonCfg, routesSection)
		if err != nil {
			return err
		}

		moduleConfigs["steering"] = steeringConfig
	}

	if want["npt"] {
		moduleConfigs["npt"] = buildNPTConfig(shared)
	}

	if want["bgp_sessions"] {
		moduleConfigs["bgp_sessions"] = buildBGPSessionsConfig(
			shared,
			daemonCfg.Modules.BGPSessions,
			daemonCfg.Connections,
			daemonCfg.OVSDataplane,
		)
	}

	if want["firewall"] {
		moduleConfigs["firewall"] = daemonCfg.Firewall
	}

	return nil
}

func buildSteeringConfig(
	shared WANInputs,
	daemonCfg config.DaemonSection,
	section *config.DaemonWANRoutesSection,
) (steering.Config, error) {
	cfg := steering.Config{
		InternalInterfaces: nil,
		InternalNetworksV4: nil,
		HashMode:           daemonCfg.HashMode,
		HealthStateFile:    "",
		Members:            nil,
		FilterPolicies:     buildSteeringFilterPolicies(daemonCfg),
	}
	if section == nil {
		return cfg, nil
	}

	cfg.InternalInterfaces = section.InternalInterfaces
	cfg.InternalNetworksV4 = section.InternalNetworksV4
	cfg.HealthStateFile = section.HealthStateFile

	cfg.Members = make([]steering.Member, 0, len(shared.WANs))
	for _, wan := range shared.WANs {
		mark, err := wanFwMark(wan)
		if err != nil {
			return steering.Config{}, err
		}

		cfg.Members = append(
			cfg.Members,
			steering.Member{
				WANRef:           wan.WANRef,
				Mark:             mark,
				Tier:             wan.Tier,
				Weight:           wan.Weight,
				SelectionEnabled: wan.SelectionEnabled,
				TranslationV6:    wan.TranslationV6,
			},
		)
	}

	return cfg, nil
}

func buildSteeringFilterPolicies(daemonCfg config.DaemonSection) []steering.FilterPolicy {
	var filters []steering.FilterPolicy

	for _, policy := range daemonCfg.Firewall.Policies {
		if !policy.IsSteeringFilter() {
			continue
		}

		var dscp *uint8
		if policy.DSCP != nil {
			value := *policy.DSCP
			dscp = &value
		}

		filters = append(
			filters,
			steering.FilterPolicy{
				Name:           policy.Name,
				ConnectionID:   policy.ConnectionID,
				Community:      policy.Community,
				LargeCommunity: policy.LargeCommunity,
				DSCP:           dscp,
				InInterface:    policy.InInterface,
			},
		)
	}

	return filters
}

func buildNPTConfig(shared WANInputs) npt.Config {
	return npt.Config{
		InternalInterfaces: shared.InternalInterfaces,
		InternalNetworksV4: shared.InternalNetworksV4,
		WANs:               shared.nptWANs(),
	}
}

type sharedWAN struct {
	controller.WANRef

	SelectionEnabled *bool
	Owned            bool
	TableID          int
	FwMark           int
	FwMarkPrio       int
	FromPrio         int
	TranslationV4    *config.IPv4Translation
	TranslationV6    *config.IPv6Translation
	V4Source         string
	Tier             uint8
	Weight           int
	Tunnel           *interfaceintent.Tunnel
	BGPSessions      []config.BGPSession
}

// WANInputs contains the settings common to WAN routing, health, and steering.
//
// WANRefs builds these inputs from the configured providers and connections.
//
//	shared := moduleconfig.WANRefs(settings.Daemon)
//	fmt.Println(len(shared.WANs))
type WANInputs struct {
	InternalInterfaces []string
	InternalNetworksV4 []string
	WANs               []sharedWAN
}

func (s WANInputs) nptWANs() []npt.WAN {
	wans := make([]npt.WAN, 0, len(s.WANs))
	for _, wan := range s.WANs {
		wans = append(
			wans,
			npt.WAN{
				WANRef:        wan.WANRef,
				Owned:         wan.Owned,
				TranslationV4: wan.TranslationV4,
				Translation:   wan.TranslationV6,
			},
		)
	}

	return wans
}

// WANRefs returns providers in connection ID order for the role modules.
//
// It matches each provider to its connection for link and ownership settings.
//
// Example:
//
//	{"wan-a", "wan-b"} -> []sharedWAN{{ID: "wan-a"}, {ID: "wan-b"}}
func WANRefs(daemonCfg config.DaemonSection) WANInputs {
	inputs := WANInputs{
		InternalInterfaces: nil,
		InternalNetworksV4: nil,
		WANs:               make([]sharedWAN, 0, len(daemonCfg.WAN)),
	}
	if daemonCfg.Modules.WAN != nil && daemonCfg.Modules.WAN.Routes != nil {
		inputs.InternalInterfaces = daemonCfg.Modules.WAN.Routes.InternalInterfaces
		inputs.InternalNetworksV4 = daemonCfg.Modules.WAN.Routes.InternalNetworksV4
	}

	names := make([]string, 0, len(daemonCfg.WAN))
	for name := range daemonCfg.WAN {
		names = append(names, name)
	}

	sort.Strings(names)

	connections := make(map[string]interfaceintent.Connection, len(daemonCfg.Connections))

	for _, connection := range daemonCfg.Connections {
		connections[connection.ID.String()] = connection
	}

	for _, name := range names {
		entry := daemonCfg.WAN[name]

		providerName := entry.ProviderName
		if providerName == "" {
			providerName = name
		}

		ref := controller.WANRef{ID: connectionid.ID(name), Name: providerName, Iface: entry.Iface}
		connection := connections[name]

		var tunnel *interfaceintent.Tunnel
		if connection.Link != nil {
			tunnel = connection.Link.Tunnel
		}

		inputs.WANs = append(
			inputs.WANs,
			sharedWAN{
				WANRef:           ref,
				Owned:            connection.Owner == interfaceintent.OwnerMWAN,
				TableID:          entry.TableID,
				FwMark:           entry.FwMark,
				FwMarkPrio:       entry.FwMarkPrio,
				FromPrio:         entry.FromPrio,
				TranslationV4:    entry.TranslationV4,
				TranslationV6:    entry.TranslationV6,
				V4Source:         entry.V4Source,
				Tier:             entry.Tier,
				Weight:           entry.Weight,
				SelectionEnabled: entry.SelectionEnabled,
				Tunnel:           tunnel,
				BGPSessions:      entry.BGPSessions,
			},
		)
	}

	return inputs
}

func buildWANRoutesConfig(
	shared WANInputs,
	section *config.DaemonWANRoutesSection,
) (wanroutes.Config, error) {
	cfg := wanroutes.Config{
		InternalInterfaces: nil,
		InternalNetworksV4: nil,
		HealthStateFile:    "",
		WANs:               nil,
	}
	if section == nil {
		return cfg, nil
	}

	cfg.InternalInterfaces = section.InternalInterfaces
	cfg.InternalNetworksV4 = section.InternalNetworksV4
	cfg.HealthStateFile = section.HealthStateFile

	cfg.WANs = make([]wanroutes.WAN, 0, len(shared.WANs))
	for _, wan := range shared.WANs {
		mark, err := wanFwMark(wan)
		if err != nil {
			return wanroutes.Config{}, err
		}

		cfg.WANs = append(
			cfg.WANs,
			wanroutes.WAN{
				WANRef:               wan.WANRef,
				Owned:                wan.Owned,
				TableID:              wan.TableID,
				FwMark:               mark,
				FwMarkPrio:           wan.FwMarkPrio,
				FromPrio:             wan.FromPrio,
				TranslationV4:        wan.TranslationV4,
				TranslationV6:        wan.TranslationV6,
				V4Source:             wan.V4Source,
				Tier:                 wan.Tier,
				Weight:               wan.Weight,
				SelectionEnabled:     wan.SelectionEnabled,
				MappedExternals:      mappedExternals(wan.TranslationV4),
				LocalMappedExternals: localMappedExternals(wan.TranslationV4),
				Tunnel:               wan.Tunnel,
				BGPRouteMetrics:      bgpRouteMetrics(wan.BGPSessions),
			},
		)
	}

	return cfg, nil
}

var (
	errNegativeMark = errors.New("fw-mark must be >= 0")
	errMarkOverflow = errors.New("exceeds uint32")
)

func wanFwMark(wan sharedWAN) (uint32, error) {
	if wan.FwMark < 0 {
		slog.Warn("WAN firewall mark is negative.", "wan", wan.Name, "mark", wan.FwMark)

		return 0, fmt.Errorf("network.json wan %s %w", wan.Name, errNegativeMark)
	}

	if uint64(wan.FwMark) > uint64(^uint32(0)) {
		slog.Warn("WAN firewall mark exceeds uint32.", "wan", wan.Name, "mark", wan.FwMark)

		return 0, fmt.Errorf(
			"network.json wan %s fw-mark %d %w",
			wan.Name,
			wan.FwMark,
			errMarkOverflow,
		)
	}

	return uint32(wan.FwMark), nil
}
