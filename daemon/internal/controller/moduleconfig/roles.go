// Package moduleconfig builds configuration for the modules in a controller
// role.
//
// Build calls controller.ModulesForRole for Linux dataplanes and
// controller.ModulesForOVS for OVS dataplanes. On OVS gateways,
// ModulesForOVS omits the npt, steering, and wan.routes modules, retains host
// modules including firewall and health, and adds the ovs module to install
// OpenFlow rules.
package moduleconfig

import (
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
)

// Build returns settings for each module selected by a supported role.
//
// Build validates the role before it creates any module settings. The returned
// set contains only the modules that the interface manager starts for that
// role.
//
// Example:
//
//	moduleConfigs, err := moduleconfig.Build(settings.Daemon, "wan")
//	if err != nil {
//	    return err
//	}
//	_ = moduleConfigs
func Build(
	daemonCfg config.DaemonSection,
	role string,
) (controller.ModuleConfigSet, error) {
	logger := slog.Default().With("component", "controller")
	selectModules := controller.ModulesForRole
	if daemonCfg.OVSDataplane {
		selectModules = controller.ModulesForOVS
	}

	names, err := selectModules(role)
	if err != nil {
		logger.Warn("controller: ModulesForRole failed", "role", role, "err", err)

		return nil, fmt.Errorf("ModulesForRole(%q): %w", role, err)
	}

	want := make(map[string]bool, len(names))
	for _, name := range names {
		want[name] = true
	}

	moduleConfigs := make(controller.ModuleConfigSet)
	if err := addWANRoleConfigs(moduleConfigs, want, daemonCfg); err != nil {
		return nil, err
	}

	return moduleConfigs, nil
}
