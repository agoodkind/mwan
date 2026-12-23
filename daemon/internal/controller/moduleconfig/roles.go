// Package moduleconfig builds configuration for the modules active in a
// controller role and dataplane.
//
// Build starts from the shared host modules returned by
// controller.ModulesForRole and lets the active Dataplane add its own
// forwarding modules through Dataplane.ModuleNames.
package moduleconfig

import (
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
)

// Build returns settings for each module selected by role and backend.
//
// Build validates the role before creating any module settings. When backend
// is non-nil, backend.ModuleNames extends the shared host module list with the
// dataplane's forwarding modules.
//
// Example:
//
//	"wan" + kernel.New() -> map[string]ModuleConfig{"addresses": ..., "wan.routes": ...}
func Build(
	daemonCfg config.DaemonSection,
	role string,
	backend dataplane.Dataplane,
) (controller.ModuleConfigSet, error) {
	logger := slog.Default().With("component", "controller")
	base, err := controller.ModulesForRole(role)
	if err != nil {
		logger.Warn("controller: ModulesForRole failed", "role", role, "err", err)

		return nil, fmt.Errorf("ModulesForRole(%q): %w", role, err)
	}

	names := base
	if backend != nil {
		names = backend.ModuleNames(base)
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
