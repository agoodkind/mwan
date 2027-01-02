package runtime

import (
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/controller/moduleconfig"
	"goodkind.io/mwan/core/dataplane"
)

func buildDaemonModuleConfigs(
	daemonCfg config.DaemonSection,
	role string,
	backend dataplane.Dataplane,
) (controller.ModuleConfigSet, error) {
	result, err := moduleconfig.Build(daemonCfg, role, backend)
	if err != nil {
		slog.Warn("Daemon role configuration failed.", "role", role, "err", err)

		return result, fmt.Errorf("configuring daemon role %q: %w", role, err)
	}

	return result, nil
}
