package runtime

import (
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/moduleconfig"
)

func buildDaemonModuleConfigs(
	daemonCfg config.DaemonSection,
	role string,
) (controller.ModuleConfigSet, error) {
	result, err := moduleconfig.Build(daemonCfg, role)
	if err != nil {
		slog.Warn("Daemon role configuration failed.", "role", role, "err", err)

		return result, fmt.Errorf("configuring daemon role %q: %w", role, err)
	}

	return result, nil
}
