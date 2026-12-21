package runtime

import (
	"fmt"
	"log/slog"
	"net/netip"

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

func parseAddrList(values []string, fieldName string) ([]netip.Addr, error) {
	result, err := config.ParseAddrList(values, fieldName)
	if err != nil {
		slog.Warn("Published probe target configuration failed.", "field", fieldName, "err", err)

		return result, fmt.Errorf("configuring published probe targets: %w", err)
	}

	return result, nil
}
