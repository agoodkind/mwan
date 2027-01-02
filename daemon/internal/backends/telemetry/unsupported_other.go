//go:build !linux

package telemetry

// Non-Linux stub for SIOCETHTOOL collection so cross-platform compilation
// succeeds without kernel ioctl definitions.
//
// Example:
//
//	Input:  target list on macOS
//	Output: empty port and chip slices with one unsupported-platform warning

import (
	"context"

	"goodkind.io/mwan/core/cardmetrics"
)

// CollectEthtool reports an unsupported-platform warning on non-Linux hosts.
//
// Example:
//
//	Input:  non-empty target slice on macOS
//	Output: nil port and chip slices with one Linux-required warning
func CollectEthtool(
	_ context.Context,
	targets []cardmetrics.HostPortTarget,
) ([]cardmetrics.PortMetrics, []cardmetrics.ChipMetrics, []string) {
	if len(targets) == 0 {
		return nil, nil, nil
	}

	return nil, nil, []string{"ethtool counters require Linux"}
}
