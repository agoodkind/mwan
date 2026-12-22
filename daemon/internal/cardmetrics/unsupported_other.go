//go:build !linux

package cardmetrics

// Non-Linux stub for SIOCETHTOOL collection so cross-platform compilation
// succeeds without kernel ioctl definitions.
//
// Example:
//
//	Input:  target list on macOS
//	Output: empty port and chip slices with one unsupported-platform warning

import "context"

// CollectEthtool reports an unsupported-platform warning on non-Linux hosts.
//
// Example:
//
//	Input:  non-empty target slice on macOS
//	Output: nil port and chip slices with one Linux-required warning
func CollectEthtool(
	_ context.Context,
	targets []HostPortTarget,
) ([]PortMetrics, []ChipMetrics, []string) {
	if len(targets) == 0 {
		return nil, nil, nil
	}

	return nil, nil, []string{"ethtool counters require Linux"}
}
