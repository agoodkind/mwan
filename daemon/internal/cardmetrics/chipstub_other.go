//go:build !linux

package cardmetrics

// Non-Linux stub for devlink generic netlink enrichment so cross-platform
// builds succeed without Linux netlink sockets.
//
// Example:
//
//	Input:  ChipMetrics slice on macOS
//	Output: one unsupported-platform warning

import "context"

func enrichDevlinkChips(_ context.Context, chips []ChipMetrics) []string {
	if len(chips) == 0 {
		return nil
	}

	return []string{"devlink firmware and esw_multiport checks require Linux"}
}
