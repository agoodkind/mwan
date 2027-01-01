// Package host implements cardmetrics.HostSource for Linux ethtool,
// devlink, DPDK telemetry, /proc, and hwmon sensors.
//
// Example:
//
//	Input:  HostCollectorConfig with physical ports p0 and p1
//	Output: HostSample with port counters, chip OOB, CPU, and thermal readings
package host

import (
	"context"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

// Adapter implements cardmetrics.HostSource using native Linux host readers.
type Adapter struct{}

// New constructs a Linux host telemetry HostSource adapter.
//
// Example:
//
//	Input:  none
//	Output: ready *Adapter implementing cardmetrics.HostSource
func New() *Adapter {
	return &Adapter{}
}

// CollectHost gathers port, chip, DPDK, and host CPU or thermal metrics.
//
// Example:
//
//	Input:  HostCollectorConfig for ports p0 and p1
//	Output: HostSample containing collected port and host counters
func (*Adapter) CollectHost(
	ctx context.Context,
	cfg cardmetrics.HostCollectorConfig,
) cardmetrics.HostSample {
	return cardmetrics.CollectHost(ctx, cfg)
}
