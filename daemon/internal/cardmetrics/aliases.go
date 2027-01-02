package cardmetrics

import (
	"time"

	corecardmetrics "goodkind.io/mwan/core/cardmetrics"
)

type (
	// MetricStatus indicates whether a summary metric was measured.
	MetricStatus = corecardmetrics.MetricStatus
	// MeasuredValue pairs a scalar measurement with its status.
	MeasuredValue[T uint64 | uint32 | uint8 | int32] = corecardmetrics.MeasuredValue[T]
	// Snapshot stores one full card and switch telemetry sample.
	Snapshot = corecardmetrics.Snapshot
	// Summary stores derived rates and totals for a snapshot.
	Summary = corecardmetrics.Summary
	// PortMetrics stores counters for one network port.
	PortMetrics = corecardmetrics.PortMetrics
	// ChipMetrics stores hardware counters for the NIC chip.
	ChipMetrics = corecardmetrics.ChipMetrics
	// DPDKMetrics stores DPDK telemetry counters.
	DPDKMetrics = corecardmetrics.DPDKMetrics
	// DPDKPortMetric stores per-port DPDK counters.
	DPDKPortMetric = corecardmetrics.DPDKPortMetric
	// DPDKHeapMetric stores DPDK heap memory counters.
	DPDKHeapMetric = corecardmetrics.DPDKHeapMetric
	// OffloadStats stores hardware flow offload counters.
	OffloadStats = corecardmetrics.OffloadStats
	// OVSDatapathMetrics stores OVS datapath counters.
	OVSDatapathMetrics = corecardmetrics.OVSDatapathMetrics
	// PMDThreadMetric stores per-core OVS PMD counters.
	PMDThreadMetric = corecardmetrics.PMDThreadMetric
	// OVSSwitchMetrics stores OVS bridge, flow, and group counters.
	OVSSwitchMetrics = corecardmetrics.OVSSwitchMetrics
	// GroupMetric stores counters for one OpenFlow group.
	GroupMetric = corecardmetrics.GroupMetric
	// GroupBucketCounter stores counters for one group bucket.
	GroupBucketCounter = corecardmetrics.GroupBucketCounter
	// TableFlowMetric stores counters for one OpenFlow table.
	TableFlowMetric = corecardmetrics.TableFlowMetric
	// ConntrackMetrics stores netfilter conntrack counters.
	ConntrackMetrics = corecardmetrics.ConntrackMetrics
	// ConntrackZoneMetric stores per-zone conntrack counters.
	ConntrackZoneMetric = corecardmetrics.ConntrackZoneMetric
	// NATPoolMetric stores NAT pool occupancy counters.
	NATPoolMetric = corecardmetrics.NATPoolMetric
	// BGPMetrics stores BGP peer telemetry counters.
	BGPMetrics = corecardmetrics.BGPMetrics
	// BGPPeerMetric stores counters for one BGP peer.
	BGPPeerMetric = corecardmetrics.BGPPeerMetric
	// RuntimeMetrics stores daemon runtime readiness metrics.
	RuntimeMetrics = corecardmetrics.RuntimeMetrics
	// InterfaceReadinessMetric stores readiness for one interface.
	InterfaceReadinessMetric = corecardmetrics.InterfaceReadinessMetric
	// HostMetrics stores host CPU, memory, and thermal metrics.
	HostMetrics = corecardmetrics.HostMetrics
	// ProcMeminfo stores parsed /proc/meminfo counters.
	ProcMeminfo = corecardmetrics.ProcMeminfo
	// CoreCPUMetric stores utilization for one CPU core.
	CoreCPUMetric = corecardmetrics.CoreCPUMetric
	// HostPortTarget identifies one host port to poll.
	HostPortTarget = corecardmetrics.HostPortTarget
	// HostCollectorConfig configures host metric collection.
	HostCollectorConfig = corecardmetrics.HostCollectorConfig
	// HostSample stores one host metric poll result.
	HostSample = corecardmetrics.HostSample
)

const (
	percentScale = 100

	// MetricStatusNotMeasured marks an unmeasured metric.
	MetricStatusNotMeasured = corecardmetrics.MetricStatusNotMeasured
	// MetricStatusMeasured marks a measured metric.
	MetricStatusMeasured = corecardmetrics.MetricStatusMeasured
	// MetricStatusNotConfigured marks an unconfigured metric.
	MetricStatusNotConfigured = corecardmetrics.MetricStatusNotConfigured
)

// Measured returns a MeasuredValue carrying a real
// measured value.
//
// Callstack: cardmetrics > [summary] > sample
//
// Called by:
//
//	Card metrics collectors and tests.
//
// Calls:
//   - core/cardmetrics.Measured (in core/cardmetrics)
//
// What it does:
//  1. Wraps value with MetricStatusMeasured.
//
// Example:
//
//	Input:  42
//	Output: {"status": "measured", "value": 42}
func Measured[T uint64 | uint32 | uint8 | int32](value T) MeasuredValue[T] {
	return corecardmetrics.Measured(value)
}

// NotMeasured returns an unmeasured MeasuredValue.
//
// Callstack: cardmetrics > [summary] > sample
//
// Called by:
//
//	Card metrics collectors when a counter read fails.
//
// Calls:
//   - core/cardmetrics.NotMeasured (in core/cardmetrics)
//
// What it does:
//  1. Returns a MeasuredValue marked not_measured.
//
// Example:
//
//	Input:  missing counter read
//	Output: {Status: "not_measured"}
func NotMeasured[T uint64 | uint32 | uint8 | int32]() MeasuredValue[T] {
	return corecardmetrics.NotMeasured[T]()
}

// NotConfigured returns a not-configured MeasuredValue.
//
// Callstack: cardmetrics > [summary] > sample
//
// Called by:
//
//	Card metrics collectors when a limit is unset.
//
// Calls:
//   - core/cardmetrics.NotConfigured (in core/cardmetrics)
//
// What it does:
//  1. Returns a MeasuredValue marked not_configured.
//
// Example:
//
//	Input:  unset conntrack-limit
//	Output: {Status: "not_configured"}
func NotConfigured[T uint64 | uint32 | uint8 | int32]() MeasuredValue[T] {
	return corecardmetrics.NotConfigured[T]()
}

// ComputeDelta returns the non-negative counter delta
// between prev and curr.
//
// Callstack: cardmetrics > [summary] > delta
//
// Called by:
//
//	Card metrics pollers computing per-second rates.
//
// Calls:
//   - core/cardmetrics.ComputeDelta (in core/cardmetrics)
//
// What it does:
//  1. Subtracts prev from curr, returning 0 on reset.
//
// Example:
//
//	Input:  prev=100, curr=125
//	Output: 25
func ComputeDelta(prev, curr uint64) uint64 {
	return corecardmetrics.ComputeDelta(prev, curr)
}

// BuildSummary derives summary rates and percentages
// from curr and prev over elapsed.
//
// Callstack: cardmetrics > [summary] > snapshot
//
// Called by:
//
//	Card metrics service after each poll interval.
//
// Calls:
//   - core/cardmetrics.BuildSummary (in core/cardmetrics)
//
// What it does:
//  1. Computes delta-based rates and current totals
//     for chip, host, OVS, and conntrack metrics.
//
// Example:
//
//	Input:  two snapshots 1 second apart
//	Output: Summary with per-second rates populated
func BuildSummary(curr, prev *Snapshot, elapsed time.Duration) Summary {
	return corecardmetrics.BuildSummary(curr, prev, elapsed)
}
