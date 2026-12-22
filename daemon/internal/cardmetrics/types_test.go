package cardmetrics_test

// Unit tests for monotonic counter deltas and summary rollup calculation verify
// counter reset handling, chip OOB rate derivation, conntrack utilization
// clamping, and combined interval card drops across ports, chips, and DPDK.
//
// Example:
//
//	Input:  two consecutive Snapshots 2 seconds apart with +20 chip OOB drops
//	Output: Summary with ChipInternalOOBPerSec 10 and IntervalCardDrops summed

import (
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

func TestComputeDeltaHandlesResets(t *testing.T) {
	t.Parallel()

	if got := cardmetrics.ComputeDelta(100, 145); got != 45 {
		t.Fatalf("expected delta 45, got %d", got)
	}

	if got := cardmetrics.ComputeDelta(200, 15); got != 0 {
		t.Fatalf("expected reset delta 0, got %d", got)
	}
}

func TestBuildSummaryComputesRatesAndDrops(t *testing.T) {
	t.Parallel()

	limit := uint32(1000)
	temp := int32(55000)

	var prevPort cardmetrics.PortMetrics
	prevPort.Name = "p0"
	prevPort.RXDiscardsPhy = 10
	prevPort.TXQueueDrops = 2

	var prevChip cardmetrics.ChipMetrics
	prevChip.PCISlot = "0000:03:00"
	prevChip.DevInternalQueueOOB = 500
	prevChip.HairpinOutOfBuffer = 4

	var prevDPDKPort cardmetrics.DPDKPortMetric
	prevDPDKPort.PortID = 0
	prevDPDKPort.IMissed = 100
	prevDPDKPort.OErrors = 1

	var prevDPDK cardmetrics.DPDKMetrics
	prevDPDK.Ports = []cardmetrics.DPDKPortMetric{prevDPDKPort}

	var prevRuntime cardmetrics.RuntimeMetrics
	prevRuntime.Table0RefreshCount = 2

	var prev cardmetrics.Snapshot
	prev.Ports = []cardmetrics.PortMetrics{prevPort}
	prev.Chips = []cardmetrics.ChipMetrics{prevChip}
	prev.DPDK = &prevDPDK
	prev.Runtime = &prevRuntime
	prev.Summary = cardmetrics.BuildSummary(&prev, nil, 0)

	var currPort cardmetrics.PortMetrics
	currPort.Name = "p0"
	currPort.RXDiscardsPhy = 13
	currPort.TXQueueDrops = 7

	var currChip cardmetrics.ChipMetrics
	currChip.PCISlot = "0000:03:00"
	currChip.DevInternalQueueOOB = 520
	currChip.HairpinOutOfBuffer = 6

	var currDPDKPort cardmetrics.DPDKPortMetric
	currDPDKPort.PortID = 0
	currDPDKPort.IMissed = 105
	currDPDKPort.OErrors = 2

	var currDPDK cardmetrics.DPDKMetrics
	currDPDK.Ports = []cardmetrics.DPDKPortMetric{currDPDKPort}

	var currRuntime cardmetrics.RuntimeMetrics
	currRuntime.Table0RefreshCount = 5

	var currConntrack cardmetrics.ConntrackMetrics
	currConntrack.Total = 850
	currConntrack.IPv6Destinations = 120
	currConntrack.ConfiguredLimit = &limit

	var currHost cardmetrics.HostMetrics
	currHost.OVSPID = 4201
	currHost.OVSRestarts = 2
	currHost.OVSUptimeSeconds = 3600
	currHost.TemperatureMillicelsius = &temp

	var currOVS cardmetrics.OVSSwitchMetrics
	currOVS.LearnedTable6Entries = 310

	var curr cardmetrics.Snapshot
	curr.Ports = []cardmetrics.PortMetrics{currPort}
	curr.Chips = []cardmetrics.ChipMetrics{currChip}
	curr.DPDK = &currDPDK
	curr.Runtime = &currRuntime
	curr.Conntrack = &currConntrack
	curr.Host = &currHost
	curr.OVS = &currOVS

	summary := cardmetrics.BuildSummary(&curr, &prev, 2*time.Second)

	if summary.ChipInternalOOBTotal != 520 || summary.ChipInternalOOBPerSec != 10 {
		t.Fatalf(
			"unexpected chip OOB summary: total=%d rate=%d",
			summary.ChipInternalOOBTotal,
			summary.ChipInternalOOBPerSec,
		)
	}

	if summary.HairpinOOBTotal != 6 {
		t.Fatalf("expected HairpinOOBTotal 6, got %d", summary.HairpinOOBTotal)
	}

	// Port drops (+3 +5) + chip OOB (+20 +2) + DPDK (+5 +1) = 36.
	if summary.IntervalCardDrops != 36 {
		t.Fatalf("expected IntervalCardDrops 36, got %d", summary.IntervalCardDrops)
	}

	if summary.ConntrackTotal != 850 || summary.ConntrackUtilizationPct != 85 ||
		summary.ConntrackIPv6Destinations != 120 {
		t.Fatalf("unexpected conntrack summary: %+v", summary)
	}

	if summary.Table0RefreshesPerMin != 90 {
		t.Fatalf("expected Table0RefreshesPerMin 90, got %d", summary.Table0RefreshesPerMin)
	}

	if summary.LearnedTable6Entries != 310 || summary.OVSPID != 4201 ||
		summary.OVSRestarts != 2 || summary.OVSUptimeSeconds != 3600 {
		t.Fatalf("unexpected OVS/host summary: %+v", summary)
	}

	if summary.TemperatureMillicelsius == nil || *summary.TemperatureMillicelsius != 55000 {
		t.Fatalf("unexpected temperature summary: %v", summary.TemperatureMillicelsius)
	}
}
