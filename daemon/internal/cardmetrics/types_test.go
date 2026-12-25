package cardmetrics_test

// Unit tests for monotonic counter deltas and summary rollup calculation verify
// explicit Measured/NotMeasured/NotConfigured availability, counter reset
// handling, OVS datapath software-vs-port share calculation, and combined
// interval card drops across ports, chips, and DPDK.
//
// Example:
//
//	Input:  two consecutive Snapshots 2 seconds apart with +20 chip OOB drops
//	        and +200 software packets out of +1000 port RX packets
//	Output: Summary with ChipInternalOOBPerSec Measured(10) and
//	        SoftwareFallbackPercentVal Measured(20)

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

func TestBuildSummaryMarksMissingDataAsNotMeasuredOrNotConfigured(t *testing.T) {
	t.Parallel()

	var empty cardmetrics.Snapshot
	empty.Conntrack = &cardmetrics.ConntrackMetrics{Total: 12}

	summary := cardmetrics.BuildSummary(&empty, nil, 0)

	if summary.SWPacketsPerSec.Status != cardmetrics.MetricStatusNotMeasured ||
		summary.SWPacketsPerSec.IsMeasured() {
		t.Fatalf("SWPacketsPerSec = %+v, want not_measured", summary.SWPacketsPerSec)
	}

	if summary.IntervalCardDrops.Status != cardmetrics.MetricStatusNotMeasured {
		t.Fatalf("IntervalCardDrops = %+v, want not_measured", summary.IntervalCardDrops)
	}

	if summary.ConntrackUtilizationPct.Status != cardmetrics.MetricStatusNotConfigured {
		t.Fatalf(
			"ConntrackUtilizationPct = %+v, want not_configured",
			summary.ConntrackUtilizationPct,
		)
	}

	if !summary.ConntrackTotal.IsMeasured() || summary.ConntrackTotal.ValueOrZero() != 12 {
		t.Fatalf("ConntrackTotal = %+v, want measured 12", summary.ConntrackTotal)
	}
}

func TestBuildSummaryComputesRatesDropsAndDatapathShare(t *testing.T) {
	t.Parallel()

	limit := uint32(1000)
	temp := int32(55000)
	prevRev := uint64(10)
	currRev := uint64(18)

	var prevPort cardmetrics.PortMetrics
	prevPort.Name = "p0"
	prevPort.RXPacketsPhy = 1000
	prevPort.RXDiscardsPhy = 10
	prevPort.TXQueueDrops = 2

	var prevChip cardmetrics.ChipMetrics
	prevChip.PCISlot = "0000:03:00"
	prevChip.DevInternalQueueOOB = 500
	prevChip.HasInternalQueueOOB = true
	prevChip.HairpinOutOfBuffer = 4
	prevChip.HasHairpinOutOfBuf = true

	var prevDPDKPort cardmetrics.DPDKPortMetric
	prevDPDKPort.PortID = 0
	prevDPDKPort.IMissed = 100
	prevDPDKPort.OErrors = 1

	var prevDPDK cardmetrics.DPDKMetrics
	prevDPDK.Ports = []cardmetrics.DPDKPortMetric{prevDPDKPort}

	var prevRuntime cardmetrics.RuntimeMetrics
	prevRuntime.Table0RefreshCount = 2

	var prevOVS cardmetrics.OVSSwitchMetrics
	prevOVS.Datapath = &cardmetrics.OVSDatapathMetrics{
		FlowsTotal:       50,
		FlowsOffloaded:   45,
		FlowsSoftware:    5,
		SoftwarePackets:  100,
		OffloadedPackets: 5000,
		RevFlowTable:     &prevRev,
	}

	var prev cardmetrics.Snapshot
	prev.Ports = []cardmetrics.PortMetrics{prevPort}
	prev.Chips = []cardmetrics.ChipMetrics{prevChip}
	prev.DPDK = &prevDPDK
	prev.Runtime = &prevRuntime
	prev.OVS = &prevOVS
	prev.Summary = cardmetrics.BuildSummary(&prev, nil, 0)

	var currPort cardmetrics.PortMetrics
	currPort.Name = "p0"
	currPort.RXPacketsPhy = 2000 // +1000 port RX packets in interval
	currPort.RXDiscardsPhy = 13
	currPort.TXQueueDrops = 7

	var currChip cardmetrics.ChipMetrics
	currChip.PCISlot = "0000:03:00"
	currChip.DevInternalQueueOOB = 520
	currChip.HasInternalQueueOOB = true
	currChip.HairpinOutOfBuffer = 6
	currChip.HasHairpinOutOfBuf = true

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
	currOVS.OpenFlowCollected = true
	currOVS.LearnedTable6Entries = 310
	currOVS.Datapath = &cardmetrics.OVSDatapathMetrics{
		FlowsTotal:       100,
		FlowsOffloaded:   92,
		FlowsSoftware:    8,
		SoftwarePackets:  300,   // +200 software packets over 2s = 100 pps, 20% of 1000 port RX pkts
		OffloadedPackets: 99000, // deliberately high to prove port RX packets (not DP flow sum) is denominator
		StuckDropFlows:   2,
		RevFlowTable:     &currRev, // +8 over 2s = 4/sec
	}

	var curr cardmetrics.Snapshot
	curr.Ports = []cardmetrics.PortMetrics{currPort}
	curr.Chips = []cardmetrics.ChipMetrics{currChip}
	curr.DPDK = &currDPDK
	curr.Runtime = &currRuntime
	curr.Conntrack = &currConntrack
	curr.Host = &currHost
	curr.OVS = &currOVS

	summary := cardmetrics.BuildSummary(&curr, &prev, 2*time.Second)

	if summary.ChipInternalOOBTotal.ValueOrZero() != 520 ||
		summary.ChipInternalOOBPerSec.ValueOrZero() != 10 {
		t.Fatalf(
			"unexpected chip OOB summary: total=%+v rate=%+v",
			summary.ChipInternalOOBTotal,
			summary.ChipInternalOOBPerSec,
		)
	}

	if summary.HairpinOOBTotal.ValueOrZero() != 6 {
		t.Fatalf("expected HairpinOOBTotal 6, got %+v", summary.HairpinOOBTotal)
	}

	// Port drops (+3 +5) + chip OOB (+20 +2) + DPDK (+5 +1) = 36.
	if !summary.IntervalCardDrops.IsMeasured() || summary.IntervalCardDrops.ValueOrZero() != 36 {
		t.Fatalf("expected IntervalCardDrops measured 36, got %+v", summary.IntervalCardDrops)
	}

	if summary.DPFlowsTotal.ValueOrZero() != 100 ||
		summary.DPFlowsOffloaded.ValueOrZero() != 92 ||
		summary.DPFlowsSoftware.ValueOrZero() != 8 ||
		summary.StuckDropFlows.ValueOrZero() != 2 ||
		summary.SWPacketsPerSec.ValueOrZero() != 100 ||
		summary.SoftwareFallbackPercentVal.ValueOrZero() != 20 ||
		summary.ChipSharePercent.ValueOrZero() != 80 ||
		summary.RevFlowTablePerSec.ValueOrZero() != 4 {
		t.Fatalf("unexpected OVS datapath summary: %+v", summary)
	}

	if summary.ConntrackTotal.ValueOrZero() != 850 ||
		summary.ConntrackUtilizationPct.ValueOrZero() != 85 ||
		summary.ConntrackIPv6Destinations.ValueOrZero() != 120 {
		t.Fatalf("unexpected conntrack summary: %+v", summary)
	}

	if summary.Table0RefreshesPerMin.ValueOrZero() != 90 {
		t.Fatalf("expected Table0RefreshesPerMin 90, got %+v", summary.Table0RefreshesPerMin)
	}

	if summary.LearnedTable6Entries.ValueOrZero() != 310 ||
		summary.OVSPID.ValueOrZero() != 4201 ||
		summary.OVSRestarts.ValueOrZero() != 2 ||
		summary.OVSUptimeSeconds.ValueOrZero() != 3600 {
		t.Fatalf("unexpected OVS/host summary: %+v", summary)
	}

	if !summary.TemperatureMillicelsius.IsMeasured() ||
		summary.TemperatureMillicelsius.ValueOrZero() != 55000 {
		t.Fatalf("unexpected temperature summary: %+v", summary.TemperatureMillicelsius)
	}
}
