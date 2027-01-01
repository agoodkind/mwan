package cardmetrics

// A hardware entry count cannot tell how many packets the chip handled.
// Estimate that share from physical ingress and packets the polling threads
// received in software. For example, 20 software packets out of 100 incoming
// packets give an estimated hardware share of 80 percent.

func applyPacketRates(out *Summary, curr, prev *Snapshot, seconds float64) {
	datapath := curr.OVS.Datapath
	prevDatapath := prev.OVS.Datapath
	if datapath.AggregateOnly != prevDatapath.AggregateOnly {
		return
	}

	swDelta := ComputeDelta(prevDatapath.SoftwarePackets, datapath.SoftwarePackets)
	var portPktsDelta uint64
	var portsMeasured bool
	if datapath.AggregateOnly {
		datapath.SoftwarePackets = prevDatapath.SoftwarePackets
		datapath.EstimatedOffloadedPackets = prevDatapath.EstimatedOffloadedPackets
		var ok bool
		swDelta, ok = softwareDelta(prev.OVS.PMDThreads, curr.OVS.PMDThreads)
		if !ok {
			return
		}

		datapath.SoftwarePackets += swDelta
		portPktsDelta, portsMeasured = physicalDelta(prev.Ports, curr.Ports)
		if portsMeasured {
			datapath.EstimatedOffloadedPackets += ComputeDelta(swDelta, portPktsDelta)
		}
	} else {
		portPktsDelta, portsMeasured = computeIntervalPortRXPackets(prev, curr)
	}

	out.SWPacketsPerSec = Measured(uint64(float64(swDelta) / seconds))

	if portsMeasured {
		switch {
		case portPktsDelta > 0:
			swPct := min((swDelta*percentScale)/portPktsDelta, percentScale)
			out.SoftwareFallbackPercentVal = Measured(uint8(swPct))
			out.ChipSharePercent = Measured(uint8(percentScale - swPct))
		case swDelta == 0:
			out.SoftwareFallbackPercentVal = Measured(uint8(0))
		default:
			out.SoftwareFallbackPercentVal = Measured(uint8(percentScale))
			out.ChipSharePercent = Measured(uint8(0))
		}
	}
}

// Changes to the set of threads or a counter reset require a new baseline.
func softwareDelta(before, after []PMDThreadMetric) (uint64, bool) {
	if len(before) == 0 || len(before) != len(after) {
		return 0, false
	}

	previous := make(map[int]uint64, len(before))
	for _, thread := range before {
		previous[thread.CoreID] = thread.PacketsReceived
	}

	var delta uint64

	for _, thread := range after {
		old, found := previous[thread.CoreID]
		if !found || thread.PacketsReceived < old {
			return 0, false
		}

		delta += thread.PacketsReceived - old
		delete(previous, thread.CoreID)
	}

	return delta, true
}

// Ignore virtual interfaces that report a second copy of a physical packet.
func physicalDelta(before, after []PortMetrics) (uint64, bool) {
	previous := make(map[string]uint64)

	for _, port := range before {
		if port.HasPhysicalRX {
			previous[port.Name] = port.RXPacketsPhy
		}
	}

	if len(previous) == 0 {
		return 0, false
	}

	var delta uint64

	for _, port := range after {
		if !port.HasPhysicalRX {
			continue
		}

		old, found := previous[port.Name]
		if !found || port.RXPacketsPhy < old {
			return 0, false
		}

		delta += port.RXPacketsPhy - old
		delete(previous, port.Name)
	}

	return delta, len(previous) == 0
}
