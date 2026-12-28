package runner

// Evaluation converts measured stream reports, throughput
// measurements, route removal timing, and card offload
// metrics into Pass, Fail, or NotMeasured Results.
//
// Example:
//
//	A run with 100% delivered packets, intact default
//	route, and 96% chip share produces StatusPass.

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

func buildCardMetricsReport(
	before CardMetricsSample,
	after CardMetricsSample,
) *CardMetricsReport {
	return buildCardMetricsReportFromSamples(before, nil, after)
}

// buildCardMetricsReportFromSamples computes
// packet deltas across before, intermediate, and
// after card metrics snapshots. Summing positive
// per-interval deltas prevents stale OVS datapath
// flow evictions from clamping the run delta to
// zero when after is smaller than before.
func buildCardMetricsReportFromSamples(
	before CardMetricsSample,
	intermediate []CardMetricsSample,
	after CardMetricsSample,
) *CardMetricsReport {
	var offloadedDelta uint64
	var softwareDelta uint64

	prev := before

	for _, sample := range intermediate {
		offloadedDelta += subU64(sample.OffloadedPackets, prev.OffloadedPackets)
		softwareDelta += subU64(sample.SoftwarePackets, prev.SoftwarePackets)
		prev = sample
	}

	offloadedDelta += subU64(after.OffloadedPackets, prev.OffloadedPackets)
	softwareDelta += subU64(after.SoftwarePackets, prev.SoftwarePackets)

	var offloadedPct float64
	var softwarePct float64
	if totalPkts := offloadedDelta + softwareDelta; totalPkts > 0 {
		offloadedPct = (float64(offloadedDelta) * float64(percentScale)) / float64(totalPkts)
		softwarePct = (float64(softwareDelta) * float64(percentScale)) / float64(totalPkts)
	}

	return &CardMetricsReport{
		Before:                  before,
		After:                   after,
		DeltaChipInternalOOB:    subU64(after.ChipInternalOOBTotal, before.ChipInternalOOBTotal),
		DeltaHairpinOOB:         subU64(after.HairpinOOBTotal, before.HairpinOOBTotal),
		OffloadedPacketsDelta:   offloadedDelta,
		SoftwarePacketsDelta:    softwareDelta,
		OffloadedPacketsPercent: offloadedPct,
		SoftwarePacketsPercent:  softwarePct,
		Table0RefreshDelta:      subU64(after.Table0RefreshCount, before.Table0RefreshCount),
		OffloadVerified:         false,
		FailureReason:           "",
	}
}

func evaluateRouteRemoval(
	expectWithin time.Duration,
	routeRemoved bool,
	routeRemovedAfter time.Duration,
) string {
	if expectWithin > 0 {
		if !routeRemoved {
			return fmt.Sprintf("watched route was not removed within %s", expectWithin)
		}

		if routeRemovedAfter > expectWithin {
			return fmt.Sprintf(
				"watched route removed after %s, exceeds limit %s",
				routeRemovedAfter.Round(time.Millisecond),
				expectWithin,
			)
		}

		return ""
	}

	if routeRemoved {
		return "watched route disappeared during test"
	}

	return ""
}

// Evaluate computes the final Result for one
// MTU run from measured stream counts, route
// events, card metric samples, and offload
// verification criteria.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	runSingleMTU (engine.go)
//
// Calls:
//   - Pass, Fail, NotMeasured (types.go)
//   - evaluateOffload (evaluate.go)
//
// What it does:
//  1. Returns NotMeasured if streams are empty,
//     any stream sent zero packets, or card
//     metrics did not advance.
//  2. Evaluates route removal against
//     ExpectRouteRemovalWithin when set, or fails
//     when the watched route disappeared.
//  3. Returns Fail if any stream lost or
//     mismatched packets.
//  4. Evaluates testCase.Offload against
//     cardMetrics when configured.
//  5. Returns Pass when every check succeeds.
//
// Example:
//
//	Zero lost packets, matching headers, intact
//	route, advancing card metrics, and verified
//	offload yield pass.
func Evaluate(
	testCase Test,
	mtu int,
	reports []StreamReport,
	routeRemoved bool,
	routeRemovedAfter time.Duration,
	metricsSamples uint64,
	counters []LinkDelta,
	cardMetrics *CardMetricsReport,
) Result {
	actionOnly := len(testCase.Streams) == 0 && testCase.Action != nil
	if !actionOnly && len(reports) == 0 {
		return NotMeasured(testCase.ID, mtu, "no stream reports collected")
	}

	if !testCase.SkipGateway && metricsSamples == 0 {
		return NotMeasured(testCase.ID, mtu, "card metrics sample sequence did not advance")
	}

	for _, rep := range reports {
		if rep.Sent == 0 {
			return NotMeasured(
				testCase.ID,
				mtu,
				fmt.Sprintf("stream %s sent zero packets", rep.Name),
			)
		}
	}

	reportCopy := cloneCardMetricsReport(cardMetrics)
	cardResCopy := cardResourcesFromReport(reportCopy)

	if reason := evaluateRouteRemoval(
		testCase.ExpectRouteRemovalWithin,
		routeRemoved,
		routeRemovedAfter,
	); reason != "" {
		res := Fail(testCase.ID, mtu, reason, reports, routeRemoved, metricsSamples, counters)
		res.RouteRemovedAfter = routeRemovedAfter
		res.CardMetrics = reportCopy
		res.CardResources = cardResCopy

		return res
	}

	if reason := firstStreamFailure(reports); reason != "" {
		res := Fail(testCase.ID, mtu, reason, reports, routeRemoved, metricsSamples, counters)
		res.RouteRemovedAfter = routeRemovedAfter
		res.CardMetrics = reportCopy
		res.CardResources = cardResCopy

		return res
	}

	if testCase.Offload != nil {
		if reportCopy == nil {
			return NotMeasured(
				testCase.ID,
				mtu,
				"card metrics report unavailable for offload check",
			)
		}

		status, reason := evaluateOffload(testCase.Offload, reportCopy)
		switch status {
		case StatusNotMeasured:
			res := NotMeasured(testCase.ID, mtu, reason)
			res.Streams = reports
			res.RouteRemoved = routeRemoved
			res.RouteRemovedAfter = routeRemovedAfter
			res.MetricsSamples = metricsSamples
			res.HostCounters = counters
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy

			return res
		case StatusFail:
			res := Fail(testCase.ID, mtu, reason, reports, routeRemoved, metricsSamples, counters)
			res.RouteRemovedAfter = routeRemovedAfter
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy

			return res
		case StatusPass:
		}
	}

	return buildEvaluatedPassResult(
		testCase.ID,
		mtu,
		actionOnly,
		reports,
		routeRemoved,
		routeRemovedAfter,
		metricsSamples,
		counters,
		reportCopy,
		cardResCopy,
	)
}

func buildEvaluatedPassResult(
	testID string,
	mtu int,
	actionOnly bool,
	reports []StreamReport,
	routeRemoved bool,
	routeRemovedAfter time.Duration,
	metricsSamples uint64,
	counters []LinkDelta,
	cardMetrics *CardMetricsReport,
	cardResources *CardResourceReport,
) Result {
	if actionOnly {
		return Result{
			TestID:              testID,
			MTU:                 mtu,
			Status:              StatusPass,
			Reason:              "",
			Streams:             nil,
			RouteRemoved:        routeRemoved,
			RouteRemovedAfter:   routeRemovedAfter,
			MetricsSamples:      metricsSamples,
			HostCounters:        counters,
			CardMetrics:         cardMetrics,
			CardMetricsTimeline: nil,
			Throughput:          nil,
			HostResources:       nil,
			CardResources:       cardResources,
		}
	}

	res := Pass(testID, mtu, reports, metricsSamples, counters)
	res.RouteRemoved = routeRemoved
	res.RouteRemovedAfter = routeRemovedAfter
	res.CardMetrics = cardMetrics
	res.CardResources = cardResources

	return res
}

// EvaluateThroughput computes the final Result
// for one throughput MTU run from measured
// iperf3 rates, route events, card metrics, and
// offload criteria.
//
// Callstack: cli > [runner] > result
//
// Called by:
//
//	runSingleMTU (engine.go)
//
// Calls:
//   - Fail, NotMeasured (types.go)
//   - evaluateOffload (evaluate.go)
//
// What it does:
//  1. Returns NotMeasured if throughput is nil,
//     DurationSeconds <= 0, TotalMbps <= 0, or
//     card metrics did not advance when gateway
//     checks are active.
//  2. Returns Fail if the watched route
//     disappeared during the run.
//  3. Evaluates testCase.Offload against
//     cardMetrics when configured.
//  4. Returns StatusPass with the throughput
//     report attached.
//
// Example:
//
//	A SkipGateway bridge-ceiling run measuring
//	36900 Mbps returns StatusPass even with
//	metricsSamples == 0.
func EvaluateThroughput(
	testCase Test,
	mtu int,
	throughput *ThroughputReport,
	routeRemoved bool,
	metricsSamples uint64,
	counters []LinkDelta,
	cardMetrics *CardMetricsReport,
) Result {
	if throughput == nil || throughput.DurationSeconds <= 0 || throughput.TotalMbps <= 0 {
		return NotMeasured(testCase.ID, mtu, "no throughput measurements recorded")
	}

	if !testCase.SkipGateway && metricsSamples == 0 {
		return NotMeasured(testCase.ID, mtu, "card metrics sample sequence did not advance")
	}

	tpCopy := *throughput
	reportCopy := cloneCardMetricsReport(cardMetrics)
	cardResCopy := cardResourcesFromReport(reportCopy)

	if reason := firstThroughputPhaseFailure(throughput.Phases); reason != "" {
		return throughputFailResult(
			testCase.ID,
			mtu,
			reason,
			routeRemoved,
			metricsSamples,
			counters,
			reportCopy,
			cardResCopy,
			&tpCopy,
		)
	}

	if routeRemoved {
		return throughputFailResult(
			testCase.ID,
			mtu,
			"watched route disappeared during test",
			true,
			metricsSamples,
			counters,
			reportCopy,
			cardResCopy,
			&tpCopy,
		)
	}

	if testCase.Offload != nil {
		if reportCopy == nil {
			return NotMeasured(
				testCase.ID,
				mtu,
				"card metrics report unavailable for offload check",
			)
		}

		status, reason := evaluateOffload(testCase.Offload, reportCopy)
		switch status {
		case StatusNotMeasured:
			res := NotMeasured(testCase.ID, mtu, reason)
			res.MetricsSamples = metricsSamples
			res.HostCounters = counters
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy
			res.Throughput = &tpCopy

			return res
		case StatusFail:
			res := Fail(testCase.ID, mtu, reason, nil, false, metricsSamples, counters)
			res.CardMetrics = reportCopy
			res.CardResources = cardResCopy
			res.Throughput = &tpCopy

			return res
		case StatusPass:
		}
	}

	return Result{
		TestID:              testCase.ID,
		MTU:                 mtu,
		Status:              StatusPass,
		Reason:              "",
		Streams:             nil,
		RouteRemoved:        false,
		RouteRemovedAfter:   0,
		MetricsSamples:      metricsSamples,
		HostCounters:        counters,
		CardMetrics:         reportCopy,
		CardMetricsTimeline: nil,
		Throughput:          &tpCopy,
		HostResources:       nil,
		CardResources:       cardResCopy,
	}
}

func cardResourcesFromReport(report *CardMetricsReport) *CardResourceReport {
	if report == nil || report.After.CardResources == nil {
		return nil
	}

	copied := *report.After.CardResources
	copied.CPUCores = slices.Clone(report.After.CardResources.CPUCores)
	copied.PMDThreads = slices.Clone(report.After.CardResources.PMDThreads)

	return &copied
}

func cloneCardMetricsReport(cardMetrics *CardMetricsReport) *CardMetricsReport {
	if cardMetrics == nil {
		return nil
	}

	copied := buildCardMetricsReport(cardMetrics.Before, cardMetrics.After)
	if cardMetrics.OffloadedPacketsDelta > 0 || cardMetrics.SoftwarePacketsDelta > 0 {
		copied.OffloadedPacketsDelta = cardMetrics.OffloadedPacketsDelta
		copied.SoftwarePacketsDelta = cardMetrics.SoftwarePacketsDelta
		if totalPkts := copied.OffloadedPacketsDelta + copied.SoftwarePacketsDelta; totalPkts > 0 {
			copied.OffloadedPacketsPercent = (float64(copied.OffloadedPacketsDelta) *
				float64(percentScale)) / float64(totalPkts)
			copied.SoftwarePacketsPercent = (float64(copied.SoftwarePacketsDelta) *
				float64(percentScale)) / float64(totalPkts)
		}
	}

	copied.OffloadVerified = cardMetrics.OffloadVerified
	copied.FailureReason = cardMetrics.FailureReason

	return copied
}

func throughputFailResult(
	testID string,
	mtu int,
	reason string,
	routeRemoved bool,
	metricsSamples uint64,
	counters []LinkDelta,
	cardMetrics *CardMetricsReport,
	cardResources *CardResourceReport,
	throughput *ThroughputReport,
) Result {
	res := Fail(testID, mtu, reason, nil, routeRemoved, metricsSamples, counters)
	res.CardMetrics = cardMetrics
	res.CardResources = cardResources
	res.Throughput = throughput

	return res
}

func firstThroughputPhaseFailure(phases []ThroughputPhaseReport) string {
	for _, phase := range phases {
		rep := phase.Report
		if rep.DurationSeconds <= 0 || rep.TotalMbps <= 0 || rep.TotalPPS <= 0 {
			return fmt.Sprintf(
				"phase %s recorded zero throughput (duration=%.2fs mbps=%.2f pps=%.2f)",
				phase.Name,
				rep.DurationSeconds,
				rep.TotalMbps,
				rep.TotalPPS,
			)
		}

		if (phase.Bidirectional || phase.Name == "bidirectional") &&
			(rep.UploadMbps <= 0 || rep.DownloadMbps <= 0 ||
				rep.UploadPPS <= 0 || rep.DownloadPPS <= 0) {
			return fmt.Sprintf(
				"phase %s missing directional throughput (up=%.2f Mbps/%.2f PPS down=%.2f Mbps/%.2f PPS)",
				phase.Name,
				rep.UploadMbps,
				rep.UploadPPS,
				rep.DownloadMbps,
				rep.DownloadPPS,
			)
		}
	}

	return ""
}

func firstStreamFailure(reports []StreamReport) string {
	for _, rep := range reports {
		if rep.SendErrors > 0 || rep.Lost > 0 || rep.WrongSrc > 0 ||
			rep.WrongDst > 0 || rep.WrongTTL > 0 || rep.PortChanged > 0 {
			return fmt.Sprintf(
				"stream %s: send_err=%d lost=%d wrong_src=%d wrong_dst=%d wrong_ttl=%d port_chg=%d",
				rep.Name,
				rep.SendErrors,
				rep.Lost,
				rep.WrongSrc,
				rep.WrongDst,
				rep.WrongTTL,
				rep.PortChanged,
			)
		}
	}

	return ""
}

func evaluateOffload(check *OffloadCheck, report *CardMetricsReport) (Status, string) {
	after := report.After

	if check.RequireOffloadedFlows && !after.DPFlowsOffloadedMeasured {
		report.OffloadVerified = false
		report.FailureReason = "dp_flows_offloaded not measured"

		return StatusNotMeasured, report.FailureReason
	}

	if check.MinChipSharePercent > 0 && !after.ChipShareMeasured &&
		report.OffloadedPacketsDelta+report.SoftwarePacketsDelta == 0 {
		report.OffloadVerified = false
		report.FailureReason = "chip_share_percent not measured"

		return StatusNotMeasured, report.FailureReason
	}

	if check.RequireOffloadedFlows && after.DPFlowsOffloaded == 0 {
		report.OffloadVerified = false
		report.FailureReason = fmt.Sprintf(
			"offloaded datapath flows = 0 (total=%d software=%d)",
			after.DPFlowsTotal,
			after.DPFlowsSoftware,
		)

		return StatusFail, report.FailureReason
	}

	if check.MinChipSharePercent > 0 {
		if after.ChipShareMeasured {
			if after.ChipSharePercent < check.MinChipSharePercent {
				report.OffloadVerified = false
				report.FailureReason = fmt.Sprintf(
					"chip_share_percent = %d, below minimum %d",
					after.ChipSharePercent,
					check.MinChipSharePercent,
				)

				return StatusFail, report.FailureReason
			}
		} else if report.OffloadedPacketsPercent < float64(check.MinChipSharePercent) {
			report.OffloadVerified = false
			report.FailureReason = fmt.Sprintf(
				"offloaded_packets_percent = %.1f, below minimum %d",
				report.OffloadedPacketsPercent,
				check.MinChipSharePercent,
			)

			return StatusFail, report.FailureReason
		}
	}

	if after.StuckDropFlowsMeasured && after.StuckDropFlows > check.MaxStuckDropFlows {
		report.OffloadVerified = false
		report.FailureReason = fmt.Sprintf(
			"stuck_drop_flows = %d, exceeds maximum %d",
			after.StuckDropFlows,
			check.MaxStuckDropFlows,
		)

		return StatusFail, report.FailureReason
	}

	if reason := evaluateOffloadAlerts(
		after.ActiveAlerts,
		check.AllowAlerts,
		check.RequireAlerts,
	); reason != "" {
		report.OffloadVerified = false
		report.FailureReason = reason

		return StatusFail, report.FailureReason
	}

	if status, reason := evaluateOffloadDeltas(check, report); status != StatusPass {
		return status, reason
	}

	report.OffloadVerified = true
	report.FailureReason = ""

	return StatusPass, ""
}

func evaluateOffloadDeltas(check *OffloadCheck, report *CardMetricsReport) (Status, string) {
	after := report.After

	if check.MinTable0RefreshDelta > 0 || check.MaxTable0RefreshDelta != nil {
		if !after.Table0RefreshMeasured {
			report.OffloadVerified = false
			report.FailureReason = "table0_refresh_count not measured"

			return StatusNotMeasured, report.FailureReason
		}

		if report.Table0RefreshDelta < check.MinTable0RefreshDelta {
			report.OffloadVerified = false
			report.FailureReason = fmt.Sprintf(
				"table0_refresh_delta = %d, below minimum %d",
				report.Table0RefreshDelta,
				check.MinTable0RefreshDelta,
			)

			return StatusFail, report.FailureReason
		}

		if check.MaxTable0RefreshDelta != nil &&
			report.Table0RefreshDelta > *check.MaxTable0RefreshDelta {
			report.OffloadVerified = false
			report.FailureReason = fmt.Sprintf(
				"table0_refresh_delta = %d, exceeds maximum %d",
				report.Table0RefreshDelta,
				*check.MaxTable0RefreshDelta,
			)

			return StatusFail, report.FailureReason
		}
	}

	if check.MaxChipInternalOOBDelta != nil &&
		report.DeltaChipInternalOOB > *check.MaxChipInternalOOBDelta {
		report.OffloadVerified = false
		report.FailureReason = fmt.Sprintf(
			"delta_chip_internal_oob = %d, exceeds maximum %d",
			report.DeltaChipInternalOOB,
			*check.MaxChipInternalOOBDelta,
		)

		return StatusFail, report.FailureReason
	}

	if check.MaxHairpinOOBDelta != nil &&
		report.DeltaHairpinOOB > *check.MaxHairpinOOBDelta {
		report.OffloadVerified = false
		report.FailureReason = fmt.Sprintf(
			"delta_hairpin_oob = %d, exceeds maximum %d",
			report.DeltaHairpinOOB,
			*check.MaxHairpinOOBDelta,
		)

		return StatusFail, report.FailureReason
	}

	return StatusPass, ""
}

func evaluateOffloadAlerts(active []string, allowed []string, required []string) string {
	permitted := slices.Concat(allowed, required)
	if unexpected := unexpectedAlerts(active, permitted); len(unexpected) > 0 {
		return "unexpected active alerts: " + strings.Join(unexpected, ", ")
	}

	if missing := missingAlerts(active, required); len(missing) > 0 {
		return "missing required active alerts: " + strings.Join(missing, ", ")
	}

	return ""
}

func unexpectedAlerts(active []string, allowed []string) []string {
	var unexpected []string

	for _, alert := range active {
		if !slices.Contains(allowed, alert) {
			unexpected = append(unexpected, alert)
		}
	}

	return unexpected
}

func missingAlerts(active []string, required []string) []string {
	var missing []string

	for _, alert := range required {
		if !slices.Contains(active, alert) {
			missing = append(missing, alert)
		}
	}

	return missing
}
