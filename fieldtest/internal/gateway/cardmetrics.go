package gateway

// Card metrics parsing converts a GetCardMetrics gRPC response and its
// embedded snapshot_json payload into a runner.CardMetricsSample. Measured
// flags are set only when snapshot_json reports status "measured" with a
// non-nil value.
//
// Example:
//
//	A response whose snapshot_json carries chip_share_percent
//	{"status":"measured","value":98} produces ChipSharePercent 98 and
//	ChipShareMeasured true.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"

	"goodkind.io/mwan/fieldtest/internal/runner"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const metricStatusMeasured = "measured"

type measuredUint64 struct {
	Status string  `json:"status"`
	Value  *uint64 `json:"value"`
}

func (m measuredUint64) measured() (uint64, bool) {
	if m.Status != metricStatusMeasured || m.Value == nil {
		return 0, false
	}

	return *m.Value, true
}

type measuredUint32 struct {
	Status string  `json:"status"`
	Value  *uint32 `json:"value"`
}

func (m measuredUint32) measured() (uint32, bool) {
	if m.Status != metricStatusMeasured || m.Value == nil {
		return 0, false
	}

	return *m.Value, true
}

type cardMetricsSnapshotJSON struct {
	SampleSequence uint64                 `json:"sample_sequence"`
	Summary        cardMetricsSummaryJSON `json:"summary"`
	ActiveAlerts   []string               `json:"active_alerts"`
}

type cardMetricsSummaryJSON struct {
	ChipInternalOOBTotal measuredUint64 `json:"chip_internal_oob_total"`
	HairpinOOBTotal      measuredUint64 `json:"hairpin_oob_total"`
	DPFlowsTotal         measuredUint64 `json:"dp_flows_total"`
	DPFlowsOffloaded     measuredUint64 `json:"dp_flows_offloaded"`
	DPFlowsSoftware      measuredUint64 `json:"dp_flows_software"`
	SWPacketsPerSec      measuredUint64 `json:"sw_packets_per_sec"`
	ChipSharePercent     measuredUint32 `json:"chip_share_percent"`
	StuckDropFlows       measuredUint32 `json:"stuck_drop_flows"`
	IntervalCardDrops    measuredUint64 `json:"interval_card_drops"`
}

func parseCardMetricsResponse(
	resp *mwanv1.GetCardMetricsResponse,
	logger *slog.Logger,
) (runner.CardMetricsSample, error) {
	if resp == nil || !resp.GetConfigured() || !resp.GetAvailable() {
		logger.Error(
			"card metrics unavailable",
			"configured",
			resp.GetConfigured(),
			"available",
			resp.GetAvailable(),
			"err",
			errMetricsUnavailable,
		)

		return runner.CardMetricsSample{}, errMetricsUnavailable
	}

	var sample runner.CardMetricsSample
	sample.SampleSequence = resp.GetSampleSequence()
	sample.ActiveAlerts = slices.Clone(resp.GetActiveAlerts())

	raw := resp.GetSnapshotJson()
	if raw != "" {
		return applySnapshotJSON(sample, raw, logger)
	}

	if summary := resp.GetSummary(); summary != nil {
		sample.ChipSharePercent = summary.GetChipSharePercent()
		sample.DPFlowsTotal = summary.GetDpFlowsTotal()
		sample.DPFlowsOffloaded = summary.GetDpFlowsOffloaded()
		sample.DPFlowsSoftware = summary.GetDpFlowsSoftware()
		sample.SWPacketsPerSec = summary.GetSwPacketsPerSec()
		sample.StuckDropFlows = summary.GetStuckDropFlows()
		sample.ChipInternalOOBTotal = summary.GetChipInternalOobTotal()
		sample.HairpinOOBTotal = summary.GetHairpinOobTotal()
	}

	return sample, nil
}

func applySnapshotJSON(
	sample runner.CardMetricsSample,
	raw string,
	logger *slog.Logger,
) (runner.CardMetricsSample, error) {
	var snap cardMetricsSnapshotJSON
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		logger.Error("decode card metrics snapshot_json failed", "err", err)

		return runner.CardMetricsSample{}, fmt.Errorf("decode card metrics snapshot_json: %w", err)
	}

	if sample.SampleSequence == 0 && snap.SampleSequence > 0 {
		sample.SampleSequence = snap.SampleSequence
	}

	if len(sample.ActiveAlerts) == 0 && len(snap.ActiveAlerts) > 0 {
		sample.ActiveAlerts = slices.Clone(snap.ActiveAlerts)
	}

	sample.ChipSharePercent, sample.ChipShareMeasured = snap.Summary.ChipSharePercent.measured()
	sample.DPFlowsTotal, _ = snap.Summary.DPFlowsTotal.measured()
	sample.DPFlowsOffloaded, sample.DPFlowsOffloadedMeasured = snap.Summary.DPFlowsOffloaded.measured()
	sample.DPFlowsSoftware, _ = snap.Summary.DPFlowsSoftware.measured()
	sample.SWPacketsPerSec, _ = snap.Summary.SWPacketsPerSec.measured()
	sample.StuckDropFlows, sample.StuckDropFlowsMeasured = snap.Summary.StuckDropFlows.measured()
	sample.ChipInternalOOBTotal, _ = snap.Summary.ChipInternalOOBTotal.measured()
	sample.HairpinOOBTotal, _ = snap.Summary.HairpinOOBTotal.measured()
	sample.IntervalCardDrops, _ = snap.Summary.IntervalCardDrops.measured()

	return sample, nil
}
