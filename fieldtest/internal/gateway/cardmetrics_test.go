package gateway

import (
	"errors"
	"log/slog"
	"slices"
	"testing"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

func TestParseCardMetricsResponseMeasuredSnapshotJSON(t *testing.T) {
	t.Parallel()

	resp := &mwanv1.GetCardMetricsResponse{
		Configured:     true,
		Available:      true,
		SampleSequence: 42,
		ActiveAlerts:   []string{"ovs_route_conflict"},
		SnapshotJson: `{
			"sample_sequence": 42,
			"summary": {
				"chip_internal_oob_total": {"status": "measured", "value": 120},
				"hairpin_oob_total": {"status": "measured", "value": 5},
				"dp_flows_total": {"status": "measured", "value": 10},
				"dp_flows_offloaded": {"status": "measured", "value": 8},
				"dp_flows_software": {"status": "measured", "value": 2},
				"sw_packets_per_sec": {"status": "measured", "value": 15},
				"chip_share_percent": {"status": "measured", "value": 97},
				"stuck_drop_flows": {"status": "measured", "value": 0},
				"interval_card_drops": {"status": "measured", "value": 3}
			}
		}`,
	}

	got, err := parseCardMetricsResponse(resp, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("parseCardMetricsResponse: %v", err)
	}

	if got.SampleSequence != 42 {
		t.Fatalf("SampleSequence = %d, want 42", got.SampleSequence)
	}

	if !got.ChipShareMeasured || got.ChipSharePercent != 97 {
		t.Fatalf(
			"ChipShare = (%d, %t), want (97, true)",
			got.ChipSharePercent,
			got.ChipShareMeasured,
		)
	}

	if !got.DPFlowsOffloadedMeasured || got.DPFlowsOffloaded != 8 || got.DPFlowsTotal != 10 {
		t.Fatalf(
			"DPFlows = (offloaded=%d measured=%t total=%d), want (8, true, 10)",
			got.DPFlowsOffloaded,
			got.DPFlowsOffloadedMeasured,
			got.DPFlowsTotal,
		)
	}

	if got.DPFlowsSoftware != 2 || got.SWPacketsPerSec != 15 {
		t.Fatalf(
			"software = (flows=%d pps=%d), want (2, 15)",
			got.DPFlowsSoftware,
			got.SWPacketsPerSec,
		)
	}

	if !got.StuckDropFlowsMeasured || got.StuckDropFlows != 0 {
		t.Fatalf(
			"StuckDropFlows = (%d, %t), want (0, true)",
			got.StuckDropFlows,
			got.StuckDropFlowsMeasured,
		)
	}

	if got.ChipInternalOOBTotal != 120 || got.HairpinOOBTotal != 5 || got.IntervalCardDrops != 3 {
		t.Fatalf(
			"OOB/drops = (%d, %d, %d), want (120, 5, 3)",
			got.ChipInternalOOBTotal,
			got.HairpinOOBTotal,
			got.IntervalCardDrops,
		)
	}

	if !slices.Equal(got.ActiveAlerts, []string{"ovs_route_conflict"}) {
		t.Fatalf("ActiveAlerts = %v, want [ovs_route_conflict]", got.ActiveAlerts)
	}
}

func TestParseCardMetricsResponseUnmeasuredAndNotConfigured(t *testing.T) {
	t.Parallel()

	resp := &mwanv1.GetCardMetricsResponse{
		Configured:     true,
		Available:      true,
		SampleSequence: 7,
		SnapshotJson: `{
			"summary": {
				"chip_share_percent": {"status": "not_measured"},
				"dp_flows_offloaded": {"status": "not_configured"},
				"stuck_drop_flows": {"status": "not_measured"}
			}
		}`,
	}

	got, err := parseCardMetricsResponse(resp, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("parseCardMetricsResponse: %v", err)
	}

	if got.ChipShareMeasured || got.DPFlowsOffloadedMeasured || got.StuckDropFlowsMeasured {
		t.Fatalf(
			"measured flags = (chip=%t dp=%t stuck=%t), want all false",
			got.ChipShareMeasured,
			got.DPFlowsOffloadedMeasured,
			got.StuckDropFlowsMeasured,
		)
	}
}

func TestParseCardMetricsResponseEmptySnapshotFallsBackToProtoSummary(t *testing.T) {
	t.Parallel()

	resp := &mwanv1.GetCardMetricsResponse{
		Configured:     true,
		Available:      true,
		SampleSequence: 9,
		Summary: &mwanv1.CardMetricsSummary{
			ChipInternalOobTotal: 50,
			HairpinOobTotal:      4,
			DpFlowsTotal:         12,
			DpFlowsOffloaded:     10,
			DpFlowsSoftware:      2,
			SwPacketsPerSec:      20,
			ChipSharePercent:     95,
			StuckDropFlows:       1,
		},
		ActiveAlerts: []string{"card_drop"},
		SnapshotJson: "",
	}

	got, err := parseCardMetricsResponse(resp, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("parseCardMetricsResponse: %v", err)
	}

	if got.ChipSharePercent != 95 || got.DPFlowsOffloaded != 10 || got.StuckDropFlows != 1 {
		t.Fatalf(
			"fallback values = (chip=%d offloaded=%d stuck=%d), want (95, 10, 1)",
			got.ChipSharePercent,
			got.DPFlowsOffloaded,
			got.StuckDropFlows,
		)
	}

	if got.ChipShareMeasured || got.DPFlowsOffloadedMeasured || got.StuckDropFlowsMeasured {
		t.Fatalf(
			"fallback measured flags = (chip=%t dp=%t stuck=%t), want all false",
			got.ChipShareMeasured,
			got.DPFlowsOffloadedMeasured,
			got.StuckDropFlowsMeasured,
		)
	}
}

func TestParseCardMetricsResponseErrors(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)

	if _, err := parseCardMetricsResponse(
		&mwanv1.GetCardMetricsResponse{Configured: false, Available: true},
		logger,
	); !errors.Is(err, errMetricsUnavailable) {
		t.Fatalf("unconfigured err = %v, want %v", err, errMetricsUnavailable)
	}

	if _, err := parseCardMetricsResponse(
		&mwanv1.GetCardMetricsResponse{Configured: true, Available: false},
		logger,
	); !errors.Is(err, errMetricsUnavailable) {
		t.Fatalf("unavailable err = %v, want %v", err, errMetricsUnavailable)
	}

	if _, err := parseCardMetricsResponse(
		&mwanv1.GetCardMetricsResponse{
			Configured:   true,
			Available:    true,
			SnapshotJson: "{invalid",
		},
		logger,
	); err == nil {
		t.Fatal("invalid snapshot_json returned nil error, want decode error")
	}
}
