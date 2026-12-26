package cli

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestWriteResultsIncludesCardMetrics(t *testing.T) {
	t.Parallel()

	results := []runner.Result{
		{
			TestID:         "ipv4-1to1-dnat",
			MTU:            1500,
			Status:         runner.StatusPass,
			MetricsSamples: 2,
			Streams: []runner.StreamReport{
				{Name: "dnat-1to1-out", Sent: 100, Received: 100},
			},
			CardMetrics: &runner.CardMetricsReport{
				Before: runner.CardMetricsSample{SampleSequence: 10},
				After: runner.CardMetricsSample{
					SampleSequence:           12,
					ChipSharePercent:         98,
					ChipShareMeasured:        true,
					DPFlowsTotal:             8,
					DPFlowsOffloaded:         6,
					DPFlowsOffloadedMeasured: true,
					StuckDropFlows:           0,
					StuckDropFlowsMeasured:   true,
					ActiveAlerts:             []string{"ovs_route_conflict"},
				},
				DeltaChipInternalOOB: 4,
				DeltaHairpinOOB:      1,
				OffloadVerified:      true,
			},
		},
	}

	var human bytes.Buffer
	textPresenter := newPresenter(FormatText, slog.New(slog.DiscardHandler))
	if err := textPresenter.Present(&human, RunResults{Results: results}); err != nil {
		t.Fatalf("present human: %v", err)
	}

	wantSubstrings := []string{
		"offload_verified=true",
		"chip_share_percent=98%",
		"dp_flows_offloaded=6/8",
		"stuck_drop_flows=0",
		"active_alerts=ovs_route_conflict",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(human.String(), want) {
			t.Fatalf("human output missing %q:\n%s", want, human.String())
		}
	}

	var rawJSON bytes.Buffer
	jsonPresenter := newPresenter(FormatJSON, slog.New(slog.DiscardHandler))
	if err := jsonPresenter.Present(&rawJSON, RunResults{Results: results}); err != nil {
		t.Fatalf("present json: %v", err)
	}

	var decoded []runner.Result
	if err := json.Unmarshal(rawJSON.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal JSON output: %v", err)
	}

	if len(decoded) != 1 || decoded[0].CardMetrics == nil {
		t.Fatalf("decoded JSON missing card_metrics: %+v", decoded)
	}

	cm := decoded[0].CardMetrics
	if !cm.OffloadVerified || cm.After.ChipSharePercent != 98 || cm.DeltaChipInternalOOB != 4 {
		t.Fatalf("decoded CardMetrics = %+v, want verified with chip_share=98 and delta=4", cm)
	}
}
