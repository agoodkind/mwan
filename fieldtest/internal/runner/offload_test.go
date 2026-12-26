package runner_test

import (
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestEvaluateOffload(t *testing.T) {
	t.Parallel()

	streams := []runner.StreamReport{{Name: "ipv4-out", Sent: 100, Received: 100}}
	baseCheck := &runner.OffloadCheck{
		RequireOffloadedFlows: true,
		MinChipSharePercent:   90,
		MaxStuckDropFlows:     0,
		AllowAlerts:           nil,
	}

	goodBefore := runner.CardMetricsSample{
		SampleSequence:       10,
		ChipInternalOOBTotal: 100,
		HairpinOOBTotal:      20,
	}
	goodAfter := runner.CardMetricsSample{
		SampleSequence:           12,
		ChipSharePercent:         96,
		ChipShareMeasured:        true,
		DPFlowsTotal:             8,
		DPFlowsOffloaded:         6,
		DPFlowsOffloadedMeasured: true,
		DPFlowsSoftware:          2,
		StuckDropFlows:           0,
		StuckDropFlowsMeasured:   true,
		ChipInternalOOBTotal:     115,
		HairpinOOBTotal:          23,
	}

	tests := []struct {
		name           string
		check          *runner.OffloadCheck
		report         *runner.CardMetricsReport
		wantStatus     runner.Status
		wantVerified   bool
		wantReasonPart string
	}{
		{
			name:         "verified offload pass",
			check:        baseCheck,
			report:       &runner.CardMetricsReport{Before: goodBefore, After: goodAfter},
			wantStatus:   runner.StatusPass,
			wantVerified: true,
		},
		{
			name:  "unmeasured dp_flows_offloaded",
			check: baseCheck,
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.DPFlowsOffloadedMeasured = false

					return s
				}(),
			},
			wantStatus:     runner.StatusNotMeasured,
			wantVerified:   false,
			wantReasonPart: "dp_flows_offloaded not measured",
		},
		{
			name:  "unmeasured chip_share_percent",
			check: baseCheck,
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.ChipShareMeasured = false

					return s
				}(),
			},
			wantStatus:     runner.StatusNotMeasured,
			wantVerified:   false,
			wantReasonPart: "chip_share_percent not measured",
		},
		{
			name:  "zero offloaded flows fails",
			check: baseCheck,
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.DPFlowsOffloaded = 0

					return s
				}(),
			},
			wantStatus:     runner.StatusFail,
			wantVerified:   false,
			wantReasonPart: "offloaded datapath flows = 0",
		},
		{
			name:  "low chip share fails",
			check: baseCheck,
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.ChipSharePercent = 82

					return s
				}(),
			},
			wantStatus:     runner.StatusFail,
			wantVerified:   false,
			wantReasonPart: "chip_share_percent = 82, below minimum 90",
		},
		{
			name:  "stuck drop flows fails",
			check: baseCheck,
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.StuckDropFlows = 2

					return s
				}(),
			},
			wantStatus:     runner.StatusFail,
			wantVerified:   false,
			wantReasonPart: "stuck_drop_flows = 2, exceeds maximum 0",
		},
		{
			name:  "unexpected alert fails",
			check: baseCheck,
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.ActiveAlerts = []string{"card_drop"}

					return s
				}(),
			},
			wantStatus:     runner.StatusFail,
			wantVerified:   false,
			wantReasonPart: "unexpected active alerts: card_drop",
		},
		{
			name: "allowed ovs_route_conflict alert passes",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxStuckDropFlows:     0,
				AllowAlerts:           []string{"ovs_route_conflict"},
			},
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.ActiveAlerts = []string{"ovs_route_conflict"}

					return s
				}(),
			},
			wantStatus:   runner.StatusPass,
			wantVerified: true,
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.Evaluate(
					runner.Test{ID: "ipv4-1to1-dnat", Offload: tc.check},
					1500,
					streams,
					false,
					2,
					nil,
					tc.report,
				)

				if got.Status != tc.wantStatus {
					t.Fatalf("status = %q (%s), want %q", got.Status, got.Reason, tc.wantStatus)
				}

				if got.CardMetrics == nil {
					t.Fatal("CardMetrics = nil, want non-nil report")
				}

				if got.CardMetrics.OffloadVerified != tc.wantVerified {
					t.Fatalf(
						"OffloadVerified = %t, want %t",
						got.CardMetrics.OffloadVerified,
						tc.wantVerified,
					)
				}

				if got.CardMetrics.DeltaChipInternalOOB != 15 ||
					got.CardMetrics.DeltaHairpinOOB != 3 {
					t.Fatalf(
						"OOB deltas = (%d, %d), want (15, 3)",
						got.CardMetrics.DeltaChipInternalOOB,
						got.CardMetrics.DeltaHairpinOOB,
					)
				}

				if tc.wantReasonPart != "" && !strings.Contains(got.Reason, tc.wantReasonPart) {
					t.Fatalf("Reason = %q, want substring %q", got.Reason, tc.wantReasonPart)
				}
			},
		)
	}
}
