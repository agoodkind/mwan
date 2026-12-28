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
		SampleSequence:        10,
		ChipInternalOOBTotal:  100,
		HairpinOOBTotal:       20,
		OffloadedPackets:      1000,
		SoftwarePackets:       100,
		Table0RefreshCount:    5,
		Table0RefreshMeasured: true,
	}
	goodAfter := runner.CardMetricsSample{
		SampleSequence:           12,
		ChipSharePercent:         96,
		ChipShareMeasured:        true,
		DPFlowsTotal:             8,
		DPFlowsOffloaded:         6,
		DPFlowsOffloadedMeasured: true,
		DPFlowsSoftware:          2,
		OffloadedPackets:         10000,
		SoftwarePackets:          1100,
		StuckDropFlows:           0,
		StuckDropFlowsMeasured:   true,
		ChipInternalOOBTotal:     115,
		HairpinOOBTotal:          23,
		Table0RefreshCount:       9,
		Table0RefreshMeasured:    true,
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
			name:  "quiet trailing tick with sufficient packet delta passes",
			check: baseCheck,
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.ChipShareMeasured = false

					return s
				}(),
			},
			wantStatus:   runner.StatusPass,
			wantVerified: true,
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
		{
			name: "required alert present passes without AllowAlerts",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxStuckDropFlows:     0,
				RequireAlerts:         []string{"ovs_route_conflict"},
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
		{
			name: "missing required alert fails",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxStuckDropFlows:     0,
				RequireAlerts:         []string{"ovs_route_conflict"},
			},
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After:  goodAfter,
			},
			wantStatus:     runner.StatusFail,
			wantVerified:   false,
			wantReasonPart: "missing required active alerts: ovs_route_conflict",
		},
		{
			name: "required alert present with unexpected alert fails",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxStuckDropFlows:     0,
				RequireAlerts:         []string{"ovs_route_conflict"},
			},
			report: &runner.CardMetricsReport{
				Before: goodBefore,
				After: func() runner.CardMetricsSample {
					s := goodAfter
					s.ActiveAlerts = []string{"ovs_route_conflict", "card_drop"}

					return s
				}(),
			},
			wantStatus:     runner.StatusFail,
			wantVerified:   false,
			wantReasonPart: "unexpected active alerts: card_drop",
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
					0,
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

				// Offloaded delta = 9000, software delta = 1000 -> 90.0% offloaded, 10.0% software.
				if got.CardMetrics.OffloadedPacketsDelta != 9000 ||
					got.CardMetrics.SoftwarePacketsDelta != 1000 ||
					got.CardMetrics.OffloadedPacketsPercent != 90.0 ||
					got.CardMetrics.SoftwarePacketsPercent != 10.0 {
					t.Fatalf(
						"packet deltas = (offload=%d/%.1f%% sw=%d/%.1f%%), want (9000/90.0%%, 1000/10.0%%)",
						got.CardMetrics.OffloadedPacketsDelta,
						got.CardMetrics.OffloadedPacketsPercent,
						got.CardMetrics.SoftwarePacketsDelta,
						got.CardMetrics.SoftwarePacketsPercent,
					)
				}

				if got.CardMetrics.Table0RefreshDelta != 4 {
					t.Fatalf("Table0RefreshDelta = %d, want 4", got.CardMetrics.Table0RefreshDelta)
				}

				if tc.wantReasonPart != "" && !strings.Contains(got.Reason, tc.wantReasonPart) {
					t.Fatalf("Reason = %q, want substring %q", got.Reason, tc.wantReasonPart)
				}
			},
		)
	}
}

func TestEvaluateOffloadTable0RefreshBounds(t *testing.T) {
	t.Parallel()

	streams := []runner.StreamReport{{Name: "ipv4-out", Sent: 100, Received: 100}}
	zero := uint64(0)
	maxTwo := uint64(2)

	makeReport := func(before uint64, after uint64, measured bool) *runner.CardMetricsReport {
		return &runner.CardMetricsReport{
			Before: runner.CardMetricsSample{
				SampleSequence:        10,
				Table0RefreshCount:    before,
				Table0RefreshMeasured: measured,
			},
			After: runner.CardMetricsSample{
				SampleSequence:           12,
				ChipSharePercent:         96,
				ChipShareMeasured:        true,
				DPFlowsTotal:             8,
				DPFlowsOffloaded:         6,
				DPFlowsOffloadedMeasured: true,
				StuckDropFlows:           0,
				StuckDropFlowsMeasured:   true,
				Table0RefreshCount:       after,
				Table0RefreshMeasured:    measured,
			},
		}
	}

	tests := []struct {
		name           string
		check          *runner.OffloadCheck
		report         *runner.CardMetricsReport
		wantStatus     runner.Status
		wantReasonPart string
	}{
		{
			name: "zero max allows zero delta",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxTable0RefreshDelta: &zero,
			},
			report:     makeReport(5, 5, true),
			wantStatus: runner.StatusPass,
		},
		{
			name: "zero max fails on positive delta",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxTable0RefreshDelta: &zero,
			},
			report:         makeReport(5, 6, true),
			wantStatus:     runner.StatusFail,
			wantReasonPart: "table0_refresh_delta = 1, exceeds maximum 0",
		},
		{
			name: "min bound passes when met",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MinTable0RefreshDelta: 1,
				MaxTable0RefreshDelta: &maxTwo,
			},
			report:     makeReport(3, 5, true),
			wantStatus: runner.StatusPass,
		},
		{
			name: "min bound fails when below",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MinTable0RefreshDelta: 1,
			},
			report:         makeReport(3, 3, true),
			wantStatus:     runner.StatusFail,
			wantReasonPart: "table0_refresh_delta = 0, below minimum 1",
		},
		{
			name: "unmeasured table0_refresh_count returns not_measured",
			check: &runner.OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxTable0RefreshDelta: &zero,
			},
			report:         makeReport(0, 0, false),
			wantStatus:     runner.StatusNotMeasured,
			wantReasonPart: "table0_refresh_count not measured",
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.Evaluate(
					runner.Test{ID: "table0-refresh-vlan", Offload: tc.check},
					1500,
					streams,
					false,
					0,
					2,
					nil,
					tc.report,
				)
				if got.Status != tc.wantStatus {
					t.Fatalf("status = %q (%s), want %q", got.Status, got.Reason, tc.wantStatus)
				}

				if tc.wantReasonPart != "" && !strings.Contains(got.Reason, tc.wantReasonPart) {
					t.Fatalf("Reason = %q, want substring %q", got.Reason, tc.wantReasonPart)
				}
			},
		)
	}
}

func TestEvaluateOffloadOOBDropBounds(t *testing.T) {
	t.Parallel()

	streams := []runner.StreamReport{{Name: "soak-ipv4-out", Sent: 100, Received: 100}}
	zero := uint64(0)

	makeReport := func(chipBefore, chipAfter, hairpinBefore, hairpinAfter uint64) *runner.CardMetricsReport {
		return &runner.CardMetricsReport{
			Before: runner.CardMetricsSample{
				SampleSequence:       1,
				ChipInternalOOBTotal: chipBefore,
				HairpinOOBTotal:      hairpinBefore,
			},
			After: runner.CardMetricsSample{
				SampleSequence:           5,
				ChipSharePercent:         96,
				ChipShareMeasured:        true,
				DPFlowsTotal:             8,
				DPFlowsOffloaded:         6,
				DPFlowsOffloadedMeasured: true,
				StuckDropFlows:           0,
				StuckDropFlowsMeasured:   true,
				ChipInternalOOBTotal:     chipAfter,
				HairpinOOBTotal:          hairpinAfter,
			},
		}
	}

	check := &runner.OffloadCheck{
		RequireOffloadedFlows:   true,
		MinChipSharePercent:     90,
		MaxChipInternalOOBDelta: &zero,
		MaxHairpinOOBDelta:      &zero,
	}

	passRes := runner.Evaluate(
		runner.Test{ID: "sustained-soak", Offload: check},
		1500,
		streams,
		false,
		0,
		2,
		nil,
		makeReport(10, 10, 5, 5),
	)
	if passRes.Status != runner.StatusPass {
		t.Fatalf("passRes.Status = %q (%s), want pass", passRes.Status, passRes.Reason)
	}

	chipFail := runner.Evaluate(
		runner.Test{ID: "sustained-soak", Offload: check},
		1500,
		streams,
		false,
		0,
		2,
		nil,
		makeReport(10, 12, 5, 5),
	)
	if chipFail.Status != runner.StatusFail ||
		!strings.Contains(chipFail.Reason, "delta_chip_internal_oob = 2, exceeds maximum 0") {
		t.Fatalf(
			"chipFail = (%q, %q), want fail on delta_chip_internal_oob",
			chipFail.Status,
			chipFail.Reason,
		)
	}

	hairpinFail := runner.Evaluate(
		runner.Test{ID: "sustained-soak", Offload: check},
		1500,
		streams,
		false,
		0,
		2,
		nil,
		makeReport(10, 10, 5, 6),
	)
	if hairpinFail.Status != runner.StatusFail ||
		!strings.Contains(hairpinFail.Reason, "delta_hairpin_oob = 1, exceeds maximum 0") {
		t.Fatalf(
			"hairpinFail = (%q, %q), want fail on delta_hairpin_oob",
			hairpinFail.Status,
			hairpinFail.Reason,
		)
	}
}

func TestEvaluateOffloadQuietTrailingTick(t *testing.T) {
	t.Parallel()

	streams := []runner.StreamReport{{Name: "ipv4-out", Sent: 100, Received: 100}}
	check := &runner.OffloadCheck{
		RequireOffloadedFlows: true,
		MinChipSharePercent:   90,
		MaxStuckDropFlows:     0,
	}

	makeReport := func(offloadBefore, swBefore, offloadAfter, swAfter uint64) *runner.CardMetricsReport {
		return &runner.CardMetricsReport{
			Before: runner.CardMetricsSample{
				SampleSequence:   10,
				OffloadedPackets: offloadBefore,
				SoftwarePackets:  swBefore,
			},
			After: runner.CardMetricsSample{
				SampleSequence:           12,
				ChipSharePercent:         0,
				ChipShareMeasured:        false,
				DPFlowsTotal:             8,
				DPFlowsOffloaded:         6,
				DPFlowsOffloadedMeasured: true,
				DPFlowsSoftware:          2,
				OffloadedPackets:         offloadAfter,
				SoftwarePackets:          swAfter,
				StuckDropFlows:           0,
				StuckDropFlowsMeasured:   true,
			},
		}
	}

	tests := []struct {
		name           string
		report         *runner.CardMetricsReport
		wantStatus     runner.Status
		wantVerified   bool
		wantReasonPart string
	}{
		{
			name:         "quiet trailing tick with >= 90% offloaded packet delta passes",
			report:       makeReport(1000, 100, 10500, 600),
			wantStatus:   runner.StatusPass,
			wantVerified: true,
		},
		{
			name:           "quiet trailing tick with < 90% offloaded packet delta fails",
			report:         makeReport(1000, 100, 9000, 2100),
			wantStatus:     runner.StatusFail,
			wantVerified:   false,
			wantReasonPart: "offloaded_packets_percent = 80.0, below minimum 90",
		},
		{
			name:           "quiet trailing tick with zero total packet deltas returns not_measured",
			report:         makeReport(1000, 100, 1000, 100),
			wantStatus:     runner.StatusNotMeasured,
			wantVerified:   false,
			wantReasonPart: "chip_share_percent not measured",
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.Evaluate(
					runner.Test{ID: "ipv4-1to1-dnat", Offload: check},
					1500,
					streams,
					false,
					0,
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

				if tc.wantReasonPart != "" && !strings.Contains(got.Reason, tc.wantReasonPart) {
					t.Fatalf("Reason = %q, want substring %q", got.Reason, tc.wantReasonPart)
				}
			},
		)
	}
}
