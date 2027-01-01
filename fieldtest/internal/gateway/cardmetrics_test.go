package gateway

import (
	"errors"
	"log/slog"
	"math"
	"slices"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

func TestApplyFlowEvidence(t *testing.T) {
	t.Parallel()

	const first = "ufid:a, packets:5, offloaded:yes, dp:doca, actions:p0\n"
	const dump = "flow-dump from pmd on cpu core: 7\n" + first +
		"ufid:b, partial_offload_packets:3, packets:4, offloaded:yes, actions:p1\n" +
		"ufid:c, partial_offload_packets:0, packets:4, offloaded:yes, actions:p1\n" +
		"ufid:d, packets:13, actions:drop, dp-extra-info:miniflow_bits(3,1)\n" +
		"ufid:e, packets:0, actions:drop\n"

	sample := runner.CardMetricsSample{SoftwarePackets: 15, OffloadedPackets: 38}
	if err := applyFlowEvidence(&sample, dump); err != nil {
		t.Fatal(err)
	}

	if !sample.DPFlowsOffloadedMeasured || !sample.StuckDropFlowsMeasured ||
		sample.DPFlowsTotal != 5 || sample.DPFlowsOffloaded != 2 ||
		sample.DPFlowsSoftware != 3 || sample.StuckDropFlows != 1 {
		t.Fatalf("incorrect flow counts: %+v", sample)
	}

	if sample.SoftwarePackets != 15 || sample.OffloadedPackets != 38 {
		t.Fatal("inspection replaced interval packet counters")
	}

	for _, raw := range []string{
		"",
		"flow-dump from pmd on cpu core: 6\n",
		first + "ufid:b, packets:5",
		first + "ufid:b, actions:p1",
		first + "ufid:b, partial_offload_packets:?, packets:5, offloaded:yes, actions:p1",
	} {
		var missing runner.CardMetricsSample
		err := applyFlowEvidence(&missing, raw)
		if !errors.Is(err, errDatapathEvidence) || missing.DPFlowsOffloadedMeasured ||
			missing.StuckDropFlowsMeasured {
			t.Fatalf("accepted incomplete evidence %q: %+v, %v", raw, missing, err)
		}
	}
}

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

func TestParseCardMetricsResponseHostResources(t *testing.T) {
	t.Parallel()

	resp := &mwanv1.GetCardMetricsResponse{
		Configured:     true,
		Available:      true,
		SampleSequence: 55,
		SnapshotJson: `{
			"sample_sequence": 55,
			"summary": {
				"chip_share_percent": {"status": "measured", "value": 99},
				"software_fallback_percent": {"status": "measured", "value": 1}
			},
			"ovs": {
				"datapath": {
					"offloaded_packets": 9500,
					"software_packets": 500
				},
				"pmd_threads": [
					{
						"numa_id": 0,
						"core_id": 1,
						"packets_received": 500,
						"processing_percent": 10.0,
						"idle_poll_percent": 90.0
					}
				]
			},
			"host": {
				"cpu_cores": [
					{"core": "cpu0", "busy_percent": 20.0},
					{"core": "cpu1", "busy_percent": 100.0}
				],
				"temperature_millicelsius": 54500,
				"memory_total_bytes": 17179869184,
				"memory_used_bytes": 4294967296,
				"hugepages_total": 2048,
				"hugepages_free": 512,
				"hugepage_size_kib": 2048,
				"ovs_restarts": 1,
				"ovs_uptime_seconds": 3600,
				"ct_clean_cpu_percent": 12.5
			}
		}`,
	}

	got, err := parseCardMetricsResponse(resp, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("parseCardMetricsResponse: %v", err)
	}

	if got.OffloadedPackets != 9500 || got.SoftwarePackets != 500 ||
		!got.SoftwareFallbackMeasured || got.SoftwareFallbackPercent != 1 {
		t.Fatalf(
			"packet counters = (offload=%d sw=%d fallback=%d measured=%t), want (9500, 500, 1, true)",
			got.OffloadedPackets,
			got.SoftwarePackets,
			got.SoftwareFallbackPercent,
			got.SoftwareFallbackMeasured,
		)
	}

	if got.CardResources == nil {
		t.Fatal("CardResources is nil, want populated report")
	}

	cr := got.CardResources
	if math.Abs(cr.CPUAveragePercent-60.0) > 0.01 || math.Abs(cr.CPUMaxCorePercent-100.0) > 0.01 {
		t.Fatalf(
			"CPU avg/max = (%.2f, %.2f), want (60.0, 100.0)",
			cr.CPUAveragePercent,
			cr.CPUMaxCorePercent,
		)
	}

	// cpu0 is non-PMD (20%), cpu1 is PMD (10% work, 90% busy-loop):
	// real_work = (20 + 10) / 2 = 15%, busy_loop = 90 / 2 = 45%, non_pmd = 20%.
	if math.Abs(cr.RealWorkCPUPercent-15.0) > 0.01 ||
		math.Abs(cr.BusyLoopCPUPercent-45.0) > 0.01 ||
		math.Abs(cr.NonPMDCPUAveragePercent-20.0) > 0.01 ||
		math.Abs(cr.PMDProcessingPercent-10.0) > 0.01 ||
		math.Abs(cr.PMDBusyLoopPercent-90.0) > 0.01 ||
		cr.PMDCoreCount != 1 || len(cr.PMDThreads) != 1 {
		t.Fatalf("unexpected PMD/real CPU breakdown: %+v", cr)
	}

	if len(cr.CPUCores) != 2 || cr.CPUCores[0].Core != "cpu0" || cr.CPUCores[1].Core != "cpu1" {
		t.Fatalf("CPUCores = %+v, want cpu0 and cpu1", cr.CPUCores)
	}

	if !cr.TemperatureMeasured || math.Abs(cr.TemperatureCelsius-54.5) > 0.01 {
		t.Fatalf(
			"Temperature = (%.2f, %t), want (54.5, true)",
			cr.TemperatureCelsius,
			cr.TemperatureMeasured,
		)
	}

	if cr.MemUsedMiB != 4096 || cr.MemTotalMiB != 16384 {
		t.Fatalf("Mem = (%d/%d MiB), want (4096/16384)", cr.MemUsedMiB, cr.MemTotalMiB)
	}

	if cr.HugePagesUsed != 1536 || cr.HugePagesTotal != 2048 || cr.HugePageSizeKiB != 2048 {
		t.Fatalf(
			"HugePages = (%d/%d @ %d KiB), want (1536/2048 @ 2048 KiB)",
			cr.HugePagesUsed,
			cr.HugePagesTotal,
			cr.HugePageSizeKiB,
		)
	}

	if cr.OVSRestarts != 1 || cr.OVSUptimeSeconds != 3600 ||
		math.Abs(cr.CTCleanCPUPercent-12.5) > 0.01 {
		t.Fatalf("OVS/ct_clean = %+v", cr)
	}
}

func TestParseCardMetricsResponseTable0RefreshCount(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		snapshotJSON string
		wantCount    uint64
		wantMeasured bool
	}{
		{
			name:         "present non-zero",
			snapshotJSON: `{"runtime":{"table0_refresh_count":7}}`,
			wantCount:    7,
			wantMeasured: true,
		},
		{
			name:         "present zero",
			snapshotJSON: `{"runtime":{"table0_refresh_count":0}}`,
			wantCount:    0,
			wantMeasured: true,
		},
		{
			name:         "runtime absent",
			snapshotJSON: `{"summary":{}}`,
			wantCount:    0,
			wantMeasured: false,
		},
		{
			name:         "field absent in runtime",
			snapshotJSON: `{"runtime":{}}`,
			wantCount:    0,
			wantMeasured: false,
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				resp := &mwanv1.GetCardMetricsResponse{
					Configured:     true,
					Available:      true,
					SampleSequence: 11,
					SnapshotJson:   tc.snapshotJSON,
				}

				got, err := parseCardMetricsResponse(resp, slog.New(slog.DiscardHandler))
				if err != nil {
					t.Fatalf("parseCardMetricsResponse: %v", err)
				}

				if got.Table0RefreshCount != tc.wantCount ||
					got.Table0RefreshMeasured != tc.wantMeasured {
					t.Fatalf(
						"Table0Refresh = (%d, %t), want (%d, %t)",
						got.Table0RefreshCount,
						got.Table0RefreshMeasured,
						tc.wantCount,
						tc.wantMeasured,
					)
				}
			},
		)
	}
}
