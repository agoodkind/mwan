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
				DeltaChipInternalOOB:    4,
				DeltaHairpinOOB:         1,
				OffloadedPacketsDelta:   9500,
				SoftwarePacketsDelta:    500,
				OffloadedPacketsPercent: 95.0,
				SoftwarePacketsPercent:  5.0,
				OffloadVerified:         true,
			},
			HostResources: &runner.HostResourceReport{
				CPUPercent:  31.2,
				MemUsedMiB:  5120,
				MemTotalMiB: 32768,
			},
			CardResources: &runner.CardResourceReport{
				CPUAveragePercent:       22.5,
				CPUMaxCorePercent:       41.0,
				RealWorkCPUPercent:      12.0,
				BusyLoopCPUPercent:      10.5,
				NonPMDCPUAveragePercent: 8.5,
				PMDProcessingPercent:    15.0,
				PMDBusyLoopPercent:      85.0,
				CTCleanCPUPercent:       5.5,
				TemperatureCelsius:      53.0,
				TemperatureMeasured:     true,
				MemUsedMiB:              3072,
				MemTotalMiB:             16384,
				HugePagesUsed:           1024,
				HugePagesTotal:          2048,
				HugePageSizeKiB:         2048,
				OVSRestarts:             0,
				OVSUptimeSeconds:        1200,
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
		"offloaded_pkts=9500 sw_cpu_pkts=500 offload_pkt_pct=95.0% sw_cpu_pkt_pct=5.0%",
		"stuck_drop_flows=0",
		"delta_chip_internal_oob=4",
		"active_alerts=ovs_route_conflict",
		"host_resources: cpu=31.2% mem=5120/32768 MiB",
		"card_resources: real_work_cpu=12.0% busy_loop_cpu=10.5% non_pmd_cpu=8.5% pmd_work=15.0% pmd_busy_loop=85.0% raw_cpu_avg=22.5% raw_cpu_max=41.0% ct_clean=5.5% mem=3072/16384MiB temp=53.0C",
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

	if decoded[0].HostResources == nil || decoded[0].HostResources.MemUsedMiB != 5120 {
		t.Fatalf("decoded JSON missing host_resources: %+v", decoded[0].HostResources)
	}

	if decoded[0].CardResources == nil || decoded[0].CardResources.MemUsedMiB != 3072 {
		t.Fatalf("decoded JSON missing card_resources: %+v", decoded[0].CardResources)
	}

	cm := decoded[0].CardMetrics
	if !cm.OffloadVerified || cm.After.ChipSharePercent != 98 || cm.DeltaChipInternalOOB != 4 {
		t.Fatalf("decoded CardMetrics = %+v, want verified with chip_share=98 and delta=4", cm)
	}
}
