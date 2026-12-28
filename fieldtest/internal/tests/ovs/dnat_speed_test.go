package ovs

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestIPv41to1DNATSpeedSpec(t *testing.T) {
	t.Parallel()

	tc := IPv41to1DNATSpeed()

	if tc.ID != "ipv4-1to1-dnat-speed" {
		t.Fatalf("ID = %q, want ipv4-1to1-dnat-speed", tc.ID)
	}

	if !bytes.Equal(tc.Gateway.NetworkJSON, ipv41to1DNATNetworkJSON) {
		t.Fatal("Gateway.NetworkJSON does not reuse ipv4_1to1_dnat_network.json")
	}

	if !bytes.Equal(tc.Gateway.ConfigTOML, ipv41to1DNATConfigTOML) {
		t.Fatal("Gateway.ConfigTOML does not reuse ipv4_1to1_dnat_config.toml")
	}

	if !bytes.Equal(tc.BIRDConfig, ipv41to1DNATBIRDConf) {
		t.Fatal("BIRDConfig does not reuse ipv4_1to1_dnat_bird.conf")
	}

	if len(tc.MTUs) != 2 || tc.MTUs[0] != 1500 || tc.MTUs[1] != 1600 {
		t.Fatalf("MTUs = %v, want [1500 1600]", tc.MTUs)
	}

	if tc.WatchNS != probeNamespace || tc.WatchedRoute != netip.MustParsePrefix("0.0.0.0/0") ||
		tc.ExpectRouteRemovalWithin != 0 {
		t.Fatalf(
			"route watch = (ns=%q route=%s within=%s), want (probe, 0.0.0.0/0, 0s)",
			tc.WatchNS,
			tc.WatchedRoute,
			tc.ExpectRouteRemovalWithin,
		)
	}

	if tc.Offload == nil || !tc.Offload.RequireOffloadedFlows ||
		tc.Offload.MinChipSharePercent != 90 || tc.Offload.MaxStuckDropFlows != 0 {
		t.Fatalf(
			"Offload = %+v, want RequireOffloadedFlows=true MinChipShare=90 MaxStuck=0",
			tc.Offload,
		)
	}

	if tc.Throughput == nil {
		t.Fatal("Throughput = nil, want non-nil")
	}

	tp := tc.Throughput
	if tp.Protocol != "tcp" || tp.ParallelStreams != 16 || tp.Duration != 60*time.Second ||
		tp.Bitrate != "" || tp.ServerNS != "isp-b" || tp.ServerBind != "198.51.100.2" ||
		tp.ClientNS != "probe" || tp.ClientBind != "10.30.0.10" ||
		tp.TargetAddr != "198.51.100.2" || tp.UploadLink != "nic0" || tp.DownloadLink != "nic1" {
		t.Fatalf("Throughput = %+v, unexpected fields", tp)
	}

	wantPhases := []struct {
		name    string
		reverse bool
		bidir   bool
		port    int
	}{
		{name: "upload", reverse: false, bidir: false, port: 5301},
		{name: "download", reverse: true, bidir: false, port: 5302},
		{name: "bidirectional", reverse: false, bidir: true, port: 5303},
	}

	if len(tp.Phases) != len(wantPhases) {
		t.Fatalf("len(Phases) = %d, want %d", len(tp.Phases), len(wantPhases))
	}

	for idx, want := range wantPhases {
		got := tp.Phases[idx]
		if got.Name != want.name || got.Reverse != want.reverse ||
			got.Bidirectional != want.bidir || got.Port != want.port {
			t.Fatalf("Phases[%d] = %+v, want %+v", idx, got, want)
		}
	}
}

func TestIPv41to1DNATSpeedPortsUniqueAcrossPhasesAndMTUs(t *testing.T) {
	t.Parallel()

	tc := IPv41to1DNATSpeed()
	seen := make(map[int]string)

	for mtuIdx, mtu := range tc.MTUs {
		for _, phase := range tc.Throughput.Phases {
			port := runner.ResolveThroughputPort(*tc.Throughput, phase, mtuIdx)
			if port <= 0 {
				t.Fatalf("mtu=%d phase=%s resolved invalid port %d", mtu, phase.Name, port)
			}

			label := phase.Name
			if prev, exists := seen[port]; exists {
				t.Fatalf(
					"duplicate port %d for mtu=%d phase=%s (already used by %s)",
					port,
					mtu,
					label,
					prev,
				)
			}

			seen[port] = label
		}
	}

	wantPorts := []int{5301, 5302, 5303, 5311, 5312, 5313}
	if len(seen) != len(wantPorts) {
		t.Fatalf("unique port count = %d, want %d", len(seen), len(wantPorts))
	}

	for _, want := range wantPorts {
		if _, ok := seen[want]; !ok {
			t.Fatalf("missing expected port %d in resolved port set %v", want, seen)
		}
	}
}

func TestIPv41to1DNATSpeedEvaluation(t *testing.T) {
	t.Parallel()

	tc := IPv41to1DNATSpeed()

	throughput := &runner.ThroughputReport{
		Protocol:        "tcp",
		DurationSeconds: 180.0,
		UploadMbps:      18200.0,
		DownloadMbps:    18100.0,
		TotalMbps:       36300.0,
		UploadPPS:       1510000.0,
		DownloadPPS:     1500000.0,
		TotalPPS:        3010000.0,
	}

	baseCardMetrics := func(chipShare uint32, stuckDrops uint32) *runner.CardMetricsReport {
		return &runner.CardMetricsReport{
			Before: runner.CardMetricsSample{SampleSequence: 1},
			After: runner.CardMetricsSample{
				SampleSequence:           40,
				ChipSharePercent:         chipShare,
				ChipShareMeasured:        true,
				DPFlowsTotal:             32,
				DPFlowsOffloaded:         32,
				DPFlowsOffloadedMeasured: true,
				StuckDropFlows:           stuckDrops,
				StuckDropFlowsMeasured:   true,
				CardResources: &runner.CardResourceReport{
					CPUAveragePercent:       30.0,
					RealWorkCPUPercent:      6.5,
					BusyLoopCPUPercent:      23.5,
					NonPMDCPUAveragePercent: 5.0,
					PMDProcessingPercent:    8.0,
					PMDBusyLoopPercent:      92.0,
					MemUsedMiB:              4096,
					MemTotalMiB:             16384,
				},
			},
		}
	}

	cases := []struct {
		name         string
		chipShare    uint32
		stuckDrops   uint32
		routeRemoved bool
		wantStatus   runner.Status
	}{
		{
			name:         "passes with 95 percent offload and intact route",
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusPass,
		},
		{
			name:         "fails when chip share drops below 90 percent",
			chipShare:    89,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when stuck drop flows appear",
			chipShare:    96,
			stuckDrops:   1,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when BGP default route disappears",
			chipShare:    96,
			stuckDrops:   0,
			routeRemoved: true,
			wantStatus:   runner.StatusFail,
		},
	}

	for _, item := range cases {
		t.Run(
			item.name,
			func(t *testing.T) {
				t.Parallel()

				res := runner.EvaluateThroughput(
					tc,
					mtuStandard,
					throughput,
					item.routeRemoved,
					39,
					nil,
					baseCardMetrics(item.chipShare, item.stuckDrops),
				)

				if res.Status != item.wantStatus {
					t.Fatalf("Status = %q (%s), want %q", res.Status, res.Reason, item.wantStatus)
				}

				if res.CardResources == nil || res.CardResources.RealWorkCPUPercent != 6.5 ||
					res.CardResources.PMDBusyLoopPercent != 92.0 {
					t.Fatalf(
						"CardResources = %+v, want RealWorkCPUPercent=6.5 PMDBusyLoopPercent=92.0",
						res.CardResources,
					)
				}
			},
		)
	}
}
