package ovs

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestPacketSizeMixSpeedSpec(t *testing.T) {
	t.Parallel()

	tc := PacketSizeMixSpeed()

	if tc.ID != "packet-size-mix-speed" {
		t.Fatalf("ID = %q, want packet-size-mix-speed", tc.ID)
	}

	if !bytes.Equal(tc.Gateway.NetworkJSON, speedNetworkJSON) {
		t.Fatal("Gateway.NetworkJSON does not reuse speed_network.json")
	}

	if !bytes.Equal(tc.Gateway.ConfigTOML, speedConfigTOML) {
		t.Fatal("Gateway.ConfigTOML does not reuse speed_config.toml")
	}

	if !bytes.Equal(tc.BIRDConfig, speedBIRDConf) {
		t.Fatal("BIRDConfig does not reuse speed_bird.conf")
	}

	if tc.Action != nil || tc.ActionCleanup != nil {
		t.Fatal("packet-size-mix-speed must not configure Action or ActionCleanup")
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
	if tp.Protocol != "udp" || !tp.Bidirectional || tp.Reverse ||
		tp.ParallelStreams != 16 || tp.Duration != 30*time.Second ||
		tp.Bitrate != "0" || tp.ServerNS != "isp" || tp.ServerBind != "198.51.100.2" ||
		tp.ClientNS != "probe" || tp.ClientBind != "" ||
		tp.TargetAddr != "198.51.100.2" || tp.UploadLink != "nic0" || tp.DownloadLink != "nic1" {
		t.Fatalf("Throughput = %+v, unexpected fields", tp)
	}

	wantPhases := []struct {
		name            string
		port            int
		payloadBytes    int
		payloadMTUMinus int
	}{
		{name: "64b", port: 5341, payloadBytes: 22, payloadMTUMinus: 0},
		{name: "imix", port: 5342, payloadBytes: 576, payloadMTUMinus: 0},
		{name: "full", port: 5343, payloadBytes: 0, payloadMTUMinus: 28},
	}

	if len(tp.Phases) != len(wantPhases) {
		t.Fatalf("len(Phases) = %d, want %d", len(tp.Phases), len(wantPhases))
	}

	for idx, want := range wantPhases {
		got := tp.Phases[idx]
		if got.Name != want.name || !got.Bidirectional || got.Reverse ||
			got.Port != want.port || got.PayloadBytes != want.payloadBytes ||
			got.PayloadMTUMinus != want.payloadMTUMinus {
			t.Fatalf("Phases[%d] = %+v, want %+v", idx, got, want)
		}
	}
}

func TestPacketSizeMixSpeedPortsAndPayloadsAcrossMTUs(t *testing.T) {
	t.Parallel()

	tc := PacketSizeMixSpeed()
	seenPorts := make(map[int]string)

	wantPayloads := map[int][]int{
		1500: {22, 576, 1472},
		1600: {22, 576, 1572},
	}

	for mtuIdx, mtu := range tc.MTUs {
		for phaseIdx, phase := range tc.Throughput.Phases {
			port := runner.ResolveThroughputPort(*tc.Throughput, phase, mtuIdx)
			if prev, exists := seenPorts[port]; exists {
				t.Fatalf(
					"duplicate port %d for mtu=%d phase=%s (already used by %s)",
					port,
					mtu,
					phase.Name,
					prev,
				)
			}

			seenPorts[port] = phase.Name

			gotPayload := runner.ResolveThroughputPayloadBytes(*tc.Throughput, phase, mtu)
			wantPayload := wantPayloads[mtu][phaseIdx]
			if gotPayload != wantPayload {
				t.Fatalf(
					"mtu=%d phase=%s payload = %d, want %d",
					mtu,
					phase.Name,
					gotPayload,
					wantPayload,
				)
			}
		}
	}

	wantPorts := []int{5341, 5342, 5343, 5351, 5352, 5353}
	if len(seenPorts) != len(wantPorts) {
		t.Fatalf("unique port count = %d, want %d", len(seenPorts), len(wantPorts))
	}

	for _, want := range wantPorts {
		if _, ok := seenPorts[want]; !ok {
			t.Fatalf("missing expected port %d in resolved port set %v", want, seenPorts)
		}
	}
}

func TestPacketSizeMixSpeedEvaluation(t *testing.T) {
	t.Parallel()

	tc := PacketSizeMixSpeed()

	goodPhases := func() []runner.ThroughputPhaseReport {
		return []runner.ThroughputPhaseReport{
			{
				Name:          "64b",
				Bidirectional: true,
				PayloadBytes:  22,
				Report: runner.ThroughputReport{
					Protocol:        "udp",
					DurationSeconds: 30.0,
					UploadMbps:      1200.0,
					DownloadMbps:    1180.0,
					TotalMbps:       2380.0,
					UploadPPS:       2340000.0,
					DownloadPPS:     2300000.0,
					TotalPPS:        4640000.0,
				},
			},
			{
				Name:          "imix",
				Bidirectional: true,
				PayloadBytes:  576,
				Report: runner.ThroughputReport{
					Protocol:        "udp",
					DurationSeconds: 30.0,
					UploadMbps:      9800.0,
					DownloadMbps:    9700.0,
					TotalMbps:       19500.0,
					UploadPPS:       2120000.0,
					DownloadPPS:     2100000.0,
					TotalPPS:        4220000.0,
				},
			},
			{
				Name:          "full",
				Bidirectional: true,
				PayloadBytes:  1472,
				Report: runner.ThroughputReport{
					Protocol:        "udp",
					DurationSeconds: 30.0,
					UploadMbps:      19200.0,
					DownloadMbps:    19100.0,
					TotalMbps:       38300.0,
					UploadPPS:       1630000.0,
					DownloadPPS:     1620000.0,
					TotalPPS:        3250000.0,
				},
			},
		}
	}

	buildThroughput := func(phases []runner.ThroughputPhaseReport) *runner.ThroughputReport {
		return &runner.ThroughputReport{
			Protocol:        "udp",
			DurationSeconds: 90.0,
			UploadMbps:      19200.0,
			DownloadMbps:    19100.0,
			TotalMbps:       38300.0,
			UploadPPS:       1630000.0,
			DownloadPPS:     1620000.0,
			TotalPPS:        3250000.0,
			Phases:          phases,
		}
	}

	baseCardMetrics := func(chipShare uint32, stuckDrops uint32) *runner.CardMetricsReport {
		return &runner.CardMetricsReport{
			Before: runner.CardMetricsSample{SampleSequence: 1},
			After: runner.CardMetricsSample{
				SampleSequence:           20,
				ChipSharePercent:         chipShare,
				ChipShareMeasured:        true,
				DPFlowsTotal:             8,
				DPFlowsOffloaded:         8,
				DPFlowsOffloadedMeasured: true,
				StuckDropFlows:           stuckDrops,
				StuckDropFlowsMeasured:   true,
			},
		}
	}

	zero64BDownload := goodPhases()
	zero64BDownload[0].Report.DownloadMbps = 0
	zero64BDownload[0].Report.DownloadPPS = 0

	zeroIMIXUploadPPS := goodPhases()
	zeroIMIXUploadPPS[1].Report.UploadPPS = 0

	zeroFullTotal := goodPhases()
	zeroFullTotal[2].Report.TotalMbps = 0
	zeroFullTotal[2].Report.TotalPPS = 0

	cases := []struct {
		name         string
		phases       []runner.ThroughputPhaseReport
		chipShare    uint32
		stuckDrops   uint32
		routeRemoved bool
		wantStatus   runner.Status
	}{
		{
			name:         "passes with all three phases active and 95 percent offload",
			phases:       goodPhases(),
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusPass,
		},
		{
			name:         "fails when 64b phase has zero download traffic",
			phases:       zero64BDownload,
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when imix phase has zero upload PPS",
			phases:       zeroIMIXUploadPPS,
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when full phase has zero total throughput",
			phases:       zeroFullTotal,
			chipShare:    95,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when chip share drops below 90 percent",
			phases:       goodPhases(),
			chipShare:    89,
			stuckDrops:   0,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when stuck drop flows appear",
			phases:       goodPhases(),
			chipShare:    96,
			stuckDrops:   1,
			routeRemoved: false,
			wantStatus:   runner.StatusFail,
		},
		{
			name:         "fails when BGP default route disappears",
			phases:       goodPhases(),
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
					buildThroughput(item.phases),
					item.routeRemoved,
					19,
					nil,
					baseCardMetrics(item.chipShare, item.stuckDrops),
				)

				if res.Status != item.wantStatus {
					t.Fatalf("Status = %q (%s), want %q", res.Status, res.Reason, item.wantStatus)
				}
			},
		)
	}
}
