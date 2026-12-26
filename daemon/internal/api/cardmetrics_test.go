package api

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/wanstate"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

func TestGetCardMetrics(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run(
		"unconfigured returns configured false and available false",
		func(t *testing.T) {
			t.Parallel()
			cli := startTestServer(t, NewServer(testLogger(t), Dependencies{}))
			res, err := cli.GetCardMetrics(ctx, &mwanv1.GetCardMetricsRequest{})
			if err != nil {
				t.Fatal(err)
			}

			if res.GetConfigured() || res.GetAvailable() {
				t.Fatalf(
					"configured=%v available=%v, want false false",
					res.GetConfigured(),
					res.GetAvailable(),
				)
			}
		},
	)

	t.Run(
		"configured without sample returns pending response",
		func(t *testing.T) {
			t.Parallel()
			var deps Dependencies
			deps.LiveState = wanstate.New()
			deps.CardMetricsConfigured = func() bool { return true }

			cli := startTestServer(t, NewServer(testLogger(t), deps))
			res, err := cli.GetCardMetrics(ctx, &mwanv1.GetCardMetricsRequest{})
			if err != nil {
				t.Fatal(err)
			}

			if !res.GetConfigured() || res.GetAvailable() {
				t.Fatalf(
					"configured=%v available=%v, want true false",
					res.GetConfigured(),
					res.GetAvailable(),
				)
			}
		},
	)

	t.Run(
		"populated snapshot returns summary alerts and snapshot json",
		func(t *testing.T) {
			t.Parallel()
			store := wanstate.New()
			temp := int32(48750)
			collectedAt := time.Date(2026, 12, 21, 14, 15, 16, 0, time.UTC)

			var snap cardmetrics.Snapshot
			snap.CollectedAt = collectedAt
			snap.Bridge = "br-wan"
			snap.IntervalMillis = 1500
			snap.SampleSequence = 11
			snap.Summary.ChipInternalOOBTotal = cardmetrics.Measured(uint64(77))
			snap.Summary.ChipInternalOOBPerSec = cardmetrics.Measured(uint64(3))
			snap.Summary.HairpinOOBTotal = cardmetrics.Measured(uint64(2))
			snap.Summary.DPFlowsTotal = cardmetrics.Measured(uint64(500))
			snap.Summary.DPFlowsOffloaded = cardmetrics.Measured(uint64(475))
			snap.Summary.DPFlowsSoftware = cardmetrics.Measured(uint64(25))
			snap.Summary.SWPacketsPerSec = cardmetrics.Measured(uint64(120))
			snap.Summary.ChipSharePercent = cardmetrics.Measured(uint8(95))
			snap.Summary.StuckDropFlows = cardmetrics.Measured(uint32(1))
			snap.Summary.ConntrackTotal = cardmetrics.Measured(uint64(2048))
			snap.Summary.ConntrackIPv6Destinations = cardmetrics.Measured(uint32(64))
			snap.Summary.LearnedTable6Entries = cardmetrics.Measured(uint64(33))
			snap.Summary.RevFlowTablePerSec = cardmetrics.Measured(uint64(6))
			snap.Summary.Table0RefreshesPerMin = cardmetrics.Measured(uint64(4))
			snap.Summary.OVSPID = cardmetrics.Measured(uint32(9876))
			snap.Summary.OVSRestarts = cardmetrics.Measured(uint64(2))
			snap.Summary.OVSUptimeSeconds = cardmetrics.Measured(uint64(7200))
			snap.Summary.TemperatureMillicelsius = cardmetrics.Measured(temp)
			snap.ActiveAlerts = []string{"card-metrics:conntrack-limit"}
			store.SetCardMetrics(&snap)

			var deps Dependencies
			deps.LiveState = store
			deps.CardMetricsConfigured = func() bool { return true }

			cli := startTestServer(t, NewServer(testLogger(t), deps))
			res, err := cli.GetCardMetrics(ctx, &mwanv1.GetCardMetricsRequest{})
			if err != nil {
				t.Fatal(err)
			}

			if !res.GetConfigured() || !res.GetAvailable() {
				t.Fatalf(
					"configured=%v available=%v, want true true",
					res.GetConfigured(),
					res.GetAvailable(),
				)
			}

			if res.GetBridge() != "br-wan" || res.GetIntervalMillis() != 1500 ||
				res.GetSampleSequence() != 11 || res.GetCollectedAtEpoch() != collectedAt.Unix() {
				t.Fatalf("unexpected header: %+v", res)
			}

			summary := res.GetSummary()
			if summary == nil {
				t.Fatal("summary = nil, want populated summary")
			}

			if summary.GetChipInternalOobTotal() != 77 ||
				summary.GetChipInternalOobPerSec() != 3 ||
				summary.GetHairpinOobTotal() != 2 ||
				summary.GetDpFlowsTotal() != 500 ||
				summary.GetDpFlowsOffloaded() != 475 ||
				summary.GetDpFlowsSoftware() != 25 ||
				summary.GetSwPacketsPerSec() != 120 ||
				summary.GetChipSharePercent() != 95 ||
				summary.GetStuckDropFlows() != 1 ||
				summary.GetConntrackTotal() != 2048 ||
				summary.GetConntrackIpv6Destinations() != 64 ||
				summary.GetLearnedTable6Entries() != 33 ||
				summary.GetRevFlowTablePerSec() != 6 ||
				summary.GetTable0RefreshesPerMin() != 4 ||
				summary.GetOvsPid() != 9876 ||
				summary.GetOvsRestarts() != 2 ||
				summary.GetOvsUptimeSeconds() != 7200 {
				t.Fatalf("unexpected summary fields: %+v", summary)
			}

			if summary.TemperatureMillicelsius == nil || *summary.TemperatureMillicelsius != 48750 {
				t.Fatalf("temperature = %v, want 48750", summary.TemperatureMillicelsius)
			}

			if !slices.Equal(res.GetActiveAlerts(), snap.ActiveAlerts) {
				t.Fatalf("active alerts = %v, want %v", res.GetActiveAlerts(), snap.ActiveAlerts)
			}

			var decoded cardmetrics.Snapshot
			if err := json.Unmarshal([]byte(res.GetSnapshotJson()), &decoded); err != nil {
				t.Fatalf("decode snapshot json: %v", err)
			}

			if decoded.Bridge != "br-wan" || decoded.SampleSequence != 11 {
				t.Fatalf("decoded snapshot = %+v", decoded)
			}
		},
	)
}
