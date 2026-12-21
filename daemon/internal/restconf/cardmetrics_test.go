package restconf

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

func TestCardMetricsLiveItemsNilSnapshot(t *testing.T) {
	t.Parallel()

	items, err := CardMetricsLiveItems(nil)
	if err != nil {
		t.Fatalf("CardMetricsLiveItems(nil) error = %v", err)
	}

	if items != nil {
		t.Fatalf("CardMetricsLiveItems(nil) = %+v, want nil", items)
	}
}

func TestCardMetricsLiveItemsProjectsAllLeaves(t *testing.T) {
	t.Parallel()

	temp := int32(54300)
	var snap cardmetrics.Snapshot
	snap.CollectedAt = time.Date(2026, 12, 21, 11, 22, 33, 0, time.UTC)
	snap.Bridge = "br-wan"
	snap.IntervalMillis = 2000
	snap.SampleSequence = 9
	snap.Summary.ChipInternalOOBTotal = 120
	snap.Summary.ChipInternalOOBPerSec = 5
	snap.Summary.HairpinOOBTotal = 3
	snap.Summary.DPFlowsTotal = 400
	snap.Summary.DPFlowsOffloaded = 380
	snap.Summary.DPFlowsSoftware = 20
	snap.Summary.SWPacketsPerSec = 75
	snap.Summary.ChipSharePercent = 95
	snap.Summary.StuckDropFlows = 1
	snap.Summary.ConntrackTotal = 1024
	snap.Summary.ConntrackIPv6Destinations = 42
	snap.Summary.LearnedTable6Entries = 18
	snap.Summary.RevFlowTablePerSec = 4
	snap.Summary.Table0RefreshesPerMin = 2
	snap.Summary.OVSPID = 4321
	snap.Summary.OVSRestarts = 1
	snap.Summary.OVSUptimeSeconds = 86400
	snap.Summary.TemperatureMillicelsius = &temp
	snap.ActiveAlerts = []string{"card-metrics:card-drops", "card-metrics:software-fallback"}

	items, err := CardMetricsLiveItems(&snap)
	if err != nil {
		t.Fatalf("CardMetricsLiveItems error = %v", err)
	}

	byPath := make(map[string][]string, len(items))

	for _, item := range items {
		byPath[item.Path] = append(byPath[item.Path], item.Value)
	}

	expected := map[string]string{
		cardMetricsBasePath + "/collected-at":                "2026-12-21T11:22:33Z",
		cardMetricsBasePath + "/bridge":                      "br-wan",
		cardMetricsBasePath + "/interval-millis":             "2000",
		cardMetricsBasePath + "/sample-sequence":             "9",
		cardMetricsBasePath + "/chip-internal-oob-total":     "120",
		cardMetricsBasePath + "/chip-internal-oob-per-sec":   "5",
		cardMetricsBasePath + "/hairpin-oob-total":           "3",
		cardMetricsBasePath + "/dp-flows-total":              "400",
		cardMetricsBasePath + "/dp-flows-offloaded":          "380",
		cardMetricsBasePath + "/dp-flows-software":           "20",
		cardMetricsBasePath + "/sw-packets-per-sec":          "75",
		cardMetricsBasePath + "/chip-share-percent":          "95",
		cardMetricsBasePath + "/stuck-drop-flows":            "1",
		cardMetricsBasePath + "/conntrack-total":             "1024",
		cardMetricsBasePath + "/conntrack-ipv6-destinations": "42",
		cardMetricsBasePath + "/learned-table6-entries":      "18",
		cardMetricsBasePath + "/rev-flow-table-per-sec":      "4",
		cardMetricsBasePath + "/table0-refreshes-per-min":    "2",
		cardMetricsBasePath + "/ovs-pid":                     "4321",
		cardMetricsBasePath + "/ovs-restarts":                "1",
		cardMetricsBasePath + "/ovs-uptime-seconds":          "86400",
		cardMetricsBasePath + "/temperature-millicelsius":    "54300",
	}

	for path, want := range expected {
		vals := byPath[path]
		if len(vals) != 1 || vals[0] != want {
			t.Errorf("leaf %s = %v, want [%s]", path, vals, want)
		}
	}

	alerts := byPath[cardMetricsBasePath+"/active-alerts"]
	if !slices.Equal(alerts, snap.ActiveAlerts) {
		t.Fatalf("active-alerts = %v, want %v", alerts, snap.ActiveAlerts)
	}

	rawJSON := byPath[cardMetricsBasePath+"/snapshot-json"]
	if len(rawJSON) != 1 {
		t.Fatalf("snapshot-json count = %d, want 1", len(rawJSON))
	}

	var decoded cardmetrics.Snapshot
	if err := json.Unmarshal([]byte(rawJSON[0]), &decoded); err != nil {
		t.Fatalf("decode snapshot-json: %v", err)
	}

	if decoded.Bridge != "br-wan" || decoded.Summary.OVSPID != 4321 {
		t.Fatalf("decoded snapshot = %+v, want bridge br-wan pid 4321", decoded)
	}
}

func TestCardMetricsLiveItemsOmitsOptionalTemperature(t *testing.T) {
	t.Parallel()

	var snap cardmetrics.Snapshot
	snap.Bridge = "br-wan"
	snap.IntervalMillis = 1000

	items, err := CardMetricsLiveItems(&snap)
	if err != nil {
		t.Fatalf("CardMetricsLiveItems error = %v", err)
	}

	for _, item := range items {
		if item.Path == cardMetricsBasePath+"/temperature-millicelsius" {
			t.Fatalf("unexpected temperature leaf emitted: %+v", item)
		}
	}
}
