package wanstate

import (
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

func TestStoreSetCardMetricsDeepCopiesAndClears(t *testing.T) {
	t.Parallel()

	store := New()
	if got := store.Snapshot().CardMetrics; got != nil {
		t.Fatalf("initial CardMetrics = %+v, want nil", got)
	}

	temp := int32(51250)
	var input cardmetrics.Snapshot
	input.CollectedAt = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	input.Bridge = "br-wan"
	input.IntervalMillis = 1000
	input.SampleSequence = 7
	input.Summary.ChipInternalOOBTotal = cardmetrics.Measured(uint64(19))
	input.Summary.TemperatureMillicelsius = cardmetrics.Measured(temp)
	input.ActiveAlerts = []string{"card-metrics:card-drops"}
	input.Ports = []cardmetrics.PortMetrics{{Name: "p0", Kind: "dpdk"}}

	store.SetCardMetrics(&input)

	// Mutate caller input after storing; store must keep an isolated copy.
	temp = 99999
	input.Bridge = "mutated"
	input.ActiveAlerts[0] = "mutated-alert"
	input.Ports[0].Name = "mutated-port"

	snap := store.Snapshot().CardMetrics
	if snap == nil {
		t.Fatal("stored CardMetrics = nil, want snapshot")
	}

	if snap.Bridge != "br-wan" || snap.SampleSequence != 7 {
		t.Fatalf("stored header = %+v, want bridge br-wan seq 7", snap)
	}

	if !snap.Summary.TemperatureMillicelsius.IsMeasured() ||
		snap.Summary.TemperatureMillicelsius.ValueOrZero() != 51250 {
		t.Fatalf(
			"stored temperature = %+v, want measured 51250",
			snap.Summary.TemperatureMillicelsius,
		)
	}

	if len(snap.ActiveAlerts) != 1 || snap.ActiveAlerts[0] != "card-metrics:card-drops" {
		t.Fatalf("stored alerts = %v, want [card-metrics:card-drops]", snap.ActiveAlerts)
	}

	if len(snap.Ports) != 1 || snap.Ports[0].Name != "p0" {
		t.Fatalf("stored ports = %+v, want [p0]", snap.Ports)
	}

	// Mutate returned snapshot; subsequent reads must remain unchanged.
	snap.ActiveAlerts[0] = "caller-edited"
	*snap.Summary.TemperatureMillicelsius.Value = 12345

	again := store.Snapshot().CardMetrics
	if again.ActiveAlerts[0] != "card-metrics:card-drops" {
		t.Fatalf("second read alerts = %v, want original", again.ActiveAlerts)
	}

	if again.Summary.TemperatureMillicelsius.ValueOrZero() != 51250 {
		t.Fatalf(
			"second read temperature = %+v, want measured 51250",
			again.Summary.TemperatureMillicelsius,
		)
	}

	store.SetCardMetrics(nil)

	if cleared := store.Snapshot().CardMetrics; cleared != nil {
		t.Fatalf("cleared CardMetrics = %+v, want nil", cleared)
	}
}
