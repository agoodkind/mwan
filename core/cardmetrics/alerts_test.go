package cardmetrics_test

import (
	"log/slog"
	"testing"
	"time"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/ovsconfig"
)

func TestEvaluateAlertsWithTrackerFiresAndRecovers(t *testing.T) {
	t.Parallel()

	ctLimit := uint32(10)
	ctPct := uint8(80)
	alertCfg := &ovsconfig.MetricsAlertsConfig{
		ConntrackUtilizationPercent: &ctPct,
	}

	notifier, err := notify.New(notify.Config{}, slog.Default(), nil)
	if err != nil {
		t.Fatalf("notify.New: %v", err)
	}

	tracker := cardmetrics.NewCollectorFailureTracker(2)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	highSnap := cardmetrics.Snapshot{
		CollectedAt: now,
		Conntrack: &cardmetrics.ConntrackMetrics{
			Total:           9,
			ConfiguredLimit: &ctLimit,
		},
	}
	highSnap.Summary = cardmetrics.BuildSummary(&highSnap, nil, 0)

	active := cardmetrics.EvaluateAlertsWithTracker(
		t.Context(),
		notifier,
		alertCfg,
		highSnap,
		tracker,
		map[string]string{"ovsdb": ""},
		now,
	)
	if len(active) == 0 {
		t.Fatal("expected conntrack utilization alert to fire at 90%")
	}

	lowSnap := cardmetrics.Snapshot{
		CollectedAt: now.Add(time.Second),
		Conntrack: &cardmetrics.ConntrackMetrics{
			Total:           2,
			ConfiguredLimit: &ctLimit,
		},
	}
	lowSnap.Summary = cardmetrics.BuildSummary(&lowSnap, &highSnap, time.Second)

	active = cardmetrics.EvaluateAlertsWithTracker(
		t.Context(),
		notifier,
		alertCfg,
		lowSnap,
		tracker,
		map[string]string{"ovsdb": ""},
		now.Add(time.Second),
	)
	if len(active) != 0 {
		t.Fatalf("expected alerts to clear after recovery, got %+v", active)
	}
}
