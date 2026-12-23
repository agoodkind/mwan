package cardmetrics_test

// Unit tests for EvaluateAlerts verify direct notify.Notifier firing and
// resolution across software fallback, card drops, conntrack utilization, and
// IPv6 destination thresholds using the production notify.Manager.
//
// Example:
//
//	Input:  Snapshot exceeding card drops and conntrack utilization, then recovering
//	Output: notify.Manager marks alerts active on breach and clears them on recovery

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/notify"
)

func TestEvaluateAlertsFiresAndResolvesViaNotifyManager(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var emailCfg notify.EmailConfig
	var notifyCfg notify.Config
	manager := notify.FromConfig(emailCfg, notifyCfg, logger, "cardmetrics-test")

	swPPS := uint32(100)
	swPct := uint8(5)
	drops := uint32(10)
	ctPct := uint8(80)
	ctV6 := uint32(2000)

	var alertCfg ovsconfig.MetricsAlertsConfig
	alertCfg.SoftwareFallbackPPS = &swPPS
	alertCfg.SoftwareFallbackPercent = &swPct
	alertCfg.CardDropsPerInterval = &drops
	alertCfg.ConntrackUtilizationPercent = &ctPct
	alertCfg.ConntrackIPv6DestinationsMax = &ctV6

	var breaching cardmetrics.Snapshot
	breaching.Summary.SWPacketsPerSec = 250
	breaching.Summary.SoftwareFallbackPercentVal = 12
	breaching.Summary.IntervalCardDrops = 25
	breaching.Summary.ConntrackUtilizationPct = 85
	breaching.Summary.ConntrackIPv6Destinations = 2000

	now := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	ctx := context.Background()
	active := cardmetrics.EvaluateAlerts(ctx, manager, &alertCfg, breaching, now)

	want := []string{
		"card-drops",
		"conntrack-ipv6-destinations",
		"conntrack-utilization",
		"software-fallback-percent",
		"software-fallback-pps",
	}
	if !slices.Equal(active, want) {
		t.Fatalf("unexpected active alerts: got=%v want=%v", active, want)
	}

	for _, key := range want {
		if !manager.Active("card_metrics", key) {
			t.Fatalf("expected notify.Manager alert %q to be active", key)
		}
	}

	var recovered cardmetrics.Snapshot
	recovered.Summary.SWPacketsPerSec = 10
	recovered.Summary.SoftwareFallbackPercentVal = 1
	recovered.Summary.IntervalCardDrops = 0
	recovered.Summary.ConntrackUtilizationPct = 40
	recovered.Summary.ConntrackIPv6Destinations = 500

	after := cardmetrics.EvaluateAlerts(ctx, manager, &alertCfg, recovered, now.Add(time.Second))
	if len(after) != 0 {
		t.Fatalf("expected zero active alerts after recovery, got %v", after)
	}

	for _, key := range want {
		if manager.Active("card_metrics", key) {
			t.Fatalf("expected notify.Manager alert %q to resolve", key)
		}
	}
}
