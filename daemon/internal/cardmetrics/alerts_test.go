package cardmetrics_test

// End-to-end alert tests drive raw collector inputs (OVS control-socket
// replies and port counters) through BuildSummary and EvaluateAlertsWithTracker
// without setting Summary fields by hand, verifying real alert firing, active
// alert preservation on collector failure, repeated collector failure alerts,
// unknown output format handling, and recovery after a real measurement.
//
// Example:
//
//	Input:  switch flow totals and active connection counts over a Unix socket
//	Output: alerts fire on real breaches, persist during collector failure, and
//	        clear only after a real successful measurement returns below threshold

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/notify"
)

func TestAlertsEndToEndFromRawCollectorInputThroughFailureAndRecovery(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var notifyCfg notify.Config
	manager := notify.FromConfig(notifyCfg, logger, nil)
	tracker := cardmetrics.NewCollectorFailureTracker(2)

	swPPS := uint32(100)
	swPct := uint8(10)
	drops := uint32(5)
	ctPct := uint8(50)
	ctV6 := uint32(2)
	ctLimit := uint32(4)

	alertCfg := ovsconfig.MetricsAlertsConfig{
		SoftwareFallbackPPS:          &swPPS,
		SoftwareFallbackPercent:      &swPct,
		CardDropsPerInterval:         &drops,
		ConntrackUtilizationPercent:  &ctPct,
		ConntrackIPv6DestinationsMax: &ctV6,
	}

	var mu sync.Mutex
	flowReply := "netdev@ovs-netdev:\n  flows: 2\n"
	ctReply := "1"
	software := uint64(100)
	socketPath := startFakeOVSControlServer(
		t,
		func(method string, _ []string) (string, string) {
			mu.Lock()
			defer mu.Unlock()

			switch method {
			case "dpctl/show":
				return flowReply, ""
			case "coverage/read-counter":
				return "1", ""
			case "dpctl/ct-get-nconns":
				return ctReply, ""
			default:
				return "", "unknown method"
			}
		},
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	collectStep := func(
		prev *cardmetrics.Snapshot,
		portRX uint64,
		portDrops uint64,
		at time.Time,
	) cardmetrics.Snapshot {
		var snap cardmetrics.Snapshot
		snap.CollectedAt = at
		snap.Ports = []cardmetrics.PortMetrics{
			{Name: "p0", HasPhysicalRX: true, RXPacketsPhy: portRX, RXDiscardsPhy: portDrops},
		}

		outcomes := make(map[string]string)
		ovsMetrics := &cardmetrics.OVSSwitchMetrics{Bridge: "br-wan"}

		dp, dpErr := cardmetrics.CollectOVSDatapath(ctx, socketPath)
		if dpErr != nil {
			outcomes["ovs_datapath"] = dpErr.Error()
		} else {
			outcomes["ovs_datapath"] = ""
			ovsMetrics.Datapath = dp
			ovsMetrics.PMDThreads = []cardmetrics.PMDThreadMetric{
				{CoreID: 6, PacketsReceived: software},
			}
		}

		snap.OVS = ovsMetrics

		ct, ctErr := cardmetrics.CollectOVSConntrack(ctx, socketPath, &ctLimit, nil)
		if ctErr != nil {
			outcomes["conntrack"] = ctErr.Error()
		} else {
			outcomes["conntrack"] = ""
			snap.Conntrack = ct
		}

		var elapsed time.Duration
		if prev != nil {
			elapsed = at.Sub(prev.CollectedAt)
		}

		snap.Summary = cardmetrics.BuildSummary(&snap, prev, elapsed)
		snap.ActiveAlerts = cardmetrics.EvaluateAlertsWithTracker(
			ctx,
			manager,
			&alertCfg,
			snap,
			tracker,
			outcomes,
			at,
		)

		return snap
	}

	t0 := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	// Step 1: baseline sample (interval rates are not_measured yet).
	s1 := collectStep(nil, 1000, 0, t0)
	if len(s1.ActiveAlerts) != 0 {
		t.Fatalf("baseline sample active alerts = %v, want none", s1.ActiveAlerts)
	}

	// Step 2: breaching sample (+250 SW pkts over 1s = 250 pps, 25% of 1000 port RX pkts,
	// +10 drops, 2 tracked connections = 50% of limit 4).
	mu.Lock()
	software = 350
	ctReply = "2"
	mu.Unlock()

	s2 := collectStep(&s1, 2000, 10, t0.Add(time.Second))
	if s2.Summary.ConntrackIPv6Destinations.IsMeasured() ||
		s2.Summary.DPFlowsOffloaded.IsMeasured() ||
		s2.Summary.StuckDropFlows.IsMeasured() {
		t.Fatal("aggregate counts cannot establish individual flow or address detail")
	}

	if s2.OVS.Datapath.EstimatedOffloadedPackets != 750 {
		t.Fatalf(
			"estimated hardware packets = %d, want 750",
			s2.OVS.Datapath.EstimatedOffloadedPackets,
		)
	}

	wantBreach := []string{
		"card-drops",
		"conntrack-utilization",
		"software-fallback-percent",
		"software-fallback-pps",
	}
	if !slices.Equal(s2.ActiveAlerts, wantBreach) {
		t.Fatalf("breaching active alerts = %v, want %v", s2.ActiveAlerts, wantBreach)
	}

	// Step 3 & 4: unknown control-socket output format fails both OVS collectors.
	// Active alerts must NEVER be cleared, and after 2 consecutive failures
	// collector-failure alerts must fire.
	mu.Lock()
	flowReply = "corrupted unknown format without required fields"
	ctReply = "corrupted unknown conntrack output"
	mu.Unlock()

	s3 := collectStep(&s2, 3000, 10, t0.Add(2*time.Second))
	// card-drops recovered to 0 because ports were still measured, while all 3
	// OVS/conntrack alerts MUST stay active because their collectors failed!
	wantDuringFirstFailure := []string{
		"conntrack-utilization",
		"software-fallback-percent",
		"software-fallback-pps",
	}
	if !slices.Equal(s3.ActiveAlerts, wantDuringFirstFailure) {
		t.Fatalf(
			"first failure active alerts = %v, want %v",
			s3.ActiveAlerts,
			wantDuringFirstFailure,
		)
	}

	s4 := collectStep(&s3, 4000, 10, t0.Add(3*time.Second))
	wantRepeatedFailure := []string{
		"collector-failure-conntrack",
		"collector-failure-ovs_datapath",
		"conntrack-utilization",
		"software-fallback-percent",
		"software-fallback-pps",
	}
	if !slices.Equal(s4.ActiveAlerts, wantRepeatedFailure) {
		t.Fatalf(
			"repeated failure active alerts = %v, want %v",
			s4.ActiveAlerts,
			wantRepeatedFailure,
		)
	}

	// Step 5 & 6: collectors return valid below-threshold measurements.
	// Step 5 restores valid datapath & conntrack (clearing collector failures and
	// conntrack alerts); Step 6 computes interval SW rates below threshold and
	// clears software-fallback alerts too.
	mu.Lock()
	flowReply = "netdev@ovs-netdev:\n  flows: 2\n"
	software = 360
	ctReply = "0"
	mu.Unlock()

	s5 := collectStep(&s4, 5000, 10, t0.Add(4*time.Second))
	if manager.Active("card_metrics", "collector-failure-ovs_datapath") ||
		manager.Active("card_metrics", "collector-failure-conntrack") {
		t.Fatalf("collector-failure alerts did not resolve after valid sample: %v", s5.ActiveAlerts)
	}

	if manager.Active("card_metrics", "conntrack-utilization") ||
		manager.Active("card_metrics", "conntrack-ipv6-destinations") {
		t.Fatalf("conntrack alerts did not resolve after valid sample: %v", s5.ActiveAlerts)
	}

	mu.Lock()
	software = 370
	mu.Unlock()

	s6 := collectStep(&s5, 6000, 10, t0.Add(5*time.Second))
	if len(s6.ActiveAlerts) != 0 {
		t.Fatalf("expected all alerts cleared after real recovery, got %v", s6.ActiveAlerts)
	}
}
