package cardmetrics_test

// End-to-end alert tests drive raw collector inputs (OVS control-socket
// replies and port counters) through BuildSummary and EvaluateAlertsWithTracker
// without setting Summary fields by hand, verifying real alert firing, active
// alert preservation on collector failure, repeated collector failure alerts,
// unknown output format handling, and recovery after a real measurement.
//
// Example:
//
//	Input:  raw dpctl/dump-flows and dpctl/dump-conntrack replies over Unix socket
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
	flowReply := "ufid:1, recirc_id(0), packets:100, bytes:6400, used:0.1s, offloaded:yes, dp:tc, actions:2\n" +
		"ufid:2, recirc_id(0), packets:100, bytes:6400, used:0.1s, offloaded:no, dp:ovs, actions:3\n"
	ctReply := "udp,orig=(src=2001:db8:1::1,dst=2001:db8:2::1,sport=1000,dport=53),reply=(src=2001:db8:2::1,dst=2001:db8:1::1,sport=53,dport=1000),zone=1\n"
	socketPath := startFakeOVSControlServer(
		t,
		func(method string, _ []string) (string, string) {
			mu.Lock()
			defer mu.Unlock()

			switch method {
			case "dpctl/dump-flows":
				return flowReply, ""
			case "coverage/show":
				return "Event coverage, avg rate over last: 5 seconds:\nrev_flow_table 0.0/sec 0.0/sec 0.0/sec total: 1\n", ""
			case "dpctl/dump-conntrack":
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
			{Name: "p0", RXPacketsPhy: portRX, RXDiscardsPhy: portDrops},
		}

		outcomes := make(map[string]string)
		ovsMetrics := &cardmetrics.OVSSwitchMetrics{Bridge: "br-wan"}

		dp, dpErr := cardmetrics.CollectOVSDatapath(ctx, socketPath)
		if dpErr != nil {
			outcomes["ovs_datapath"] = dpErr.Error()
		} else {
			outcomes["ovs_datapath"] = ""
			ovsMetrics.Datapath = dp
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
	// +10 drops, 2 conntrack IPv6 destinations = 50% of limit 4).
	mu.Lock()
	flowReply = "ufid:1, recirc_id(0), packets:850, bytes:54400, used:0.1s, offloaded:yes, dp:tc, actions:2\n" +
		"ufid:2, recirc_id(0), packets:350, bytes:22400, used:0.1s, offloaded:no, dp:ovs, actions:3\n"
	ctReply = "udp,orig=(src=2001:db8:1::1,dst=2001:db8:2::1,sport=1000,dport=53),reply=(src=2001:db8:2::1,dst=2001:db8:1::1,sport=53,dport=1000),zone=1\n" +
		"udp,orig=(src=2001:db8:1::2,dst=2001:db8:2::2,sport=1001,dport=53),reply=(src=2001:db8:2::2,dst=2001:db8:1::2,sport=53,dport=1001),zone=1\n"
	mu.Unlock()

	s2 := collectStep(&s1, 2000, 10, t0.Add(time.Second))
	wantBreach := []string{
		"card-drops",
		"conntrack-ipv6-destinations",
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
	// card-drops recovered to 0 because ports were still measured, while all 4
	// OVS/conntrack alerts MUST stay active because their collectors failed!
	wantDuringFirstFailure := []string{
		"conntrack-ipv6-destinations",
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
		"conntrack-ipv6-destinations",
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
	flowReply = "ufid:1, recirc_id(0), packets:1850, bytes:118400, used:0.1s, offloaded:yes, dp:tc, actions:2\n" +
		"ufid:2, recirc_id(0), packets:360, bytes:23040, used:0.1s, offloaded:no, dp:ovs, actions:3\n"
	ctReply = "udp,orig=(src=2001:db8:1::1,dst=2001:db8:2::1,sport=1000,dport=53),reply=(src=2001:db8:2::1,dst=2001:db8:1::1,sport=53,dport=1000),zone=1\n"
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
	flowReply = "ufid:1, recirc_id(0), packets:2840, bytes:181760, used:0.1s, offloaded:yes, dp:tc, actions:2\n" +
		"ufid:2, recirc_id(0), packets:370, bytes:23680, used:0.1s, offloaded:no, dp:ovs, actions:3\n"
	mu.Unlock()

	s6 := collectStep(&s5, 6000, 10, t0.Add(5*time.Second))
	if len(s6.ActiveAlerts) != 0 {
		t.Fatalf("expected all alerts cleared after real recovery, got %v", s6.ActiveAlerts)
	}
}
