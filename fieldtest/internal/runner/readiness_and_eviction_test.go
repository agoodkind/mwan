package runner

// Regression tests for MWAN-875 (stale OVS datapath flow flush and
// non-monotonic mid-run flow eviction deltas) and MWAN-876 (waiting for
// all required BGP peer address families before starting WatchRoute).
//
// Example:
//
//	When idle flows from a prior run evict mid-test so after.OffloadedPackets
//	drops below before.OffloadedPackets, summing positive interval deltas
//	preserves the active run's offloaded packet count.

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

var errSimulatedFlush = errors.New("simulated dpctl del-flows failure")

type readinessFakeGateway struct {
	Gateway

	mu           sync.Mutex
	events       []string
	flushErr     error
	seq          uint64
	bgpResponses []BGPStatus
	bgpCalls     int
}

func (g *readinessFakeGateway) record(event string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.events = append(g.events, event)
}

func (g *readinessFakeGateway) FlushDatapathFlows(context.Context) error {
	g.record("flush-dp-flows")

	return g.flushErr
}

func (g *readinessFakeGateway) CardMetrics(context.Context) (CardMetricsSample, error) {
	g.mu.Lock()
	g.seq++
	seq := g.seq
	g.events = append(g.events, "card-metrics")
	g.mu.Unlock()

	return CardMetricsSample{SampleSequence: seq}, nil
}

func (g *readinessFakeGateway) BGPStatus(context.Context) (BGPStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.events = append(g.events, "bgp-status")
	idx := min(g.bgpCalls, len(g.bgpResponses)-1)
	g.bgpCalls++

	if idx < 0 {
		return BGPStatus{}, nil
	}

	return g.bgpResponses[idx], nil
}

type readinessFakeHost struct {
	Host

	record func(string)
}

func (h *readinessFakeHost) WaitRoute(_ context.Context, _ string, prefix netip.Prefix) error {
	h.record("wait-route:" + prefix.String())

	return nil
}

func (h *readinessFakeHost) WatchRoute(
	ctx context.Context,
	_ string,
	prefix netip.Prefix,
) (<-chan RouteEvent, error) {
	h.record("watch-route:" + prefix.String())

	events := make(chan RouteEvent)
	go func() {
		<-ctx.Done()
		close(events)
	}()

	return events, nil
}

func TestBuildCardMetricsReportFromSamplesSurvivesMidRunEviction(t *testing.T) {
	t.Parallel()

	before := CardMetricsSample{
		SampleSequence:   10,
		OffloadedPackets: 1_454_930_699,
		SoftwarePackets:  10,
	}
	intermediate := []CardMetricsSample{
		{
			SampleSequence:   15,
			OffloadedPackets: 1_554_930_699,
			SoftwarePackets:  10,
		},
		{
			SampleSequence:   20,
			OffloadedPackets: 200_000_000,
			SoftwarePackets:  10,
		},
	}
	after := CardMetricsSample{
		SampleSequence:           25,
		ChipSharePercent:         0,
		ChipShareMeasured:        false,
		DPFlowsTotal:             8,
		DPFlowsOffloaded:         8,
		DPFlowsOffloadedMeasured: true,
		OffloadedPackets:         1_257_533_078,
		SoftwarePackets:          10,
		StuckDropFlows:           0,
		StuckDropFlowsMeasured:   true,
	}

	report := buildCardMetricsReportFromSamples(before, intermediate, after)
	wantDelta := uint64(100_000_000 + 1_057_533_078)
	if report.OffloadedPacketsDelta != wantDelta {
		t.Fatalf("OffloadedPacketsDelta = %d, want %d", report.OffloadedPacketsDelta, wantDelta)
	}

	if report.OffloadedPacketsPercent != 100.0 {
		t.Fatalf("OffloadedPacketsPercent = %.2f, want 100.0", report.OffloadedPacketsPercent)
	}

	got := Evaluate(
		Test{
			ID: "single-isp-vxlan-speed",
			Offload: &OffloadCheck{
				RequireOffloadedFlows: true,
				MinChipSharePercent:   90,
				MaxStuckDropFlows:     0,
			},
		},
		1500,
		[]StreamReport{{Name: "ipv4-out", Sent: 100, Received: 100}},
		false,
		0,
		4,
		nil,
		report,
	)
	if got.Status != StatusPass || got.CardMetrics == nil || !got.CardMetrics.OffloadVerified {
		t.Fatalf(
			"Evaluate() = (status=%q reason=%q verified=%v), want pass with verified offload",
			got.Status,
			got.Reason,
			got.CardMetrics != nil && got.CardMetrics.OffloadVerified,
		)
	}
}

func TestStartMTUMonitorFlushesDatapathAndWaitsForBGPFamilies(t *testing.T) {
	t.Parallel()

	gw := &readinessFakeGateway{
		bgpResponses: []BGPStatus{
			{
				Announcing:     true,
				AllEstablished: true,
				Peers: []BGPPeerStatus{
					{
						Address:      "fd00:10::2",
						AFI:          "ipv6",
						SessionState: "ESTABLISHED",
						Established:  true,
					},
				},
			},
			{
				Announcing:     true,
				AllEstablished: true,
				Peers: []BGPPeerStatus{
					{
						Address:      "fd00:10::2",
						AFI:          "ipv6",
						SessionState: "ESTABLISHED",
						Established:  true,
					},
					{
						Address:      "10.0.0.2",
						AFI:          "ipv6",
						SessionState: "ESTABLISHED",
						Established:  true,
					},
				},
			},
		},
	}
	host := &readinessFakeHost{record: gw.record}
	testCase := Test{
		ID: "single-isp-vxlan-speed",
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:      "probe",
		WatchedRoute: netip.MustParsePrefix("0.0.0.0/0"),
	}

	mon, err := startMTUMonitor(t.Context(), testCase, host, gw, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("startMTUMonitor() unexpected error: %v", err)
	}

	mon.stopWatch()
	_, _, _ = mon.routeWatcher.wait()

	wantEvents := []string{
		"flush-dp-flows",
		"card-metrics",
		"card-metrics",
		"bgp-status",
		"bgp-status",
		"wait-route:0.0.0.0/0",
		"wait-route:::/0",
		"watch-route:0.0.0.0/0",
	}
	if !slices.Equal(gw.events, wantEvents) {
		t.Fatalf("events = %v, want %v", gw.events, wantEvents)
	}
}

func TestStartMTUMonitorFailsOnFlushErrorAndMissingIPv4Peer(t *testing.T) {
	t.Parallel()

	t.Run(
		"flush datapath error fails loudly",
		func(t *testing.T) {
			t.Parallel()

			gw := &readinessFakeGateway{flushErr: errSimulatedFlush}
			host := &readinessFakeHost{record: gw.record}

			_, err := startMTUMonitor(
				t.Context(),
				Test{ID: "flush-error"},
				host,
				gw,
				slog.New(slog.DiscardHandler),
			)
			if !errors.Is(err, errSimulatedFlush) {
				t.Fatalf("startMTUMonitor() error = %v, want %v", err, errSimulatedFlush)
			}
		},
	)

	t.Run(
		"missing IPv4 peer fails when context expires",
		func(t *testing.T) {
			t.Parallel()

			gw := &readinessFakeGateway{
				bgpResponses: []BGPStatus{
					{
						Announcing:     true,
						AllEstablished: true,
						Peers: []BGPPeerStatus{
							{
								Address:      "fd00:10::2",
								AFI:          "ipv6",
								SessionState: "ESTABLISHED",
								Established:  true,
							},
						},
					},
				},
			}
			host := &readinessFakeHost{record: gw.record}
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()

			err := waitBGPEstablished(
				ctx,
				[]netip.Prefix{
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				},
				gw,
				slog.New(slog.DiscardHandler),
			)
			if !errors.Is(err, errBGPNotReady) {
				t.Fatalf("waitBGPEstablished() error = %v, want %v", err, errBGPNotReady)
			}

			_ = host
		},
	)
}
