package runner

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

type fakeCardProgressGateway struct {
	Gateway

	samples    []CardMetricsSample
	errs       []error
	callIdx    int
	quietFlags []bool
}

func (g *fakeCardProgressGateway) CardMetrics(ctx context.Context) (CardMetricsSample, error) {
	idx := g.callIdx
	g.callIdx++
	g.quietFlags = append(g.quietFlags, IsQuietCardMetrics(ctx))

	if idx < len(g.errs) && g.errs[idx] != nil {
		return CardMetricsSample{}, g.errs[idx]
	}

	if idx < len(g.samples) {
		return g.samples[idx], nil
	}

	return CardMetricsSample{}, nil
}

func TestCardProgressTrackerUnavailableTransitionLogs(t *testing.T) {
	t.Parallel()

	errUnavailable := errors.New("rpc error: code = Unavailable desc = connection refused")
	gw := &fakeCardProgressGateway{
		samples: []CardMetricsSample{
			{SampleSequence: 2, OffloadedPackets: 2000, SoftwarePackets: 100},
			{},
			{},
			{SampleSequence: 5, OffloadedPackets: 5000, SoftwarePackets: 200},
		},
		errs: []error{nil, errUnavailable, errUnavailable, nil},
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	start := time.Now().Add(-5 * time.Second)
	tracker := &cardProgressTracker{
		testID:    "unidir-udp-offload-freeze",
		mtu:       1500,
		startTime: start,
		prevTime:  start,
		prev: CardMetricsSample{
			SampleSequence:   1,
			OffloadedPackets: 1000,
			SoftwarePackets:  50,
		},
		unavailable:   false,
		gatewayClient: gw,
		logger:        logger,
		timeline:      nil,
	}

	for range 4 {
		tracker.sample(t.Context())
	}

	for i, quiet := range gw.quietFlags {
		if !quiet {
			t.Fatalf("call %d did not set quiet card metrics context", i)
		}
	}

	logs := buf.String()
	pausedCount := strings.Count(
		logs,
		"card metrics polling paused while mwan-daemon is unavailable",
	)
	if pausedCount != 1 {
		t.Fatalf("paused log count = %d, want 1; logs:\n%s", pausedCount, logs)
	}

	resumedCount := strings.Count(logs, "card metrics polling resumed")
	if resumedCount != 1 {
		t.Fatalf("resumed log count = %d, want 1; logs:\n%s", resumedCount, logs)
	}

	if strings.Contains(logs, "level=ERROR") {
		t.Fatalf("unexpected ERROR log during background polling:\n%s", logs)
	}

	if len(tracker.timeline) != 2 {
		t.Fatalf("len(timeline) = %d, want 2", len(tracker.timeline))
	}
}
