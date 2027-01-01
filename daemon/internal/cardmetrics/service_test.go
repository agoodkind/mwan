package cardmetrics

// Unit tests for Service polling use Go 1.27 testing/synctest to verify
// deterministic polling intervals and clean cancellation without real sleeps
// or custom clock interfaces.
//
// Example:
//
//	Input:  Service with interval-millis 500 run inside synctest for 1250 ms
//	Output: 3 sequential Snapshots delivered to sink at t=0, t=500ms, t=1000ms

import (
	"context"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestServiceRunPollsOnConfiguredIntervalWithSynctest(t *testing.T) {
	t.Parallel()

	runBubble := func(t *testing.T) {
		var metricsCfg ovsconfig.MetricsConfig
		metricsCfg.IntervalMillis = 500

		var ovsCfg ovsconfig.Config
		ovsCfg.Bridge = "br-test"
		ovsCfg.Metrics = &metricsCfg

		var svcCfg ServiceConfig
		svcCfg.OVS = &ovsCfg

		var mu sync.Mutex
		var samples []Snapshot
		sink := func(snap Snapshot) {
			mu.Lock()
			samples = append(samples, snap)
			mu.Unlock()
		}

		service := NewService(svcCfg, sink, nil)
		ctx, cancel := context.WithCancel(context.Background())

		done := make(chan error, 1)
		go func() {
			done <- service.Run(ctx)
		}()

		synctest.Wait()
		time.Sleep(1250 * time.Millisecond)
		synctest.Wait()

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Service.Run returned error: %v", err)
		}

		mu.Lock()
		got := len(samples)
		var firstSeq, lastSeq uint64
		if got > 0 {
			firstSeq = samples[0].SampleSequence
			lastSeq = samples[got-1].SampleSequence
		}

		mu.Unlock()

		if got != 3 || firstSeq != 1 || lastSeq != 3 {
			t.Fatalf(
				"expected 3 samples with sequences 1..3, got count=%d first=%d last=%d",
				got,
				firstSeq,
				lastSeq,
			)
		}
	}

	synctest.Test(t, runBubble)
}

func TestServiceGivesBGPAFreshDeadline(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T) {
		var cfg ServiceConfig
		cfg.OVS = &ovsconfig.Config{Metrics: &ovsconfig.MetricsConfig{IntervalMillis: 1000}}
		cfg.ReadRuntime = func() *RuntimeMetrics {
			<-time.After(time.Second)

			return nil
		}
		cfg.ReadBGP = func(ctx context.Context) *BGPMetrics {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != time.Second || ctx.Err() != nil {
				t.Fatalf("BGP deadline = %v, err = %v", deadline, ctx.Err())
			}

			return &BGPMetrics{}
		}

		service := NewService(cfg, nil, nil)
		if snap := service.SampleOnce(t.Context(), time.Now()); snap.BGP == nil {
			t.Fatal("missing BGP sample")
		}
	}

	synctest.Test(t, run)
}

func TestCollectorTimeoutBackoff(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T) {
		retries := make(map[string]collectorRetry)
		tracker := NewCollectorFailureTracker(2)
		var attempts []int

		for cycle := range 11 {
			snap := Snapshot{IntervalMillis: 1000}
			poll := switchPoll{snap: &snap, retries: retries, outcomes: make(map[string]string)}
			slow := func(ctx context.Context) (*OVSDatapathMetrics, error) {
				attempts = append(attempts, cycle)
				switch cycle {
				case 0:
					<-ctx.Done()

					return nil, ctx.Err()
				case 2, 8:
					return nil, os.ErrDeadlineExceeded
				default:
					return &OVSDatapathMetrics{}, nil
				}
			}

			collect(t.Context(), poll, "ovs_datapath", slow)

			fast := func(ctx context.Context) (*ConntrackMetrics, error) {
				deadline, ok := ctx.Deadline()

				if !ok || time.Until(deadline) != time.Second {
					t.Fatal("connection collector did not receive a fresh deadline")
				}

				return &ConntrackMetrics{}, ctx.Err()
			}
			if collect(t.Context(), poll, "conntrack", fast) == nil {
				t.Fatalf("missing connection count at cycle %d", cycle)
			}

			alerts := EvaluateAlertsWithTracker(
				t.Context(),
				nil,
				nil,
				snap,
				tracker,
				poll.outcomes,
				time.Now(),
			)
			wantAlert := cycle >= 2 && cycle < 5
			if slices.Contains(alerts, "collector-failure-ovs_datapath") != wantAlert {
				t.Fatalf("alerts at cycle %d = %v", cycle, alerts)
			}
		}

		if want := []int{0, 2, 5, 6, 7, 8, 10}; !slices.Equal(attempts, want) {
			t.Fatalf("datapath attempts = %v, want %v", attempts, want)
		}
	}

	synctest.Test(t, run)
}
