package cardmetrics_test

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
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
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

		var svcCfg cardmetrics.ServiceConfig
		svcCfg.OVS = &ovsCfg

		var mu sync.Mutex
		var samples []cardmetrics.Snapshot
		sink := func(snap cardmetrics.Snapshot) {
			mu.Lock()
			samples = append(samples, snap)
			mu.Unlock()
		}

		service := cardmetrics.NewService(svcCfg, sink, nil)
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
