package cardmetrics_test

// Deterministic synctest tests verify independent per-collector deadlines and
// exponential poll-skipping backoff without real sleeps.
//
// Example:
//
//	Input:  SwitchTelemetrySource timing out on consecutive samples while ReadBGP succeeds
//	Output: ReadBGP still succeeds and SwitchTelemetry backs off 1, then 2 skipped polls

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestCollectorTimeoutBacksOffWithoutStarvingBGP(t *testing.T) {
	t.Parallel()

	synctest.Test(
		t,
		func(t *testing.T) {
			var switchCalls atomic.Int32
			var bgpCalls atomic.Int32

			var metricsCfg ovsconfig.MetricsConfig
			metricsCfg.IntervalMillis = 200

			var ovsCfg ovsconfig.Config
			ovsCfg.Bridge = "br-test"
			ovsCfg.Metrics = &metricsCfg

			var svcCfg cardmetrics.ServiceConfig
			svcCfg.OVS = &ovsCfg
			svcCfg.SwitchTelemetry = cardmetrics.SwitchTelemetrySourceFunc(
				func(ctx context.Context, _ cardmetrics.SwitchTelemetryRequest) (
					*cardmetrics.SwitchTelemetrySample,
					error,
				) {
					switchCalls.Add(1)
					<-ctx.Done()

					return nil, ctx.Err()
				},
			)
			svcCfg.ReadBGP = func(ctx context.Context) *cardmetrics.BGPMetrics {
				if ctx.Err() != nil {
					t.Errorf("ReadBGP received expired context: %v", ctx.Err())
				}

				bgpCalls.Add(1)

				return &cardmetrics.BGPMetrics{UnknownPeerBFD: 0, Peers: nil}
			}

			service := cardmetrics.NewService(svcCfg, nil, nil)
			baseTime := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

			// Sample 1: switch times out -> sets delay=1, skip=1.
			s1 := service.SampleOnce(context.Background(), baseTime)
			if s1.BGP == nil {
				t.Fatal("sample 1 BGP is nil after switch timeout")
			}

			// Sample 2: switch is skipped (skip=1 -> 0).
			s2 := service.SampleOnce(context.Background(), baseTime.Add(200*time.Millisecond))
			if s2.BGP == nil {
				t.Fatal("sample 2 BGP is nil")
			}

			// Sample 3: switch is retried and times out again -> delay=2, skip=2.
			_ = service.SampleOnce(context.Background(), baseTime.Add(400*time.Millisecond))
			// Sample 4 and 5: switch is skipped twice.
			_ = service.SampleOnce(context.Background(), baseTime.Add(600*time.Millisecond))
			_ = service.SampleOnce(context.Background(), baseTime.Add(800*time.Millisecond))

			if got := switchCalls.Load(); got != 2 {
				t.Fatalf("switch calls = %d, want 2 (1 initial + 1 retry after backoff)", got)
			}

			if got := bgpCalls.Load(); got != 5 {
				t.Fatalf("BGP calls = %d, want 5", got)
			}
		},
	)
}
