package ovs

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeSoakHost struct {
	runner.Host

	mu           sync.Mutex
	ispAV4Up     bool
	ispAV6Up     bool
	targetEvents []string
	phases       []runner.ThroughputSpec
}

func (h *fakeSoakHost) RunThroughput(
	_ context.Context,
	spec runner.ThroughputSpec,
	_ int,
) (runner.ThroughputReport, error) {
	h.mu.Lock()
	h.phases = append(h.phases, spec)
	h.mu.Unlock()

	return runner.ThroughputReport{
		Protocol:        spec.Protocol,
		DurationSeconds: spec.Duration.Seconds(),
		UploadMbps:      4000.0,
		DownloadMbps:    4000.0,
		TotalMbps:       8000.0,
		UploadPPS:       330000.0,
		DownloadPPS:     330000.0,
		TotalPPS:        660000.0,
	}, nil
}

func (h *fakeSoakHost) SetLoopbackAddr(
	_ context.Context,
	nsName string,
	addr netip.Prefix,
	present bool,
) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	action := "remove"
	if present {
		action = "add"
	}

	h.targetEvents = append(h.targetEvents, nsName+":"+action+":"+addr.String())
	if addr.Addr().Is4() {
		h.ispAV4Up = present
	} else {
		h.ispAV6Up = present
	}

	return nil
}

type fakeSoakGateway struct {
	runner.Gateway

	host        *fakeSoakHost
	forceUnheal bool
}

func (g *fakeSoakGateway) ProviderStatuses(context.Context) ([]runner.ProviderStatus, error) {
	g.host.mu.Lock()
	v4Up := g.host.ispAV4Up
	v6Up := g.host.ispAV6Up
	g.host.mu.Unlock()

	if g.forceUnheal {
		v4Up = true
		v6Up = true
	}

	return []runner.ProviderStatus{
		{
			Name:        "isp-a",
			LinkUp:      true,
			IPv4Healthy: v4Up,
			IPv6Healthy: v6Up,
		},
		{
			Name:        "isp-b",
			LinkUp:      true,
			IPv4Healthy: true,
			IPv6Healthy: true,
		},
	}, nil
}

func TestSustainedSoakMidrunOutageSpec(t *testing.T) {
	t.Parallel()

	tc := SustainedSoakMidrunOutage()
	if tc.ID != sustainedSoakMidrunOutageID {
		t.Fatalf("ID = %q, want %q", tc.ID, sustainedSoakMidrunOutageID)
	}

	if tc.Action == nil || tc.ActionBeforeTraffic || tc.ActionCleanup == nil ||
		tc.Throughput != nil {
		t.Fatalf(
			"Action config = (action=%v before=%t cleanup=%v tp=%v), want action-only with cleanup",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.ActionCleanup != nil,
			tc.Throughput != nil,
		)
	}
}

func TestSustainedSoakMidrunOutageActionLifecycle(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)
	timing := soakMidrunOutageTiming{
		preOutageDuration:    180 * time.Second,
		outageDuration:       180 * time.Second,
		postRecoveryDuration: 240 * time.Second,
		healthTimeout:        10 * time.Second,
		healthPoll:           1 * time.Second,
		reconcileSettle:      1 * time.Second,
		now:                  func() time.Time { return now },
		wait: func(_ context.Context, dur time.Duration) error {
			now = now.Add(dur)

			return nil
		},
	}

	host := &fakeSoakHost{ispAV4Up: true, ispAV6Up: true}
	gw := &fakeSoakGateway{host: host}
	tc := newSustainedSoakMidrunOutage(timing)

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}

	if !host.ispAV4Up || !host.ispAV6Up {
		t.Fatalf(
			"final isp-a targets = (v4=%t v6=%t), want both restored",
			host.ispAV4Up,
			host.ispAV6Up,
		)
	}

	if len(host.phases) != 3 {
		t.Fatalf("len(phases) = %d, want 3", len(host.phases))
	}

	if host.phases[0].ServerNS != ispANamespace || host.phases[1].ServerNS != ispBNamespace ||
		host.phases[2].ServerNS != ispANamespace {
		t.Fatalf(
			"phase ISPs = [%s %s %s], want [isp-a isp-b isp-a]",
			host.phases[0].ServerNS,
			host.phases[1].ServerNS,
			host.phases[2].ServerNS,
		)
	}
}

func TestSustainedSoakMidrunOutageDeferredRestoreOnTimeout(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)
	timing := soakMidrunOutageTiming{
		preOutageDuration:    180 * time.Second,
		outageDuration:       180 * time.Second,
		postRecoveryDuration: 240 * time.Second,
		healthTimeout:        2 * time.Second,
		healthPoll:           1 * time.Second,
		reconcileSettle:      1 * time.Second,
		now:                  func() time.Time { return now },
		wait: func(_ context.Context, dur time.Duration) error {
			now = now.Add(dur)

			return nil
		},
	}

	host := &fakeSoakHost{ispAV4Up: true, ispAV6Up: true}
	gw := &fakeSoakGateway{host: host, forceUnheal: true}
	tc := newSustainedSoakMidrunOutage(timing)

	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errProviderHealthTimeout) {
		t.Fatalf("Action() error = %v, want %v", err, errProviderHealthTimeout)
	}

	if !host.ispAV4Up || !host.ispAV6Up {
		t.Fatalf(
			"deferred restore failed: isp-a targets = (v4=%t v6=%t), want both restored",
			host.ispAV4Up,
			host.ispAV6Up,
		)
	}
}
