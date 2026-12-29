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

type fakeCohortHost struct {
	runner.Host

	mu           sync.Mutex
	ispAV4Up     bool
	ispAV6Up     bool
	openSpecs    []runner.ActiveTCPSpec
	coldSpecs    []runner.ColdTCPSpec
	targetEvents []string
	failEchoAt   int
	echoCount    int
}

func (h *fakeCohortHost) SetLoopbackAddr(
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

func (h *fakeCohortHost) OpenActiveTCP(
	_ context.Context,
	spec runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	h.mu.Lock()
	h.openSpecs = append(h.openSpecs, spec)
	h.mu.Unlock()

	wantIP := expectedCohortTestIP(spec.SrcIP)

	return &runner.ActiveTCPHandle{
		ProbeEcho: func(context.Context) (runner.ActiveTCPReport, error) {
			h.mu.Lock()
			h.echoCount++
			call := h.echoCount
			failAt := h.failEchoAt
			h.mu.Unlock()

			if failAt > 0 && call == failAt {
				return runner.ActiveTCPReport{
					Total:     spec.Connections,
					Succeeded: 0,
					Failed:    spec.Connections,
				}, nil
			}

			return runner.ActiveTCPReport{
				Total:          spec.Connections,
				Succeeded:      spec.Connections,
				Failed:         0,
				ObservedSrcIPs: repeatAddr(wantIP, spec.Connections),
			}, nil
		},
		Close: func() error { return nil },
	}, nil
}

func (h *fakeCohortHost) RunColdTCP(
	_ context.Context,
	spec runner.ColdTCPSpec,
) (runner.ColdTCPReport, error) {
	h.mu.Lock()
	h.coldSpecs = append(h.coldSpecs, spec)
	h.mu.Unlock()

	half := spec.Sessions / 2

	return runner.ColdTCPReport{
		Attempted: spec.Sessions,
		Succeeded: spec.Sessions,
		Failed:    0,
		Targets: []runner.ColdTCPTargetReport{
			{
				Namespace: ispANamespace,
				Accepted:  half,
				Completed: half,
			},
			{
				Namespace: ispBNamespace,
				Accepted:  spec.Sessions - half,
				Completed: spec.Sessions - half,
			},
		},
	}, nil
}

func expectedCohortTestIP(srcIP netip.Addr) netip.Addr {
	if srcIP.Is6() {
		return ispBExpectedV6()
	}

	if srcIP == netip.MustParseAddr(cohortsStaticInnerV4) {
		return netip.MustParseAddr(cohortsStaticOuterV4)
	}

	return netip.MustParseAddr("198.51.101.10")
}

type fakeCohortGateway struct {
	runner.Gateway

	host *fakeCohortHost
}

func (g *fakeCohortGateway) ProviderStatuses(context.Context) ([]runner.ProviderStatus, error) {
	g.host.mu.Lock()
	v4Up := g.host.ispAV4Up
	v6Up := g.host.ispAV6Up
	g.host.mu.Unlock()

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

func fakeCohortTiming() cohortTiming {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	return cohortTiming{
		healthTimeout:   10 * time.Second,
		healthPoll:      time.Second,
		reconcileSettle: time.Second,
		now:             func() time.Time { return now },
		wait: func(_ context.Context, dur time.Duration) error {
			now = now.Add(dur)

			return nil
		},
	}
}

func TestMultiISPFailbackCohortsSpec(t *testing.T) {
	t.Parallel()

	tc := MultiISPFailbackCohorts()
	if tc.ID != multiISPFailbackCohortsID {
		t.Fatalf("ID = %q, want %q", tc.ID, multiISPFailbackCohortsID)
	}

	if tc.Action == nil || tc.ActionCleanup == nil || tc.Offload == nil {
		t.Fatalf(
			"flags = (action=%v cleanup=%v offload=%v), want all non-nil",
			tc.Action != nil,
			tc.ActionCleanup != nil,
			tc.Offload != nil,
		)
	}

	var hasStaticLoopback, hasStaticNeighbor bool

	for _, port := range tc.Ports {
		for _, lo := range port.LoopbackAddrs {
			if port.Namespace == probeNamespace &&
				lo == netip.MustParsePrefix(cohortsStaticInnerV4+"/32") {
				hasStaticLoopback = true
			}
		}

		for _, neigh := range port.Neighbors {
			if port.Namespace == ispBNamespace &&
				neigh.IP == netip.MustParseAddr(cohortsStaticOuterV4) {
				hasStaticNeighbor = true
			}
		}
	}

	if !hasStaticLoopback || !hasStaticNeighbor {
		t.Fatalf(
			"static port wiring = (loopback=%t neighbor=%t), want true/true",
			hasStaticLoopback,
			hasStaticNeighbor,
		)
	}
}

func TestMultiISPFailbackCohortsActionHappyPath(t *testing.T) {
	t.Parallel()

	host := &fakeCohortHost{
		ispAV4Up: true,
		ispAV6Up: true,
	}
	gw := &fakeCohortGateway{host: host}
	tc := newMultiISPFailbackCohorts(fakeCohortTiming())

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}

	if len(host.targetEvents) != 4 {
		t.Fatalf("targetEvents = %v, want 4 events (remove v4/v6, add v4/v6)", host.targetEvents)
	}

	if len(host.coldSpecs) != 2 {
		t.Fatalf("coldSpecs count = %d, want 2 (v6 + v4 cohort3)", len(host.coldSpecs))
	}

	if len(host.openSpecs) != 9 {
		t.Fatalf("openSpecs count = %d, want 9 (c1=5, c2=3, c3-static=1)", len(host.openSpecs))
	}
}

func TestMultiISPFailbackCohortsFailsWhenPinnedCohortDrops(t *testing.T) {
	t.Parallel()

	host := &fakeCohortHost{
		ispAV4Up:   true,
		ispAV6Up:   true,
		failEchoAt: 6,
	}
	gw := &fakeCohortGateway{host: host}
	tc := newMultiISPFailbackCohorts(fakeCohortTiming())

	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errCohortEchoFailed) {
		t.Fatalf("Action() error = %v, want %v", err, errCohortEchoFailed)
	}

	if !host.ispAV4Up || !host.ispAV6Up {
		t.Fatalf("isp-a targets were not restored after mid-outage failure")
	}
}

func TestVerifyHandleEchoRejectsWrongSrcIP(t *testing.T) {
	t.Parallel()

	handle := &runner.ActiveTCPHandle{
		ProbeEcho: func(context.Context) (runner.ActiveTCPReport, error) {
			return runner.ActiveTCPReport{
				Total:          1,
				Succeeded:      1,
				Failed:         0,
				ObservedSrcIPs: []netip.Addr{netip.MustParseAddr("203.0.113.10")},
			}, nil
		},
		Close: func() error { return nil },
	}

	err := verifyHandleEcho(
		t.Context(),
		"test-cohort",
		handle,
		netip.MustParseAddr("198.51.101.10"),
	)
	if !errors.Is(err, errCohortWrongSrcIP) {
		t.Fatalf("verifyHandleEcho() error = %v, want %v", err, errCohortWrongSrcIP)
	}
}
