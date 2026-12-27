package ovs

// Unit tests for pmd-core-scaling (MWAN-778) verify that all four PMD core
// configurations (0x80/n_rxq=1, 0xc0/n_rxq=2, 0xe0/n_rxq=3, 0xf0/n_rxq=4) are
// applied in order and that the original pmd-cpu-mask (both empty/unset and
// pre-set) is always restored in defer, including after mid-sweep errors.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies the sweep applies 0x80,
//	0xc0, 0xe0, 0xf0 in sequence and finishes with a final SetPMDCores("", 1)
//	restore call when pmd-cpu-mask was initially unset.

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type pmdSetCall struct {
	mask string
	rxq  int
}

type fakePMDScalingHost struct {
	runner.Host
	mu          sync.Mutex
	waited      []netip.Prefix
	churnCalls  int
	udpCalls    int
	failUDPAt   int
	udpErr      error
	churnErr    error
	udpMbps     float64
	udpPPS      float64
	churnReport runner.TCPChurnReport
}

func (h *fakePMDScalingHost) WaitRoute(
	_ context.Context,
	_ string,
	prefix netip.Prefix,
) error {
	h.mu.Lock()
	h.waited = append(h.waited, prefix)
	h.mu.Unlock()

	return nil
}

func (h *fakePMDScalingHost) RunTCPChurn(
	_ context.Context,
	_ runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	h.mu.Lock()
	h.churnCalls++
	err := h.churnErr
	rep := h.churnReport
	h.mu.Unlock()

	return rep, err
}

func (h *fakePMDScalingHost) RunThroughput(
	_ context.Context,
	spec runner.ThroughputSpec,
	_ int,
) (runner.ThroughputReport, error) {
	h.mu.Lock()
	h.udpCalls++
	callNum := h.udpCalls
	failAt := h.failUDPAt
	err := h.udpErr
	mbps := h.udpMbps
	pps := h.udpPPS
	h.mu.Unlock()

	if failAt > 0 && callNum == failAt {
		return runner.ThroughputReport{}, err
	}

	return runner.ThroughputReport{
		Protocol:        spec.Protocol,
		DurationSeconds: 15,
		TotalMbps:       mbps,
		TotalPPS:        pps,
	}, nil
}

type fakePMDScalingGateway struct {
	runner.Gateway
	mu           sync.Mutex
	origMask     string
	getKey       string
	setCalls     []pmdSetCall
	currentCores int
	healthyCalls int
	metricsCalls int
	statusCalls  int
	failSetAt    int
	setErr       error
}

func (g *fakePMDScalingGateway) GetOVSOtherConfig(_ context.Context, key string) (string, error) {
	g.mu.Lock()
	g.getKey = key
	mask := g.origMask
	g.mu.Unlock()

	return mask, nil
}

func (g *fakePMDScalingGateway) SetPMDCores(_ context.Context, mask string, rxq int) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.setCalls = append(g.setCalls, pmdSetCall{mask: mask, rxq: rxq})
	if g.failSetAt > 0 && len(g.setCalls) == g.failSetAt {
		return g.setErr
	}

	switch mask {
	case "0x80":
		g.currentCores = 1
	case "0xc0":
		g.currentCores = 2
	case "0xe0":
		g.currentCores = 3
	case "0xf0":
		g.currentCores = 4
	default:
		g.currentCores = 1
	}

	return nil
}

func (g *fakePMDScalingGateway) WaitHealthy(context.Context) error {
	g.mu.Lock()
	g.healthyCalls++
	g.mu.Unlock()

	return nil
}

func (g *fakePMDScalingGateway) CardMetrics(context.Context) (runner.CardMetricsSample, error) {
	g.mu.Lock()
	g.metricsCalls++
	cores := g.currentCores
	g.mu.Unlock()

	return runner.CardMetricsSample{
		SampleSequence: 1,
		CardResources: &runner.CardResourceReport{
			PMDCoreCount:            cores,
			PMDProcessingPercent:    42.5,
			NonPMDCPUAveragePercent: 18.0,
			RealWorkCPUPercent:      25.0,
		},
	}, nil
}

func (g *fakePMDScalingGateway) ProviderStatuses(context.Context) ([]runner.ProviderStatus, error) {
	g.mu.Lock()
	g.statusCalls++
	g.mu.Unlock()

	return []runner.ProviderStatus{
		{Name: "isp", LinkUp: true, IPv4Healthy: true, IPv6Healthy: true},
	}, nil
}

func instantPMDScalingTiming() pmdScalingTiming {
	var tick atomicClock

	return pmdScalingTiming{
		convergeTimeout: time.Second,
		pollInterval:    0,
		probeInterval:   0,
		maxPolls:        4,
		after:           func(context.Context, time.Duration) error { return nil },
		now:             tick.now,
	}
}

type atomicClock struct {
	mu      sync.Mutex
	current time.Time
}

func (c *atomicClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.current.IsZero() {
		c.current = time.Unix(1700000000, 0)
	} else {
		c.current = c.current.Add(5 * time.Millisecond)
	}

	return c.current
}

func validPMDChurnReport() runner.TCPChurnReport {
	return runner.TCPChurnReport{
		Attempted:            pmdChurnConnections,
		Succeeded:            pmdChurnConnections,
		Failed:               0,
		ObservedPeers:        pmdChurnConnections,
		UniqueNATPorts:       256,
		WrongSrcIP:           0,
		PrivateSrcIPLeaks:    0,
		ConcurrentCollisions: 0,
		MaxConcurrentActive:  pmdChurnConcurrency,
	}
}

func TestPMDCoreScalingSweepsAllFourMasksAndRestoresEmptyBaseline(t *testing.T) {
	t.Parallel()

	host := &fakePMDScalingHost{
		udpMbps:     4200.0,
		udpPPS:      350000.0,
		churnReport: validPMDChurnReport(),
	}
	gw := &fakePMDScalingGateway{
		origMask: "",
	}

	action := newPMDCoreScalingAction(instantPMDScalingTiming())
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("pmd-core-scaling action failed: %v", err)
	}

	if gw.getKey != ovsKeyPMDCPUMask {
		t.Fatalf("GetOVSOtherConfig key = %q, want %q", gw.getKey, ovsKeyPMDCPUMask)
	}

	wantCalls := []pmdSetCall{
		{mask: "0x80", rxq: 1},
		{mask: "0xc0", rxq: 2},
		{mask: "0xe0", rxq: 3},
		{mask: "0xf0", rxq: 4},
		{mask: "", rxq: 1},
	}
	if !slices.Equal(gw.setCalls, wantCalls) {
		t.Fatalf("SetPMDCores calls = %+v, want %+v", gw.setCalls, wantCalls)
	}

	if host.churnCalls != 4 || host.udpCalls != 4 {
		t.Fatalf("host calls = (churn=%d udp=%d), want (4, 4)", host.churnCalls, host.udpCalls)
	}
}

func TestPMDCoreScalingRestoresPresetMaskOnMidSweepError(t *testing.T) {
	t.Parallel()

	errUDPBoom := errors.New("iperf3 failed on 3-core point")
	host := &fakePMDScalingHost{
		udpMbps:     4200.0,
		udpPPS:      350000.0,
		churnReport: validPMDChurnReport(),
		failUDPAt:   3,
		udpErr:      errUDPBoom,
	}
	gw := &fakePMDScalingGateway{
		origMask: "0x80",
	}

	action := newPMDCoreScalingAction(instantPMDScalingTiming())
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errUDPBoom) {
		t.Fatalf("pmd-core-scaling error = %v, want %v", err, errUDPBoom)
	}

	wantCalls := []pmdSetCall{
		{mask: "0x80", rxq: 1},
		{mask: "0xc0", rxq: 2},
		{mask: "0xe0", rxq: 3},
		{mask: "0x80", rxq: 1},
	}
	if !slices.Equal(gw.setCalls, wantCalls) {
		t.Fatalf("SetPMDCores calls on mid-sweep error = %+v, want %+v", gw.setCalls, wantCalls)
	}
}

func TestPMDCoreScalingRestoresEmptyMaskWhenSetPMDFailsMidSweep(t *testing.T) {
	t.Parallel()

	errSetBoom := errors.New("ovs-vsctl failed")
	host := &fakePMDScalingHost{
		udpMbps:     4200.0,
		udpPPS:      350000.0,
		churnReport: validPMDChurnReport(),
	}
	gw := &fakePMDScalingGateway{
		origMask:  "",
		failSetAt: 2,
		setErr:    errSetBoom,
	}

	action := newPMDCoreScalingAction(instantPMDScalingTiming())
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errSetBoom) {
		t.Fatalf("pmd-core-scaling error = %v, want %v", err, errSetBoom)
	}

	wantCalls := []pmdSetCall{
		{mask: "0x80", rxq: 1},
		{mask: "0xc0", rxq: 2},
		{mask: "", rxq: 1},
	}
	if !slices.Equal(gw.setCalls, wantCalls) {
		t.Fatalf(
			"SetPMDCores calls after SetPMDCores failure = %+v, want %+v",
			gw.setCalls,
			wantCalls,
		)
	}
}
