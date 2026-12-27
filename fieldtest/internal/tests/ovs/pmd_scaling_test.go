package ovs

// Unit tests for pmd-core-scaling (MWAN-778) verify that all four PMD core
// configurations (0x80/n_rxq=1, 0xc0/n_rxq=2, 0xe0/n_rxq=3, 0xf0/n_rxq=4) run
// TCP churn, bidirectional UDP, and 4-stream reverse UDP CPU fallback in
// sequence, fail cleanly when WAN provider IPv4 health drops under fallback
// load, and always restore the original pmd-cpu-mask and n_rxq=1 in defer.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies the sweep applies 0x80,
//	0xc0, 0xe0, 0xf0 in sequence with 8 iperf3 phases (4 bidirectional and
//	4 reverse fallback) and finishes with a final SetPMDCores("", 1)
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
	mu              sync.Mutex
	waited          []netip.Prefix
	churnCalls      int
	udpCalls        int
	udpSpecs        []runner.ThroughputSpec
	failUDPAt       int
	udpErr          error
	churnErr        error
	udpMbps         float64
	udpPPS          float64
	churnReport     runner.TCPChurnReport
	onBidirComplete func(callNum int)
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
	h.udpSpecs = append(h.udpSpecs, spec)
	failAt := h.failUDPAt
	err := h.udpErr
	mbps := h.udpMbps
	pps := h.udpPPS
	onBidir := h.onBidirComplete
	h.mu.Unlock()

	if failAt > 0 && callNum == failAt {
		return runner.ThroughputReport{}, err
	}

	if !spec.Reverse && onBidir != nil {
		onBidir(callNum)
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
	mu            sync.Mutex
	origMask      string
	getKey        string
	setCalls      []pmdSetCall
	restartCalls  int
	currentCores  int
	healthyCalls  int
	metricsCalls  int
	statusCalls   int
	failSetAt     int
	setErr        error
	ipv4Unhealthy bool
}

func (g *fakePMDScalingGateway) setIPv4Unhealthy(unhealthy bool) {
	g.mu.Lock()
	g.ipv4Unhealthy = unhealthy
	g.mu.Unlock()
}

func (g *fakePMDScalingGateway) RestartOVS(context.Context) error {
	g.mu.Lock()
	g.restartCalls++
	g.mu.Unlock()

	return nil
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
		SampleSequence:   1,
		ChipSharePercent: 5,
		SWPacketsPerSec:  125000,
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
	ipv4Healthy := !g.ipv4Unhealthy
	g.mu.Unlock()

	return []runner.ProviderStatus{
		{
			Name:          "enp3s0f1s0",
			InterfaceName: "enp3s0f1s0",
			LinkUp:        true,
			IPv4Healthy:   false,
			IPv6Healthy:   false,
		},
		{
			Name:          "isp",
			InterfaceName: "enp3s0f0s12",
			LinkUp:        true,
			IPv4Healthy:   ipv4Healthy,
			IPv6Healthy:   true,
		},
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

	if host.churnCalls != 4 || host.udpCalls != 8 {
		t.Fatalf("host calls = (churn=%d udp=%d), want (4, 8)", host.churnCalls, host.udpCalls)
	}

	for coreIdx := range 4 {
		bidir := host.udpSpecs[coreIdx*2]
		if bidir.Protocol != protocolNameUDP || !bidir.Bidirectional || bidir.Reverse ||
			bidir.Port != pmdUDPPort {
			t.Fatalf(
				"core point %d bidir spec = %+v, want bidirectional UDP on port %d",
				coreIdx+1,
				bidir,
				pmdUDPPort,
			)
		}

		fallback := host.udpSpecs[coreIdx*2+1]
		if fallback.Protocol != protocolNameUDP || fallback.Bidirectional || !fallback.Reverse ||
			fallback.ParallelStreams != pmdFallbackUDPStreams ||
			fallback.Port != pmdFallbackUDPPort {
			t.Fatalf(
				"core point %d fallback spec = %+v, want reverse 4-stream UDP on port %d",
				coreIdx+1,
				fallback,
				pmdFallbackUDPPort,
			)
		}
	}
}

func TestPMDCoreScalingRestoresPresetMaskOnMidSweepError(t *testing.T) {
	t.Parallel()

	errUDPBoom := errors.New("iperf3 failed on 3-core point")
	host := &fakePMDScalingHost{
		udpMbps:     4200.0,
		udpPPS:      350000.0,
		churnReport: validPMDChurnReport(),
		failUDPAt:   5,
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

func TestPMDCoreScalingFailsAndRestoresWhenProviderLosesIPv4HealthUnderFallback(t *testing.T) {
	t.Parallel()

	gw := &fakePMDScalingGateway{
		origMask: "0x80",
	}
	host := &fakePMDScalingHost{
		udpMbps:     4200.0,
		udpPPS:      350000.0,
		churnReport: validPMDChurnReport(),
		onBidirComplete: func(callNum int) {
			if callNum == 3 {
				gw.setIPv4Unhealthy(true)
			}
		},
	}

	action := newPMDCoreScalingAction(instantPMDScalingTiming())
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errPMDProviderUnhealthy) {
		t.Fatalf("pmd-core-scaling error = %v, want %v", err, errPMDProviderUnhealthy)
	}

	wantCalls := []pmdSetCall{
		{mask: "0x80", rxq: 1},
		{mask: "0xc0", rxq: 2},
		{mask: "0x80", rxq: 1},
	}
	if !slices.Equal(gw.setCalls, wantCalls) {
		t.Fatalf(
			"SetPMDCores calls after provider IPv4 health loss = %+v, want %+v",
			gw.setCalls,
			wantCalls,
		)
	}
}

func TestValidateProviderStatusesUnderLoadRequiresConfiguredWANProvider(t *testing.T) {
	t.Parallel()

	err := validateProviderStatusesUnderLoad([]runner.ProviderStatus{
		{
			Name:          "enp3s0f1s0",
			InterfaceName: "enp3s0f1s0",
			LinkUp:        true,
			IPv4Healthy:   false,
			IPv6Healthy:   false,
		},
	})
	if !errors.Is(err, errPMDProviderUnhealthy) {
		t.Fatalf(
			"validateProviderStatusesUnderLoad missing isp = %v, want %v",
			err,
			errPMDProviderUnhealthy,
		)
	}
}
