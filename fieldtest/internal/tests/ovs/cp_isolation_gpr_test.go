package ovs

// Unit tests for ovs-control-plane-isolation-max-idle-gpr (MWAN-779) verify
// host OVS-DOCA control-plane isolation setting checks (max-idle >= 60000,
// pmd-cpu-mask=0xc0, gpr-mode=all-ports, n_rxq=2 on p0 and p1), loud failure
// on missing or misconfigured settings, 45-second uncapped reverse IPv4 UDP
// execution with offset ports across MTU 1500 and 1600, and continuous BGP,
// route, neighbor, provider, OVS log, and hardware offload validation.
//
// Example:
//
//	Running go test ./internal/tests/ovs executes two consecutive MTU passes
//	of ovs-control-plane-isolation-max-idle-gpr on ports 5260 and 5270 with
//	instant fake clocks and checks every failure condition without sleeping.

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeCPIsolationHost struct {
	runner.Host
	mu           sync.Mutex
	udpSpecs     []runner.ThroughputSpec
	udpMTUs      []int
	udpMbps      float64
	udpPPS       float64
	udpErr       error
	routeCh      chan runner.RouteEvent
	onThroughput func()
}

func (h *fakeCPIsolationHost) WaitRoute(
	_ context.Context,
	_ string,
	_ netip.Prefix,
) error {
	return nil
}

func (h *fakeCPIsolationHost) WatchRoute(
	_ context.Context,
	_ string,
	_ netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	h.mu.Lock()
	ch := h.routeCh
	h.mu.Unlock()

	if ch == nil {
		ch = make(chan runner.RouteEvent)
	}

	return ch, nil
}

func (h *fakeCPIsolationHost) RunThroughput(
	_ context.Context,
	spec runner.ThroughputSpec,
	mtu int,
) (runner.ThroughputReport, error) {
	h.mu.Lock()
	h.udpSpecs = append(h.udpSpecs, spec)
	h.udpMTUs = append(h.udpMTUs, mtu)
	mbps := h.udpMbps
	pps := h.udpPPS
	err := h.udpErr
	cb := h.onThroughput
	h.mu.Unlock()

	if cb != nil {
		cb()
	}

	if err != nil {
		return runner.ThroughputReport{}, err
	}

	return runner.ThroughputReport{
		Protocol:        spec.Protocol,
		DurationSeconds: cpIsolationFloodDuration.Seconds(),
		DownloadMbps:    mbps,
		TotalMbps:       mbps,
		DownloadPPS:     pps,
		TotalPPS:        pps,
	}, nil
}

type fakeCPIsolationGateway struct {
	runner.Gateway
	mu               sync.Mutex
	otherConfig      map[string]string
	ifaceOptions     map[string]string
	bgpStatus        runner.BGPStatus
	providerUnhealth bool
	metricsSamples   []runner.CardMetricsSample
	metricsIdx       int
	logReplies       []string
	logIdx           int
	healthyCalls     int
	bgpCalls         int
	statusCalls      int
	metricsCalls     int
}

func newValidCPIsolationGateway() *fakeCPIsolationGateway {
	sample := runner.CardMetricsSample{
		SampleSequence:           1,
		ChipSharePercent:         96,
		ChipShareMeasured:        true,
		DPFlowsTotal:             12,
		DPFlowsOffloaded:         10,
		DPFlowsOffloadedMeasured: true,
		StuckDropFlows:           0,
		StuckDropFlowsMeasured:   true,
		Table0RefreshCount:       2,
		Table0RefreshMeasured:    true,
	}

	return &fakeCPIsolationGateway{
		otherConfig: map[string]string{
			ovsKeyMaxIdle:    "60000",
			ovsKeyPMDCPUMask: "0xc0",
			ovsKeyGPRMode:    "all-ports",
		},
		ifaceOptions: map[string]string{
			"p0:n_rxq": "2",
			"p1:n_rxq": "2",
		},
		bgpStatus: runner.BGPStatus{
			Announcing:     true,
			AllEstablished: true,
			Peers: []runner.BGPPeerStatus{
				{Address: "10.0.0.2", AFI: "ipv4", SessionState: "established", Established: true},
			},
		},
		metricsSamples: []runner.CardMetricsSample{sample},
	}
}

func (g *fakeCPIsolationGateway) GetOVSOtherConfig(_ context.Context, key string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.otherConfig[key], nil
}

func (g *fakeCPIsolationGateway) GetOVSInterfaceOption(
	_ context.Context,
	iface string,
	key string,
) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.ifaceOptions[iface+":"+key], nil
}

func (g *fakeCPIsolationGateway) CardMetrics(context.Context) (runner.CardMetricsSample, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.metricsCalls++
	if len(g.metricsSamples) == 0 {
		return runner.CardMetricsSample{}, nil
	}

	idx := min(g.metricsIdx, len(g.metricsSamples)-1)
	g.metricsIdx++

	return g.metricsSamples[idx], nil
}

func (g *fakeCPIsolationGateway) ProviderStatuses(
	context.Context,
) ([]runner.ProviderStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.statusCalls++

	return []runner.ProviderStatus{
		{
			Name:          pmdWANProviderName,
			InterfaceName: "enp3s0f0s12",
			LinkUp:        true,
			IPv4Healthy:   !g.providerUnhealth,
			IPv6Healthy:   true,
		},
	}, nil
}

func (g *fakeCPIsolationGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.bgpCalls++

	return g.bgpStatus, nil
}

func (g *fakeCPIsolationGateway) ReadOVSLogTail(context.Context, int) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.logIdx >= len(g.logReplies) {
		return "", nil
	}

	reply := g.logReplies[g.logIdx]
	g.logIdx++

	return reply, nil
}

func (g *fakeCPIsolationGateway) WaitHealthy(context.Context) error {
	g.mu.Lock()
	g.healthyCalls++
	g.mu.Unlock()

	return nil
}

func instantCPIsolationTiming() cpIsolationTiming {
	var clock atomicClock

	return cpIsolationTiming{
		probeInterval:    0,
		progressInterval: 0,
		after:            func(context.Context, time.Duration) error { return nil },
		now:              clock.now,
	}
}

func TestControlPlaneIsolationMaxIdleGPRDefinition(t *testing.T) {
	t.Parallel()

	tc := ControlPlaneIsolationMaxIdleGPR()
	if tc.ID != cpIsolationID {
		t.Fatalf("ID = %q, want %q", tc.ID, cpIsolationID)
	}

	if !slices.Equal(tc.MTUs, []int{mtuStandard, mtuJumbo}) {
		t.Fatalf("MTUs = %v, want [%d %d]", tc.MTUs, mtuStandard, mtuJumbo)
	}

	if !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"flags = (ActionBeforeTraffic=%t WatchAfterAction=%t), want (true, false)",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if tc.Offload == nil || !tc.Offload.RequireOffloadedFlows {
		t.Fatalf("Offload = %+v, want RequireOffloadedFlows=true", tc.Offload)
	}

	if !bytes.Contains(tc.Gateway.NetworkJSON, []byte(`"n_rxq"`)) {
		t.Fatal("Gateway.NetworkJSON missing n_rxq port option for p0 and p1")
	}
}

func TestVerifyCPIsolationSettingsAcceptsValidConfig(t *testing.T) {
	t.Parallel()

	gw := newValidCPIsolationGateway()
	gw.otherConfig[ovsKeyMaxIdle] = "120000"
	gw.otherConfig[ovsKeyPMDCPUMask] = "0xC0"

	got, err := verifyCPIsolationSettings(t.Context(), gw)
	if err != nil {
		t.Fatalf("verifyCPIsolationSettings failed: %v", err)
	}

	if got.maxIdle != 120000 || got.pmdMask != "0xc0" || got.gprMode != "all-ports" ||
		got.rxqP0 != 2 || got.rxqP1 != 2 {
		t.Fatalf("settings = %+v, want maxIdle=120000 pmdMask=0xc0 gprMode=all-ports rxq=2/2", got)
	}
}

func TestVerifyCPIsolationSettingsRejectsMissingOrInvalid(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(gw *fakeCPIsolationGateway)
	}{
		{
			name:   "missing max-idle",
			mutate: func(gw *fakeCPIsolationGateway) { gw.otherConfig[ovsKeyMaxIdle] = "" },
		},
		{
			name:   "low max-idle",
			mutate: func(gw *fakeCPIsolationGateway) { gw.otherConfig[ovsKeyMaxIdle] = "30000" },
		},
		{
			name:   "non-numeric max-idle",
			mutate: func(gw *fakeCPIsolationGateway) { gw.otherConfig[ovsKeyMaxIdle] = "fast" },
		},
		{
			name:   "missing pmd-cpu-mask",
			mutate: func(gw *fakeCPIsolationGateway) { gw.otherConfig[ovsKeyPMDCPUMask] = "" },
		},
		{
			name:   "wrong pmd-cpu-mask",
			mutate: func(gw *fakeCPIsolationGateway) { gw.otherConfig[ovsKeyPMDCPUMask] = "0x80" },
		},
		{
			name:   "missing gpr-mode",
			mutate: func(gw *fakeCPIsolationGateway) { gw.otherConfig[ovsKeyGPRMode] = "" },
		},
		{
			name:   "wrong gpr-mode",
			mutate: func(gw *fakeCPIsolationGateway) { gw.otherConfig[ovsKeyGPRMode] = "disabled" },
		},
		{
			name:   "missing p0 n_rxq",
			mutate: func(gw *fakeCPIsolationGateway) { gw.ifaceOptions["p0:n_rxq"] = "" },
		},
		{
			name:   "wrong p0 n_rxq",
			mutate: func(gw *fakeCPIsolationGateway) { gw.ifaceOptions["p0:n_rxq"] = "1" },
		},
		{
			name:   "missing p1 n_rxq",
			mutate: func(gw *fakeCPIsolationGateway) { gw.ifaceOptions["p1:n_rxq"] = "" },
		},
		{
			name:   "wrong p1 n_rxq",
			mutate: func(gw *fakeCPIsolationGateway) { gw.ifaceOptions["p1:n_rxq"] = "4" },
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				gw := newValidCPIsolationGateway()
				tc.mutate(gw)

				if _, err := verifyCPIsolationSettings(t.Context(), gw); !errors.Is(
					err,
					errCPIsolationSettingInvalid,
				) {
					t.Fatalf(
						"verifyCPIsolationSettings(%s) error = %v, want %v",
						tc.name,
						err,
						errCPIsolationSettingInvalid,
					)
				}
			},
		)
	}
}

func TestCPIsolationRunsTwoMTUPassesWithOffsetPorts(t *testing.T) {
	t.Parallel()

	host := &fakeCPIsolationHost{
		udpMbps: 9200.0,
		udpPPS:  780000.0,
	}
	gw := newValidCPIsolationGateway()

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1500 pass failed: %v", err)
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1600 pass failed: %v", err)
	}

	if len(host.udpSpecs) != 2 {
		t.Fatalf("len(udpSpecs) = %d, want 2", len(host.udpSpecs))
	}

	wantMTUs := []int{mtuStandard, mtuJumbo}
	if !slices.Equal(host.udpMTUs, wantMTUs) {
		t.Fatalf("udpMTUs = %v, want %v", host.udpMTUs, wantMTUs)
	}

	wantPorts := []int{cpIsolationBaseUDPPort, cpIsolationBaseUDPPort + cpIsolationPassPortStride}

	for idx, spec := range host.udpSpecs {
		if spec.Protocol != protocolNameUDP || !spec.Reverse || spec.Bidirectional ||
			spec.Duration != cpIsolationFloodDuration || spec.Bitrate != udpUncappedBit {
			t.Fatalf("spec[%d] = %+v, want 45s uncapped reverse UDP", idx, spec)
		}

		if spec.Port != wantPorts[idx] {
			t.Fatalf("spec[%d].Port = %d, want %d", idx, spec.Port, wantPorts[idx])
		}
	}

	if gw.bgpCalls < 2 || gw.statusCalls < 2 || gw.healthyCalls != 2 {
		t.Fatalf(
			"gateway calls = (bgp=%d status=%d healthy=%d), want (>=2, >=2, 2)",
			gw.bgpCalls,
			gw.statusCalls,
			gw.healthyCalls,
		)
	}
}

func TestCPIsolationFailsOnBGPLoss(t *testing.T) {
	t.Parallel()

	host := &fakeCPIsolationHost{udpMbps: 9200.0, udpPPS: 780000.0}
	gw := newValidCPIsolationGateway()
	gw.bgpStatus.AllEstablished = false

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); !errors.Is(err, errCPIsolationBGPUnhealthy) {
		t.Fatalf("error = %v, want %v", err, errCPIsolationBGPUnhealthy)
	}
}

func TestCPIsolationFailsOnRouteRemoved(t *testing.T) {
	t.Parallel()

	routeCh := make(chan runner.RouteEvent, 1)
	routeCh <- runner.RouteEvent{Removed: true}

	host := &fakeCPIsolationHost{
		udpMbps: 9200.0,
		udpPPS:  780000.0,
		routeCh: routeCh,
	}
	gw := newValidCPIsolationGateway()

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); !errors.Is(err, errCPIsolationRouteRemoved) {
		t.Fatalf("error = %v, want %v", err, errCPIsolationRouteRemoved)
	}
}

func TestCPIsolationFailsOnNeighborTable0Refresh(t *testing.T) {
	t.Parallel()

	host := &fakeCPIsolationHost{udpMbps: 9200.0, udpPPS: 780000.0}
	gw := newValidCPIsolationGateway()
	baseline := gw.metricsSamples[0]
	drifted := baseline
	drifted.Table0RefreshCount = baseline.Table0RefreshCount + 1
	gw.metricsSamples = []runner.CardMetricsSample{baseline, drifted}

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); !errors.Is(err, errCPIsolationNeighborMiss) {
		t.Fatalf("error = %v, want %v", err, errCPIsolationNeighborMiss)
	}
}

func TestCPIsolationFailsOnProviderUnhealthy(t *testing.T) {
	t.Parallel()

	host := &fakeCPIsolationHost{udpMbps: 9200.0, udpPPS: 780000.0}
	gw := newValidCPIsolationGateway()
	gw.providerUnhealth = true

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); !errors.Is(err, errPMDProviderUnhealthy) {
		t.Fatalf("error = %v, want %v", err, errPMDProviderUnhealthy)
	}
}

func TestCPIsolationFailsOnOVSStallSignals(t *testing.T) {
	t.Parallel()

	host := &fakeCPIsolationHost{udpMbps: 9200.0, udpPPS: 780000.0}
	gw := newValidCPIsolationGateway()
	gw.logReplies = []string{
		"clean baseline\n",
		"clean baseline\novs_rcu: blocked 1200 ms waiting for handler\n",
	}

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); !errors.Is(err, errCPIsolationOVSStallSignals) {
		t.Fatalf("error = %v, want %v", err, errCPIsolationOVSStallSignals)
	}
}

func TestCPIsolationFailsOnZeroThroughput(t *testing.T) {
	t.Parallel()

	host := &fakeCPIsolationHost{udpMbps: 0, udpPPS: 0}
	gw := newValidCPIsolationGateway()

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); !errors.Is(err, errCPIsolationNoTraffic) {
		t.Fatalf("error = %v, want %v", err, errCPIsolationNoTraffic)
	}
}

func TestCPIsolationFailsOnOffloadFailure(t *testing.T) {
	t.Parallel()

	host := &fakeCPIsolationHost{udpMbps: 9200.0, udpPPS: 780000.0}
	gw := newValidCPIsolationGateway()
	gw.metricsSamples[0].DPFlowsOffloaded = 0

	action := newCPIsolationAction(instantCPIsolationTiming())
	if err := action(t.Context(), host, gw); !errors.Is(err, errCPIsolationOffloadFailed) {
		t.Fatalf("error = %v, want %v", err, errCPIsolationOffloadFailed)
	}
}
