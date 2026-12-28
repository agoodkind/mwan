package ovs

// Unit tests for pmd-scaling-5-6-cores (MWAN-778, m13) verify 5-core
// (0xf8/n_rxq=5) and 6-core (0xfc/n_rxq=6) configuration, 64-byte, IMIX
// (576-byte), and full-size (1472-byte at MTU 1500, 1572-byte at MTU 1600)
// payload sweeps, non-colliding port offsets across passes and cores, OVS
// stall detection (CQE ERR and ovs_rcu blocked), and baseline restoration.
//
// Example:
//
//	Running go test ./internal/tests/ovs executes two consecutive passes
//	(MTU 1500 and MTU 1600) of pmd-scaling-5-6-cores, verifying 12 distinct
//	UDP/TCP ports, matching payload sizes, and SetPMDCores baseline restore
//	calls on both clean completion and mid-sweep errors.

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
)

type fakePMD56Gateway struct {
	fakePMDScalingGateway
	logMu      sync.Mutex
	logReplies []string
	logIdx     int
}

func (g *fakePMD56Gateway) SetPMDCores(_ context.Context, mask string, rxq int) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.setCalls = append(g.setCalls, pmdSetCall{mask: mask, rxq: rxq})
	if g.failSetAt > 0 && len(g.setCalls) == g.failSetAt {
		return g.setErr
	}

	switch mask {
	case pmdMaskFive:
		g.currentCores = pmdCoresFive
	case pmdMaskSix:
		g.currentCores = pmdCoresSix
	default:
		g.currentCores = pmdBaselineRXQ
	}

	return nil
}

func (g *fakePMD56Gateway) ReadOVSLogTail(context.Context, int) (string, error) {
	g.logMu.Lock()
	defer g.logMu.Unlock()

	if g.logIdx >= len(g.logReplies) {
		return "", nil
	}

	reply := g.logReplies[g.logIdx]
	g.logIdx++

	return reply, nil
}

func TestPMDScaling56CoresDefinition(t *testing.T) {
	t.Parallel()

	tc := PMDScaling56Cores()
	if tc.ID != pmdScaling56ID {
		t.Fatalf("ID = %q, want %q", tc.ID, pmdScaling56ID)
	}

	if !slices.Equal(tc.MTUs, []int{mtuStandard, mtuJumbo}) {
		t.Fatalf("MTUs = %v, want [%d %d]", tc.MTUs, mtuStandard, mtuJumbo)
	}

	if !tc.ActionBeforeTraffic || !tc.WatchAfterAction {
		t.Fatalf(
			"flags = (ActionBeforeTraffic=%t WatchAfterAction=%t), want both true",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}
}

func TestPMDScaling56SweepsBothMasksMTUsAndUniquePorts(t *testing.T) {
	t.Parallel()

	host := &fakePMDScalingHost{
		udpMbps: 8400.0,
		udpPPS:  950000.0,
	}
	gw := &fakePMD56Gateway{
		fakePMDScalingGateway: fakePMDScalingGateway{
			origMask: "0x80",
		},
		logReplies: []string{
			"ovs_rcu: blocked 1000 ms during startup\n",
			"ovs_rcu: blocked 1000 ms during startup\n",
			"",
			"",
			"",
			"",
			"",
			"",
		},
	}

	action := newPMDScaling56Action(instantPMDScalingTiming())
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1500 pass failed: %v", err)
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1600 pass failed: %v", err)
	}

	wantSetCalls := []pmdSetCall{
		{mask: pmdMaskFive, rxq: pmdCoresFive},
		{mask: pmdMaskSix, rxq: pmdCoresSix},
		{mask: "0x80", rxq: pmdBaselineRXQ},
		{mask: pmdMaskFive, rxq: pmdCoresFive},
		{mask: pmdMaskSix, rxq: pmdCoresSix},
		{mask: "0x80", rxq: pmdBaselineRXQ},
	}
	if !slices.Equal(gw.setCalls, wantSetCalls) {
		t.Fatalf("SetPMDCores calls = %+v, want %+v", gw.setCalls, wantSetCalls)
	}

	if len(host.udpSpecs) != 12 {
		t.Fatalf(
			"len(udpSpecs) = %d, want 12 (2 MTUs * 2 core counts * 3 profiles)",
			len(host.udpSpecs),
		)
	}

	wantPayloads := []int{
		64,
		576,
		1472,
		64,
		576,
		1472,
		64,
		576,
		1572,
		64,
		576,
		1572,
	}
	seenPorts := make(map[int]bool, len(host.udpSpecs))

	for idx, spec := range host.udpSpecs {
		if spec.Protocol != protocolNameUDP ||
			!spec.Bidirectional ||
			spec.Bitrate != udpUncappedBit {
			t.Fatalf("spec[%d] = %+v, want uncapped bidirectional UDP", idx, spec)
		}

		if spec.PayloadBytes != wantPayloads[idx] {
			t.Fatalf(
				"spec[%d].PayloadBytes = %d, want %d",
				idx,
				spec.PayloadBytes,
				wantPayloads[idx],
			)
		}

		if seenPorts[spec.Port] {
			t.Fatalf(
				"spec[%d].Port = %d collided with an earlier pass/core/profile",
				idx,
				spec.Port,
			)
		}

		seenPorts[spec.Port] = true
	}
}

func TestPMDScaling56DetectsOVSStallsAndRestoresBaseline(t *testing.T) {
	t.Parallel()

	host := &fakePMDScalingHost{
		udpMbps: 8400.0,
		udpPPS:  950000.0,
	}
	gw := &fakePMD56Gateway{
		fakePMDScalingGateway: fakePMDScalingGateway{
			origMask: "",
		},
		logReplies: []string{
			"clean baseline\n",
			"clean baseline\nmlx5_core: CQE ERR syndrome=0x32\n",
		},
	}

	action := newPMDScaling56Action(instantPMDScalingTiming())
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errPMD56OVSStallSignals) {
		t.Fatalf("action error = %v, want %v", err, errPMD56OVSStallSignals)
	}

	wantCalls := []pmdSetCall{
		{mask: pmdMaskFive, rxq: pmdCoresFive},
		{mask: "", rxq: pmdBaselineRXQ},
	}
	if !slices.Equal(gw.setCalls, wantCalls) {
		t.Fatalf("SetPMDCores calls after OVS stall = %+v, want %+v", gw.setCalls, wantCalls)
	}
}

func TestPMDScaling56RejectsZeroThroughputAndRestoresBaseline(t *testing.T) {
	t.Parallel()

	host := &fakePMDScalingHost{
		udpMbps: 0,
		udpPPS:  0,
	}
	gw := &fakePMD56Gateway{
		fakePMDScalingGateway: fakePMDScalingGateway{
			origMask: "0x80",
		},
	}

	action := newPMDScaling56Action(instantPMDScalingTiming())
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errPMD56NoTraffic) {
		t.Fatalf("action error = %v, want %v", err, errPMD56NoTraffic)
	}

	wantCalls := []pmdSetCall{
		{mask: pmdMaskFive, rxq: pmdCoresFive},
		{mask: "0x80", rxq: pmdBaselineRXQ},
	}
	if !slices.Equal(gw.setCalls, wantCalls) {
		t.Fatalf("SetPMDCores calls after zero traffic = %+v, want %+v", gw.setCalls, wantCalls)
	}
}

func TestPMDScaling56RestoresBaselineOnProviderHealthLoss(t *testing.T) {
	t.Parallel()

	gw := &fakePMD56Gateway{
		fakePMDScalingGateway: fakePMDScalingGateway{
			origMask: "0x80",
		},
	}
	host := &fakePMDScalingHost{
		udpMbps: 8400.0,
		udpPPS:  950000.0,
		onBidirComplete: func(callNum int) {
			if callNum == 2 {
				gw.setIPv4Unhealthy(true)
			}
		},
	}

	action := newPMDScaling56Action(instantPMDScalingTiming())
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errPMDProviderUnhealthy) {
		t.Fatalf("action error = %v, want %v", err, errPMDProviderUnhealthy)
	}

	wantCalls := []pmdSetCall{
		{mask: pmdMaskFive, rxq: pmdCoresFive},
		{mask: "0x80", rxq: pmdBaselineRXQ},
	}
	if !slices.Equal(gw.setCalls, wantCalls) {
		t.Fatalf("SetPMDCores calls after health loss = %+v, want %+v", gw.setCalls, wantCalls)
	}
}
