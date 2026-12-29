package ovs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakePFBGPVXLANHost struct {
	runner.Host

	tcpSpecs []runner.ActiveTCPSpec
	lbSpecs  []runner.WeightedLBSpec
	lbReport runner.WeightedLBReport
}

func (h *fakePFBGPVXLANHost) OpenActiveTCP(
	_ context.Context,
	spec runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	h.tcpSpecs = append(h.tcpSpecs, spec)

	return &runner.ActiveTCPHandle{
		ProbeEcho: func(context.Context) (runner.ActiveTCPReport, error) {
			return runner.ActiveTCPReport{
				Total:          spec.Connections,
				Succeeded:      spec.Connections,
				Failed:         0,
				ObservedSrcIPs: repeatAddr(spec.SrcIP, spec.Connections),
			}, nil
		},
		Close: func() error { return nil },
	}, nil
}

func (h *fakePFBGPVXLANHost) RunWeightedLB(
	_ context.Context,
	spec runner.WeightedLBSpec,
) (runner.WeightedLBReport, error) {
	h.lbSpecs = append(h.lbSpecs, spec)

	return h.lbReport, nil
}

type fakePFBGPVXLANGateway struct {
	runner.Gateway

	flowDumps []string
	flowIdx   int
	statuses  []runner.ProviderStatus
}

func (g *fakePFBGPVXLANGateway) DumpFlows(context.Context, string) (string, error) {
	if len(g.flowDumps) == 0 {
		return "", nil
	}

	idx := min(g.flowIdx, len(g.flowDumps)-1)
	g.flowIdx++

	return g.flowDumps[idx], nil
}

func (g *fakePFBGPVXLANGateway) ProviderStatuses(context.Context) ([]runner.ProviderStatus, error) {
	return g.statuses, nil
}

func TestMultiISPPortForwardingBGPVXLANLBSpec(t *testing.T) {
	t.Parallel()

	tc := MultiISPPortForwardingBGPVXLANLB()
	if tc.ID != multiISPPortForwardingBGPVXLANLBID {
		t.Fatalf("ID = %q, want %q", tc.ID, multiISPPortForwardingBGPVXLANLBID)
	}

	if !tc.ActionBeforeTraffic || tc.WatchAfterAction || tc.Throughput == nil ||
		len(tc.Throughput.Phases) != 3 {
		t.Fatalf(
			"flags = (before=%t watchAfter=%t throughput=%v), want true/false/3-phase",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
			tc.Throughput,
		)
	}

	if tc.Throughput.ServerNS != probeNamespace || tc.Throughput.ClientNS != ispBNamespace ||
		tc.Throughput.TargetAddr != pfISPBPublicV4 || tc.Throughput.ServerBind != pfVXLANHostA {
		t.Fatalf("Throughput endpoints = %+v, unexpected port-forward target", tc.Throughput)
	}

	if !strings.Contains(string(tc.Gateway.NetworkJSON), `"for-each-route"`) ||
		!strings.Contains(string(tc.Gateway.NetworkJSON), `"vxlan0"`) ||
		!strings.Contains(string(tc.Gateway.NetworkJSON), `"type": "select"`) {
		t.Fatal("NetworkJSON must configure for-each-route, vxlan0, and select group")
	}
}

func TestMultiISPPortForwardingBGPVXLANLBActionHappyPath(t *testing.T) {
	t.Parallel()

	host := &fakePFBGPVXLANHost{
		lbReport: runner.WeightedLBReport{
			TotalSent:       6000,
			TotalReceived:   6000,
			RepliesReceived: 6000,
			Targets: []runner.WeightedLBTargetReport{
				{Namespace: ispANamespace, Flows: 20, Packets: 4000},
				{Namespace: ispBNamespace, Flows: 10, Packets: 2000},
			},
		},
	}
	gw := &fakePFBGPVXLANGateway{
		flowDumps: []string{
			"table=23 actions=ct(commit,zone=4,nat(dst=10.10.0.2))",
			"table=23 actions=ct(commit,zone=4,nat(dst=10.10.0.2))\n" +
				"table=23 actions=ct(commit,zone=4,nat(dst=10.10.0.3))",
		},
		statuses: []runner.ProviderStatus{
			{Name: ispANamespace, LinkUp: true, IPv4Healthy: true, IPv6Healthy: true},
			{Name: ispBNamespace, LinkUp: true, IPv4Healthy: true, IPv6Healthy: true},
		},
	}

	var udpStreamCount int
	tc := newMultiISPPortForwardingBGPVXLANLB(pfBGPVXLANTiming{
		waitTimeout:  10 * time.Second,
		pollInterval: time.Millisecond,
		wait:         func(context.Context, time.Duration) error { return nil },
		runUDPPhase: func(_ context.Context, _ runner.Host, streams []runner.Stream) error {
			udpStreamCount += len(streams)

			return nil
		},
	})

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}

	if gw.flowIdx != 2 || len(host.tcpSpecs) != 10 || udpStreamCount != 20 ||
		len(host.lbSpecs) != 1 {
		t.Fatalf(
			"counts = (dumps=%d tcp=%d udp=%d lb=%d), want (2, 10, 20, 1)",
			gw.flowIdx,
			len(host.tcpSpecs),
			udpStreamCount,
			len(host.lbSpecs),
		)
	}
}

func TestMultiISPPortForwardingBGPVXLANLBFailsWhenFlowsMissing(t *testing.T) {
	t.Parallel()

	gw := &fakePFBGPVXLANGateway{flowDumps: []string{"table=0 actions=NORMAL"}}
	tc := newMultiISPPortForwardingBGPVXLANLB(pfBGPVXLANTiming{
		waitTimeout:  time.Second,
		pollInterval: time.Millisecond,
		wait: func(context.Context, time.Duration) error {
			return context.DeadlineExceeded
		},
		runUDPPhase: func(context.Context, runner.Host, []runner.Stream) error { return nil },
	})

	err := tc.Action(t.Context(), &fakePFBGPVXLANHost{}, gw)
	if !errors.Is(err, errPFBGPVXLANFlowsTimeout) {
		t.Fatalf("Action() error = %v, want %v", err, errPFBGPVXLANFlowsTimeout)
	}
}
