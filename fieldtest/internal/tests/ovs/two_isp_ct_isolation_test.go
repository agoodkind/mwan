package ovs

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeCTFlushIsoHost struct {
	runner.Host

	ispAPool    *fakeCTFlushPool
	ispBPool    *fakeCTFlushPool
	churnReport runner.TCPChurnReport
	setV4IPs    []netip.Addr
}

func (h *fakeCTFlushIsoHost) OpenActiveTCP(
	_ context.Context,
	spec runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	pool := h.ispAPool
	if spec.RecvNS == ispBNamespace {
		pool = h.ispBPool
	}

	return &runner.ActiveTCPHandle{
		ProbeEcho: pool.ProbeEcho,
		Close:     pool.Close,
	}, nil
}

func (h *fakeCTFlushIsoHost) SetDHCPv4ClientIP(ip netip.Addr) {
	h.setV4IPs = append(h.setV4IPs, ip)
}

func (h *fakeCTFlushIsoHost) WaitDHCPv4ClientIP(context.Context, netip.Addr) error {
	return nil
}

func (h *fakeCTFlushIsoHost) RunTCPChurn(
	context.Context,
	runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	return h.churnReport, nil
}

func fakeCTFlushIsoTiming() ctFlushIsoTiming {
	return ctFlushIsoTiming{
		reconcileSettle: time.Second,
		waitTimeout:     10 * time.Second,
		pollInterval:    time.Millisecond,
		wait:            func(context.Context, time.Duration) error { return nil },
	}
}

func TestCTFlushTwoISPIsolationSpec(t *testing.T) {
	t.Parallel()

	tc := CTFlushTwoISPIsolation()
	if tc.ID != ctFlushTwoISPIsolationID {
		t.Fatalf("ID = %q, want %q", tc.ID, ctFlushTwoISPIsolationID)
	}

	if !tc.ActionBeforeTraffic || tc.WatchAfterAction || tc.DHCPv4Server == nil ||
		tc.DHCPv4Server.Namespace != ispANamespace {
		t.Fatalf(
			"flags = (before=%t watchAfter=%t dhcpNS=%v), want true/false/%q",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
			tc.DHCPv4Server,
			ispANamespace,
		)
	}
}

func TestCTFlushTwoISPIsolationHappyPath(t *testing.T) {
	t.Parallel()

	ispAOld := netip.MustParseAddr("203.0.113.10")
	ispBPub := netip.MustParseAddr("198.51.101.10")

	host := &fakeCTFlushIsoHost{
		ispAPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(ispAOld, ctFlushIsoConns),
				},
				{
					Total:          ctFlushIsoConns,
					Succeeded:      0,
					Failed:         ctFlushIsoConns,
					ObservedSrcIPs: repeatAddr(ispAOld, ctFlushIsoConns),
				},
			},
		},
		ispBPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(ispBPub, ctFlushIsoConns),
				},
			},
		},
		churnReport: runner.TCPChurnReport{
			Attempted:  ctFlushIsoPostConns,
			Succeeded:  ctFlushIsoPostConns,
			Failed:     0,
			WrongSrcIP: 0,
		},
	}
	gw := &fakeCTFlushGateway{}
	tc := newCTFlushTwoISPIsolation(fakeCTFlushIsoTiming())

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}

	if len(host.setV4IPs) != 1 || host.setV4IPs[0] != netip.MustParseAddr("203.0.113.20") {
		t.Fatalf("setV4IPs = %v, want [203.0.113.20]", host.setV4IPs)
	}
}

func TestCTFlushTwoISPIsolationFailsWhenISPBDrops(t *testing.T) {
	t.Parallel()

	ispAOld := netip.MustParseAddr("203.0.113.10")
	ispBPub := netip.MustParseAddr("198.51.101.10")

	host := &fakeCTFlushIsoHost{
		ispAPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(ispAOld, ctFlushIsoConns),
				},
				{
					Total:     ctFlushIsoConns,
					Succeeded: 0,
					Failed:    ctFlushIsoConns,
				},
			},
		},
		ispBPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(ispBPub, ctFlushIsoConns),
				},
				{
					Total:     ctFlushIsoConns,
					Succeeded: 0,
					Failed:    ctFlushIsoConns,
				},
			},
		},
	}
	gw := &fakeCTFlushGateway{}
	tc := newCTFlushTwoISPIsolation(fakeCTFlushIsoTiming())

	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errCTFlushIsoISPBDropped) {
		t.Fatalf("Action() error = %v, want %v", err, errCTFlushIsoISPBDropped)
	}
}

func TestWaitZone4SNATFlowPollsUntilInstalled(t *testing.T) {
	t.Parallel()

	gw := &fakeCTFlushGateway{
		flowDumps: []string{
			"actions=ct(commit,zone=4,nat(src=203.0.113.10:1024-65535))",
			"actions=ct(commit,zone=30,nat(src=203.0.113.10:1024-65535))",
			"actions=ct(commit,zone=4,nat(src=203.0.113.20:1024-65535))",
		},
	}

	if err := waitZone4SNATFlow(
		t.Context(),
		gw,
		netip.MustParseAddr("203.0.113.20"),
		fakeCTFlushIsoTiming(),
	); err != nil {
		t.Fatalf("waitZone4SNATFlow() unexpected error: %v", err)
	}

	if gw.flowIdx != 3 {
		t.Fatalf("DumpFlows calls = %d, want 3", gw.flowIdx)
	}
}
