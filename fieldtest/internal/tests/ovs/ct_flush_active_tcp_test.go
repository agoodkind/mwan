package ovs

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeCTFlushPool struct {
	reports []runner.ActiveTCPReport
	calls   int
	closed  bool
}

func (p *fakeCTFlushPool) ProbeEcho(context.Context) (runner.ActiveTCPReport, error) {
	idx := min(p.calls, len(p.reports)-1)
	p.calls++

	return p.reports[idx], nil
}

func (p *fakeCTFlushPool) Close() error {
	p.closed = true

	return nil
}

type fakeCTFlushHost struct {
	runner.Host

	pool        *fakeCTFlushPool
	churnReport runner.TCPChurnReport
	setV4IP     netip.Addr
	setV6Prefix netip.Prefix
}

func (h *fakeCTFlushHost) OpenActiveTCP(
	context.Context,
	runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	return &runner.ActiveTCPHandle{
		ProbeEcho: h.pool.ProbeEcho,
		Close:     h.pool.Close,
	}, nil
}

func (h *fakeCTFlushHost) SetDHCPv4ClientIP(ip netip.Addr) {
	h.setV4IP = ip
}

func (h *fakeCTFlushHost) WaitDHCPv4ClientIP(context.Context, netip.Addr) error {
	return nil
}

func (h *fakeCTFlushHost) SetDHCPv6Prefix(prefix netip.Prefix) {
	h.setV6Prefix = prefix
}

func (h *fakeCTFlushHost) WaitDHCPv6Prefix(context.Context, netip.Prefix) error {
	return nil
}

func (h *fakeCTFlushHost) RunTCPChurn(
	context.Context,
	runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	return h.churnReport, nil
}

type fakeCTFlushGateway struct {
	runner.Gateway

	flowDumps []string
	flowIdx   int
}

func (g *fakeCTFlushGateway) WaitHealthy(context.Context) error { return nil }

func (g *fakeCTFlushGateway) DumpFlows(context.Context, string) (string, error) {
	if len(g.flowDumps) == 0 {
		return "actions=ct(commit,zone=4,nat(src=203.0.113.20:1024-65535))", nil
	}

	idx := min(g.flowIdx, len(g.flowDumps)-1)
	g.flowIdx++

	return g.flowDumps[idx], nil
}

func repeatAddr(addr netip.Addr, count int) []netip.Addr {
	addrs := make([]netip.Addr, count)
	for idx := range addrs {
		addrs[idx] = addr
	}

	return addrs
}

func TestCTFlushActiveTCPLeaseChangeSpec(t *testing.T) {
	t.Parallel()

	tc := CTFlushActiveTCPLeaseChange()
	if tc.ID != ctFlushActiveTCPLeaseChangeID {
		t.Fatalf("ID = %q, want %q", tc.ID, ctFlushActiveTCPLeaseChangeID)
	}

	if !tc.ActionBeforeTraffic || !tc.WatchAfterAction || tc.DHCPv4Server == nil {
		t.Fatalf(
			"flags = (before=%t watchAfter=%t dhcp4=%v), want true/true/non-nil",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
			tc.DHCPv4Server != nil,
		)
	}
}

func TestCTFlushActiveTCPVerifyHelpers(t *testing.T) {
	t.Parallel()

	oldIP := netip.MustParseAddr("203.0.113.10")
	newIP := netip.MustParseAddr("203.0.113.20")

	pool := &fakeCTFlushPool{
		reports: []runner.ActiveTCPReport{
			{
				Total:          ctFlushActiveConns,
				Succeeded:      ctFlushActiveConns,
				Failed:         0,
				ObservedSrcIPs: repeatAddr(oldIP, ctFlushActiveConns),
			},
			{
				Total:          ctFlushActiveConns,
				Succeeded:      0,
				Failed:         ctFlushActiveConns,
				ObservedSrcIPs: repeatAddr(oldIP, ctFlushActiveConns),
			},
		},
	}
	host := &fakeCTFlushHost{
		pool: pool,
		churnReport: runner.TCPChurnReport{
			Attempted:  ctFlushPostChurnConns,
			Succeeded:  ctFlushPostChurnConns,
			Failed:     0,
			WrongSrcIP: 0,
		},
	}

	opened, err := openAndVerifyPreRotationTCP(t.Context(), host, oldIP, 48500, 49500)
	if err != nil {
		t.Fatalf("openAndVerifyPreRotationTCP() unexpected error: %v", err)
	}

	if err := verifyStaleTCPFlushed(t.Context(), opened); err != nil {
		t.Fatalf("verifyStaleTCPFlushed() unexpected error: %v", err)
	}

	if err := verifyPostRotationNewTCP(t.Context(), host, newIP, 48520); err != nil {
		t.Fatalf("verifyPostRotationNewTCP() unexpected error: %v", err)
	}
}

func TestCTFlushActiveTCPFailsWhenStaleConnectionSurvives(t *testing.T) {
	t.Parallel()

	pool := &fakeCTFlushPool{
		reports: []runner.ActiveTCPReport{
			{
				Total:     ctFlushActiveConns,
				Succeeded: 1,
				Failed:    ctFlushActiveConns - 1,
			},
		},
	}
	handle := &runner.ActiveTCPHandle{
		ProbeEcho: pool.ProbeEcho,
		Close:     pool.Close,
	}

	err := verifyStaleTCPFlushed(t.Context(), handle)
	if !errors.Is(err, errCTFlushStaleTCPAlive) {
		t.Fatalf("verifyStaleTCPFlushed() error = %v, want %v", err, errCTFlushStaleTCPAlive)
	}
}
