package ovs

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeOfflineCTGateway struct {
	runner.Gateway

	stopCalls    int
	restartCalls int
	flowDumps    []string
	flowIdx      int
	ctDumps      []string
	ctIdx        int
}

func (g *fakeOfflineCTGateway) StopDaemon(context.Context) error {
	g.stopCalls++

	return nil
}

func (g *fakeOfflineCTGateway) RestartDaemon(context.Context) error {
	g.restartCalls++

	return nil
}

func (g *fakeOfflineCTGateway) WaitHealthy(context.Context) error { return nil }

func (g *fakeOfflineCTGateway) DumpFlows(context.Context, string) (string, error) {
	if len(g.flowDumps) == 0 {
		return "actions=ct(commit,zone=4,nat(src=203.0.113.20:1024-65535))", nil
	}

	idx := min(g.flowIdx, len(g.flowDumps)-1)
	g.flowIdx++

	return g.flowDumps[idx], nil
}

func (g *fakeOfflineCTGateway) DumpConntrack(context.Context) (string, error) {
	if len(g.ctDumps) == 0 {
		return "", nil
	}

	idx := min(g.ctIdx, len(g.ctDumps)-1)
	g.ctIdx++

	return g.ctDumps[idx], nil
}

func buildOfflineCTDump(natIP string, dstPort uint16, baseSrc uint16, count int) string {
	lines := make([]string, 0, count)
	for idx := range count {
		lines = append(
			lines,
			fmt.Sprintf(
				"tcp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=%d,dport=%d),"+
					"reply=(src=198.51.100.2,dst=%s,sport=%d,dport=%d),zone=4,protoinfo=(state=ESTABLISHED)",
				baseSrc+uint16(idx),
				dstPort,
				natIP,
				dstPort,
				30000+idx,
			),
		)
	}

	return strings.Join(lines, "\n")
}

func TestCTFlushOfflineChangeOnStartupSpec(t *testing.T) {
	t.Parallel()

	tc := CTFlushOfflineChangeOnStartup()
	if tc.ID != ctFlushOfflineStartupID {
		t.Fatalf("ID = %q, want %q", tc.ID, ctFlushOfflineStartupID)
	}

	if !tc.ActionBeforeTraffic || !tc.WatchAfterAction ||
		tc.DHCPv4Server == nil || tc.DHCPv6Server == nil {
		t.Fatalf(
			"flags = (before=%t watchAfter=%t dhcp4=%t dhcp6=%t), want all true",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
			tc.DHCPv4Server != nil,
			tc.DHCPv6Server != nil,
		)
	}
}

func TestCTFlushOfflineChangeOnStartupHappyPath(t *testing.T) {
	t.Parallel()

	oldIP := netip.MustParseAddr("203.0.113.10")
	newIP := netip.MustParseAddr("203.0.113.20")
	preDump := buildOfflineCTDump(
		oldIP.String(),
		ctFlushOfflineActiveDstPort,
		ctFlushOfflineActiveBaseSrc,
		ctFlushActiveConns,
	)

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
				Succeeded:      ctFlushActiveConns,
				Failed:         0,
				ObservedSrcIPs: repeatAddr(oldIP, ctFlushActiveConns),
			},
			{
				Total:          ctFlushActiveConns,
				Succeeded:      0,
				Failed:         ctFlushActiveConns,
				ObservedSrcIPs: nil,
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
	gw := &fakeOfflineCTGateway{
		flowDumps: []string{
			"actions=ct(commit,zone=4,nat(src=203.0.113.20:1024-65535))",
		},
		ctDumps: []string{
			preDump,
			preDump, // First poll still has stale tuples; second poll sees them flushed.
			"",
		},
	}

	timing := ctFlushIsoTiming{
		reconcileSettle: 0,
		waitTimeout:     time.Second,
		pollInterval:    time.Millisecond,
		wait:            func(context.Context, time.Duration) error { return nil },
	}

	tc := newCTFlushOfflineChangeOnStartup(timing)
	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}

	if gw.stopCalls != 1 || gw.restartCalls != 1 {
		t.Fatalf("stopCalls=%d restartCalls=%d, want 1/1", gw.stopCalls, gw.restartCalls)
	}

	if host.setV4IP != newIP {
		t.Fatalf("setV4IP = %s, want %s", host.setV4IP, newIP)
	}

	if !pool.closed {
		t.Fatal("active TCP pool was not closed")
	}
}

func TestCTFlushOfflineChangeRestoresDaemonOnOfflineDrop(t *testing.T) {
	t.Parallel()

	oldIP := netip.MustParseAddr("203.0.113.10")
	preDump := buildOfflineCTDump(
		oldIP.String(),
		ctFlushOfflineActiveDstPort,
		ctFlushOfflineActiveBaseSrc,
		ctFlushActiveConns,
	)

	pool := &fakeCTFlushPool{
		reports: []runner.ActiveTCPReport{
			{
				Total:          ctFlushActiveConns,
				Succeeded:      ctFlushActiveConns,
				Failed:         0,
				ObservedSrcIPs: repeatAddr(oldIP, ctFlushActiveConns),
			},
			{
				Total:     ctFlushActiveConns,
				Succeeded: ctFlushActiveConns - 1,
				Failed:    1,
			},
		},
	}
	host := &fakeCTFlushHost{pool: pool}
	gw := &fakeOfflineCTGateway{ctDumps: []string{preDump}}

	timing := ctFlushIsoTiming{
		reconcileSettle: 0,
		waitTimeout:     time.Second,
		pollInterval:    time.Millisecond,
		wait:            func(context.Context, time.Duration) error { return nil },
	}

	tc := newCTFlushOfflineChangeOnStartup(timing)
	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errCTFlushOfflineTCPDropped) {
		t.Fatalf("Action() error = %v, want %v", err, errCTFlushOfflineTCPDropped)
	}

	if gw.stopCalls != 1 || gw.restartCalls != 1 {
		t.Fatalf(
			"defer must restore stopped daemon: stopCalls=%d restartCalls=%d, want 1/1",
			gw.stopCalls,
			gw.restartCalls,
		)
	}
}

func TestCTFlushOfflineChangeFailsWhenStaleTupleSurvives(t *testing.T) {
	t.Parallel()

	oldIP := netip.MustParseAddr("203.0.113.10")
	preDump := buildOfflineCTDump(
		oldIP.String(),
		ctFlushOfflineActiveDstPort,
		ctFlushOfflineActiveBaseSrc,
		ctFlushActiveConns,
	)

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
				Succeeded:      ctFlushActiveConns,
				Failed:         0,
				ObservedSrcIPs: repeatAddr(oldIP, ctFlushActiveConns),
			},
		},
	}
	host := &fakeCTFlushHost{pool: pool}
	gw := &fakeOfflineCTGateway{
		flowDumps: []string{
			"actions=ct(commit,zone=4,nat(src=203.0.113.20:1024-65535))",
		},
		ctDumps: []string{preDump},
	}

	waitCalls := 0
	timing := ctFlushIsoTiming{
		reconcileSettle: 0,
		waitTimeout:     time.Second,
		pollInterval:    time.Millisecond,
		wait: func(context.Context, time.Duration) error {
			waitCalls++
			if waitCalls >= 2 {
				return context.DeadlineExceeded
			}

			return nil
		},
	}

	tc := newCTFlushOfflineChangeOnStartup(timing)
	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errCTFlushOfflineTupleSurvived) {
		t.Fatalf("Action() error = %v, want %v", err, errCTFlushOfflineTupleSurvived)
	}
}
