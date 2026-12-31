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

type fakeNoOpCTHost struct {
	runner.Host

	ispAPool      *fakeCTFlushPool
	ispBPool      *fakeCTFlushPool
	renewalWaits  []netip.Addr
	loopbackCalls []bool
}

func (h *fakeNoOpCTHost) OpenActiveTCP(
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

func (h *fakeNoOpCTHost) WaitDHCPv4Renewal(_ context.Context, ip netip.Addr) error {
	h.renewalWaits = append(h.renewalWaits, ip)

	return nil
}

func (h *fakeNoOpCTHost) SetLoopbackAddr(
	_ context.Context,
	_ string,
	_ netip.Prefix,
	present bool,
) error {
	h.loopbackCalls = append(h.loopbackCalls, present)

	return nil
}

type fakeNoOpCTGateway struct {
	runner.Gateway

	reloadConfigs []*runner.GatewayConfig
	ctDumps       []string
	ctIdx         int
}

func (g *fakeNoOpCTGateway) ReloadDaemon(
	_ context.Context,
	cfg *runner.GatewayConfig,
) error {
	g.reloadConfigs = append(g.reloadConfigs, cfg)

	return nil
}

func (g *fakeNoOpCTGateway) DumpConntrack(context.Context) (string, error) {
	if len(g.ctDumps) == 0 {
		return "", nil
	}

	idx := g.ctIdx
	if idx >= len(g.ctDumps) {
		idx = len(g.ctDumps) - 1
	}

	g.ctIdx++

	return g.ctDumps[idx], nil
}

func sampleNoOpCTDump(includeISPA bool) string {
	var builder strings.Builder

	if includeISPA {
		for idx := range ctFlushIsoConns {
			fmt.Fprintf(
				&builder,
				"tcp,orig=(src=10.0.0.2,dst=198.51.103.2,sport=%d,dport=%d),"+
					"reply=(src=198.51.103.2,dst=203.0.113.10,sport=%d,dport=%d),"+
					"zone=4,mark=1,protoinfo=(state=ESTABLISHED)\n",
				ctFlushNoOpISPABaseSrc+idx,
				ctFlushNoOpISPADstPort,
				ctFlushNoOpISPADstPort,
				41000+idx,
			)
		}
	}

	for idx := range ctFlushIsoConns {
		fmt.Fprintf(
			&builder,
			"tcp,orig=(src=10.0.0.2,dst=198.51.102.2,sport=%d,dport=%d),"+
				"reply=(src=198.51.102.2,dst=198.51.101.10,sport=%d,dport=%d),"+
				"zone=4,mark=2,protoinfo=(state=ESTABLISHED)\n",
			ctFlushNoOpISPBBaseSrc+idx,
			ctFlushNoOpISPBDstPort,
			ctFlushNoOpISPBDstPort,
			42000+idx,
		)
	}

	return builder.String()
}

func fakeCTFlushNoOpTiming(healthStates *[]bool) ctFlushNoOpTiming {
	return ctFlushNoOpTiming{
		reconcileSettle: time.Second,
		waitTimeout:     10 * time.Second,
		wait:            func(context.Context, time.Duration) error { return nil },
		waitHealth: func(_ context.Context, _ runner.Gateway, want bool) error {
			if healthStates != nil {
				*healthStates = append(*healthStates, want)
			}

			return nil
		},
	}
}

func TestCTFlushNoOpSpec(t *testing.T) {
	t.Parallel()

	tc := CTFlushNoOpOnRenewalOrFlap()
	if tc.ID != ctFlushNoOpID {
		t.Fatalf("ID = %q, want %q", tc.ID, ctFlushNoOpID)
	}

	if !tc.ActionBeforeTraffic || tc.WatchAfterAction || tc.ActionCleanup == nil {
		t.Fatalf(
			"flags = (before=%t watchAfter=%t hasCleanup=%t), want true/false/true",
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
			tc.ActionCleanup != nil,
		)
	}
}

func TestCTFlushNoOpHappyPath(t *testing.T) {
	t.Parallel()

	ispAPub := netip.MustParseAddr("203.0.113.10")
	ispBPub := netip.MustParseAddr("198.51.101.10")

	host := &fakeNoOpCTHost{
		ispAPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{
				{
					Total:          ctFlushIsoConns,
					Succeeded:      ctFlushIsoConns,
					Failed:         0,
					ObservedSrcIPs: repeatAddr(ispAPub, ctFlushIsoConns),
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
	}
	gw := &fakeNoOpCTGateway{
		ctDumps: []string{sampleNoOpCTDump(true)},
	}
	var healthStates []bool
	tc := newCTFlushNoOpOnRenewalOrFlap(fakeCTFlushNoOpTiming(&healthStates))

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("Action() unexpected error: %v", err)
	}

	if len(host.renewalWaits) != 1 || host.renewalWaits[0] != ispAPub {
		t.Fatalf("renewalWaits = %v, want [%s]", host.renewalWaits, ispAPub)
	}

	if len(gw.reloadConfigs) != 1 || gw.reloadConfigs[0] == nil ||
		!strings.Contains(
			string(gw.reloadConfigs[0].ConfigTOML),
			"# ct-flush-no-op-reload-pass-0",
		) {
		t.Fatalf("reloadConfigs = %+v, want comment-only ConfigTOML", gw.reloadConfigs)
	}

	if len(healthStates) != 2 || healthStates[0] || !healthStates[1] {
		t.Fatalf("healthStates = %v, want [false true]", healthStates)
	}
}

func TestCTFlushNoOpFailsWhenFlapFlushesISPA(t *testing.T) {
	t.Parallel()

	ispAPub := netip.MustParseAddr("203.0.113.10")
	ispBPub := netip.MustParseAddr("198.51.101.10")
	okISPA := runner.ActiveTCPReport{
		Total:          ctFlushIsoConns,
		Succeeded:      ctFlushIsoConns,
		Failed:         0,
		ObservedSrcIPs: repeatAddr(ispAPub, ctFlushIsoConns),
	}
	deadISPA := runner.ActiveTCPReport{
		Total:          ctFlushIsoConns,
		Succeeded:      0,
		Failed:         ctFlushIsoConns,
		ObservedSrcIPs: nil,
	}

	host := &fakeNoOpCTHost{
		ispAPool: &fakeCTFlushPool{
			reports: []runner.ActiveTCPReport{okISPA, okISPA, okISPA, deadISPA},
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
	}
	gw := &fakeNoOpCTGateway{
		ctDumps: []string{
			sampleNoOpCTDump(true),
			sampleNoOpCTDump(true),
			sampleNoOpCTDump(true),
			sampleNoOpCTDump(false),
		},
	}
	tc := newCTFlushNoOpOnRenewalOrFlap(fakeCTFlushNoOpTiming(nil))

	err := tc.Action(t.Context(), host, gw)
	if !errors.Is(err, errCTFlushNoOpEntryFlushed) {
		t.Fatalf("Action() error = %v, want %v", err, errCTFlushNoOpEntryFlushed)
	}
}
