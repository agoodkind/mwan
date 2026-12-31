package ovs

// MWAN-883 needs both the peer and the tunnel
// packets to recover. These fakes keep a cached
// drop active even after the peer answers ARP.

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	tunnelHeader  = "IP MAC Bridge\n=============\n"
	tunnelPeerRow = "203.0.113.1 00:00:5e:00:53:21 br-mwan\n"
)

type tunnelFixture struct {
	disabled, flushed, stuck, resumed bool
	foreign                           string
	received                          uint64
}

func (f *tunnelFixture) SuspendARP(context.Context, string, string) (runner.Undo, error) {
	f.disabled = true

	return func(context.Context) error {
		f.disabled = false
		f.resumed = true

		return nil
	}, nil
}

func (f *tunnelFixture) SendARPRequest(
	_ context.Context,
	ns string,
	link string,
	source netip.Addr,
	target netip.Addr,
) error {
	if f.resumed && !f.stuck && ns == probeNamespace && link == linkProbeNIC &&
		source.String() == tunnelProbeIP && target.String() == tunnelInnerPeer {
		f.received++
	}

	return nil
}

func (f *tunnelFixture) LinkCounters(_, _ string) (runner.LinkStats, error) {
	var stats runner.LinkStats
	stats.RxPackets = f.received

	return stats, nil
}

func (f *tunnelFixture) WaitForSweep() error { return nil }

func (f *tunnelFixture) StoppedSince() (string, error) { return "1", nil }

func (f *tunnelFixture) FlushNeighbors() error {
	f.flushed = true

	return nil
}

func (f *tunnelFixture) Neighbors() (string, error) {
	if f.flushed && f.disabled {
		return tunnelHeader, nil
	}

	return tunnelHeader + tunnelPeerRow + f.foreign, nil
}

func (f *tunnelFixture) Flows() (string, error) {
	const match = "in_port(p1),arp(sip=10.0.0.2/0.0.0.0,tip=198.51.103.1,op=1), packets:2, actions:"
	if f.flushed && f.resumed && !f.stuck {
		return match + "tnl_push(tnl_port(vxlan_sys_4789))", nil
	}

	return match + "drop", nil
}

func TestTunnelRecovery(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		stuck   bool
		foreign string
		want    error
	}{
		{"delivery resumes", false, "", nil},
		{"stale drop after learning", true, "", errTunnelStuck},
		{"foreign peer", false, "192.0.2.1 00:00:5e:00:53:88 br-other\n", errTunnelForeign},
		{"permanent peer", false, "203.0.113.1 00:00:5e:00:53:21 br-mwan PERM\n", errTunnelForeign},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()
				synctest.Test(
					t,
					func(t *testing.T) {
						var fixture tunnelFixture
						fixture.stuck = tc.stuck
						fixture.foreign = tc.foreign
						err := exerciseTunnel(t.Context(), &fixture, &fixture)
						if !errors.Is(err, tc.want) {
							t.Fatalf("exerciseTunnel returned %v, want %v", err, tc.want)
						}

						if fixture.disabled || (tc.foreign != "" && fixture.flushed) {
							t.Fatalf("unsafe cleanup or flush: %+v", fixture)
						}
					},
				)
			},
		)
	}
}
