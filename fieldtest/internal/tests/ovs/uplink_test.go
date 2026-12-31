package ovs

// A stale manager port must fail this test even
// when every ping returns. A failed SSH reply can
// also leave the port down, so exercise restoration
// after cancellation at the link change.

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type physicalGateway struct {
	runner.Gateway

	stale   bool
	cancel  context.CancelFunc
	stopped bool
	down    string
	outputs []string
}

func (*physicalGateway) GetOVSInterfaceOption(context.Context, string, string) (string, error) {
	return "true", nil
}

func (g *physicalGateway) StopDaemon(context.Context) error {
	g.stopped = true

	return nil
}

func (g *physicalGateway) RestartDaemon(ctx context.Context) error {
	g.stopped = false

	return ctx.Err()
}

func (*physicalGateway) WaitHealthy(ctx context.Context) error {
	return ctx.Err()
}

func (g *physicalGateway) SetPhysicalLink(ctx context.Context, port string, up bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if up {
		g.down = ""

		return nil
	}

	g.down = port
	if g.cancel != nil {
		g.cancel()
	}

	return ctx.Err()
}

func (g *physicalGateway) CheckPhysicalLink(
	_ context.Context,
	_ string,
	port string,
	_ bool,
) (bool, error) {
	return port != g.down || (port == phyPortWAN && g.stale), nil
}

func (g *physicalGateway) ProbePhysicalPath(
	_ context.Context,
	_ string,
	target netip.Addr,
	ports []string,
	_ int,
) (runner.PhysicalPathReport, error) {
	if !g.stopped {
		return runner.PhysicalPathReport{}, errWatchPortSetup
	}

	output := ports[0]
	if g.down == output && !(g.stale && output == phyPortWAN) {
		output = ports[1]
	}

	g.outputs = append(g.outputs, output)
	after := map[string]runner.PortPhyCounters{phyPortWAN: {}, phyPortLAN: {}}
	after[output] = runner.PortPhyCounters{
		TxPacketsPhy: watchPhysicalCount,
		RxPacketsPhy: watchPhysicalCount,
	}

	return runner.PhysicalPathReport{
		Before:   map[string]runner.PortPhyCounters{phyPortWAN: {}, phyPortLAN: {}},
		After:    after,
		Datapath: "in_port(en3f1pf1sf0),ipv4(dst=" + target.String() + "/255.255.255.255), offloaded:yes, dp:doca, actions:" + output,
	}, nil
}

func TestPhysicalFailoverRestoresLinks(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		stale   bool
		cancel  bool
		want    error
		outputs []string
	}{
		{
			name:    "healthy",
			stale:   false,
			cancel:  false,
			want:    nil,
			outputs: []string{"p1", "p0", "p1", "p0", "p1", "p0"},
		},
		{
			name:    "stale manager",
			stale:   true,
			cancel:  false,
			want:    errWatchPortState,
			outputs: []string{"p1", "p0", "p1", "p0", "p0", "p0"},
		},
		{
			name:    "lost command reply",
			stale:   false,
			cancel:  true,
			want:    context.Canceled,
			outputs: []string{"p1", "p1"},
		},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				var gw physicalGateway
				gw.stale = tc.stale
				if tc.cancel {
					gw.cancel = cancel
				}

				err := watchPhysicalPorts(ctx, nil, &gw)
				if !errors.Is(err, tc.want) {
					t.Fatalf("action returned %v, want %v", err, tc.want)
				}

				if gw.stopped || gw.down != "" {
					t.Fatalf("daemon stopped=%t, down port=%q", gw.stopped, gw.down)
				}

				if !slices.Equal(gw.outputs, tc.outputs) {
					t.Fatalf("outputs=%v, want %v", gw.outputs, tc.outputs)
				}
			},
		)
	}
}
