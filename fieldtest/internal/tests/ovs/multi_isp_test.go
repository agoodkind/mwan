package ovs_test

import (
	"context"
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
	"goodkind.io/mwan/fieldtest/internal/tests/ovs"
)

func TestValidateWeightedLBReport(t *testing.T) {
	t.Parallel()

	good := runner.WeightedLBReport{
		TotalSent:       6000,
		SendErrors:      0,
		TotalReceived:   6000,
		Lost:            0,
		RepliesReceived: 6000,
		WrongSrc:        0,
		WrongDst:        0,
		WrongTTL:        0,
		Targets: []runner.WeightedLBTargetReport{
			{Namespace: "isp-a", Flows: 20, Packets: 4000},
			{Namespace: "isp-b", Flows: 10, Packets: 2000},
		},
	}

	if err := ovs.ValidateWeightedLBReport(good); err != nil {
		t.Fatalf("ValidateWeightedLBReport(good) unexpected error: %v", err)
	}

	lost := good
	lost.Lost = 1
	if err := ovs.ValidateWeightedLBReport(lost); err == nil {
		t.Fatal("ValidateWeightedLBReport(lost) = nil, want error")
	}

	noReplies := good
	noReplies.RepliesReceived = 0
	if err := ovs.ValidateWeightedLBReport(noReplies); err == nil {
		t.Fatal("ValidateWeightedLBReport(noReplies) = nil, want error")
	}

	skewed := good
	skewed.Targets = []runner.WeightedLBTargetReport{
		{Namespace: "isp-a", Flows: 28, Packets: 5600},
		{Namespace: "isp-b", Flows: 2, Packets: 400},
	}
	if err := ovs.ValidateWeightedLBReport(skewed); err == nil {
		t.Fatal("ValidateWeightedLBReport(skewed) = nil, want error")
	}
}

type fakeMultiISPHost struct {
	runner.Host
	loopbackOps []loopbackOp
	streamCalls [][]string
}

type loopbackOp struct {
	ns      string
	addr    netip.Prefix
	present bool
}

func (f *fakeMultiISPHost) SetLoopbackAddr(
	_ context.Context,
	nsName string,
	addr netip.Prefix,
	present bool,
) error {
	f.loopbackOps = append(f.loopbackOps, loopbackOp{ns: nsName, addr: addr, present: present})

	return nil
}

func (f *fakeMultiISPHost) RunStreams(
	_ context.Context,
	streams []runner.Stream,
	_ int,
	ready chan<- struct{},
	stop <-chan struct{},
) ([]runner.StreamReport, error) {
	names := make([]string, 0, len(streams))
	reports := make([]runner.StreamReport, 0, len(streams))

	for _, stream := range streams {
		names = append(names, stream.Name)
		reports = append(
			reports,
			runner.StreamReport{
				Name:     stream.Name,
				Sent:     100,
				Received: 100,
			},
		)
	}

	f.streamCalls = append(f.streamCalls, names)
	close(ready)
	<-stop

	return reports, nil
}

type fakeMultiISPGateway struct {
	runner.Gateway
	host *fakeMultiISPHost
}

func (g *fakeMultiISPGateway) ProviderStatuses(
	context.Context,
) ([]runner.ProviderStatus, error) {
	ispAHealthy := true

	for _, op := range g.host.loopbackOps {
		if op.ns == "isp-a" {
			ispAHealthy = op.present
		}
	}

	return []runner.ProviderStatus{
		{
			Name:        "isp-a",
			LinkUp:      true,
			IPv4Healthy: ispAHealthy,
			IPv6Healthy: ispAHealthy,
		},
		{
			Name:        "isp-b",
			LinkUp:      true,
			IPv4Healthy: true,
			IPv6Healthy: true,
		},
	}, nil
}

func TestMultiISPFailoverActionRestoresBetweenMTUs(t *testing.T) {
	t.Parallel()

	tc := ovs.MultiISPFailover()
	host := &fakeMultiISPHost{}
	gw := &fakeMultiISPGateway{host: host}

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("first failover Action failed: %v", err)
	}

	if len(host.loopbackOps) != 2 || host.loopbackOps[0].present || host.loopbackOps[1].present {
		t.Fatalf("first pass loopbackOps = %+v, want 2 removals", host.loopbackOps)
	}

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("second failover Action failed: %v", err)
	}

	if len(host.loopbackOps) != 6 || !host.loopbackOps[2].present || !host.loopbackOps[3].present ||
		host.loopbackOps[4].present || host.loopbackOps[5].present {
		t.Fatalf("second pass loopbackOps = %+v, want 2 restores then 2 removals", host.loopbackOps)
	}
}

func TestMultiISPFailbackActionFailsAndRestoresISPA(t *testing.T) {
	t.Parallel()

	tc := ovs.MultiISPFailback()
	host := &fakeMultiISPHost{}
	gw := &fakeMultiISPGateway{host: host}

	if err := tc.Action(t.Context(), host, gw); err != nil {
		t.Fatalf("failback Action failed: %v", err)
	}

	if len(host.loopbackOps) != 4 || host.loopbackOps[0].present || host.loopbackOps[1].present ||
		!host.loopbackOps[2].present || !host.loopbackOps[3].present {
		t.Fatalf("failback loopbackOps = %+v, want 2 removals then 2 restores", host.loopbackOps)
	}

	if len(host.streamCalls) != 1 || len(host.streamCalls[0]) != 4 {
		t.Fatalf("failback streamCalls = %+v, want 1 call with 4 isp-b streams", host.streamCalls)
	}
}
