package ovs

// Unit tests for unhealthy-isp-restart (MWAN-775) exercise isp-a failure,
// concurrent isp-b streams across mwan-daemon restart, post-restart provider
// health confirmation, error-path loopback restoration, and multi-MTU
// restoration using in-memory fakes with zero sleeps.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies unhealthy-isp-restart keeps
//	isp-a unhealthy across restart and restores isp-a before the second MTU
//	pass or on failure.

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type unhealthyLoopbackOp struct {
	ns      string
	addr    netip.Prefix
	present bool
}

type fakeUnhealthyHost struct {
	runner.Host
	loopbackOps []unhealthyLoopbackOp
	streamCalls [][]string
	streamLost  uint64
}

func (f *fakeUnhealthyHost) SetLoopbackAddr(
	_ context.Context,
	nsName string,
	addr netip.Prefix,
	present bool,
) error {
	f.loopbackOps = append(
		f.loopbackOps,
		unhealthyLoopbackOp{ns: nsName, addr: addr, present: present},
	)

	return nil
}

func (f *fakeUnhealthyHost) RunStreams(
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
				Received: 100 - f.streamLost,
				Lost:     f.streamLost,
			},
		)
	}

	f.streamCalls = append(f.streamCalls, names)
	close(ready)
	<-stop

	return reports, nil
}

type fakeUnhealthyGateway struct {
	runner.Gateway
	host             *fakeUnhealthyHost
	restartCount     int
	restartErr       error
	transientErrors  int
	statusCallCount  int
	postRestartValid bool
}

func (g *fakeUnhealthyGateway) RestartDaemon(context.Context) error {
	g.restartCount++

	return g.restartErr
}

func (g *fakeUnhealthyGateway) ProviderStatuses(
	context.Context,
) ([]runner.ProviderStatus, error) {
	g.statusCallCount++
	if g.restartCount > 0 && g.transientErrors > 0 {
		g.transientErrors--

		return nil, errors.New("gRPC reconnecting after restart")
	}

	ispAV4Healthy := true
	ispAV6Healthy := true

	for _, op := range g.host.loopbackOps {
		if op.ns != ispANamespace {
			continue
		}

		if op.addr.Addr().Is4() {
			ispAV4Healthy = op.present
		} else {
			ispAV6Healthy = op.present
		}
	}

	return []runner.ProviderStatus{
		{
			Name:        ispANamespace,
			LinkUp:      true,
			IPv4Healthy: ispAV4Healthy,
			IPv6Healthy: ispAV6Healthy,
		},
		{
			Name:        ispBNamespace,
			LinkUp:      true,
			IPv4Healthy: true,
			IPv6Healthy: true,
		},
	}, nil
}

func instantUnhealthyTiming(maxAttempts int) unhealthyRestartTiming {
	return unhealthyRestartTiming{
		pollInterval:    0,
		maxAttempts:     maxAttempts,
		waitTimeout:     time.Second,
		reconcileSettle: 0,
		after:           func(context.Context, time.Duration) error { return nil },
	}
}

func TestUnhealthyISPRestartActionRestartsUnderLoadAndRestoresBetweenMTUs(t *testing.T) {
	t.Parallel()

	host := &fakeUnhealthyHost{}
	gw := &fakeUnhealthyGateway{
		host:            host,
		transientErrors: 2,
	}

	action := newUnhealthyISPRestartAction(instantUnhealthyTiming(5))

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("first unhealthy-isp-restart pass failed: %v", err)
	}

	if gw.restartCount != 1 {
		t.Fatalf("restartCount = %d, want 1", gw.restartCount)
	}

	if len(host.loopbackOps) != 2 || host.loopbackOps[0].present || host.loopbackOps[1].present {
		t.Fatalf("first pass loopbackOps = %+v, want 2 removals", host.loopbackOps)
	}

	if len(host.streamCalls) != 1 || len(host.streamCalls[0]) != 4 {
		t.Fatalf("first pass streamCalls = %+v, want 1 call with 4 streams", host.streamCalls)
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("second unhealthy-isp-restart pass failed: %v", err)
	}

	if gw.restartCount != 2 {
		t.Fatalf("restartCount after second pass = %d, want 2", gw.restartCount)
	}

	if len(host.loopbackOps) != 6 || !host.loopbackOps[2].present || !host.loopbackOps[3].present ||
		host.loopbackOps[4].present || host.loopbackOps[5].present {
		t.Fatalf("second pass loopbackOps = %+v, want 2 restores then 2 removals", host.loopbackOps)
	}
}

func TestUnhealthyISPRestartActionRestoresISPAOnRestartFailure(t *testing.T) {
	t.Parallel()

	host := &fakeUnhealthyHost{}
	gw := &fakeUnhealthyGateway{
		host:       host,
		restartErr: errors.New("systemctl restart failed"),
	}

	action := newUnhealthyISPRestartAction(instantUnhealthyTiming(3))
	if err := action(t.Context(), host, gw); err == nil {
		t.Fatal("unhealthy-isp-restart action = nil, want error")
	}

	if len(host.loopbackOps) != 4 || !host.loopbackOps[2].present || !host.loopbackOps[3].present {
		t.Fatalf(
			"error path loopbackOps = %+v, want 2 removals then 2 deferred restores",
			host.loopbackOps,
		)
	}
}
