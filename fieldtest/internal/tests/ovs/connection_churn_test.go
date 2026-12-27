package ovs

// Unit tests for connection-churn-nat-ports report validation and failover
// action orchestration across two MTU passes without sleeping.
//
// Example:
//
//	TestConnectionChurnActionRestoresBetweenMTUs runs the action twice against
//	fakes and verifies isp-a churn, isp-a failure, isp-b churn, and MTU 1600
//	isp-a recovery.

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestValidateTCPChurnReport(t *testing.T) {
	t.Parallel()

	good := runner.TCPChurnReport{
		Attempted:            2048,
		Succeeded:            2048,
		Failed:               0,
		ObservedPeers:        2048,
		UniqueNATPorts:       512,
		WrongSrcIP:           0,
		PrivateSrcIPLeaks:    0,
		ConcurrentCollisions: 0,
		MaxConcurrentActive:  32,
	}

	if err := ValidateTCPChurnReport("isp-a", good, 2048, 32); err != nil {
		t.Fatalf("ValidateTCPChurnReport(good) unexpected error: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*runner.TCPChurnReport)
	}{
		{name: "failed connection", mutate: func(r *runner.TCPChurnReport) { r.Failed = 1 }},
		{
			name:   "incomplete succeeded",
			mutate: func(r *runner.TCPChurnReport) { r.Succeeded = 2047 },
		},
		{name: "wrong src IP", mutate: func(r *runner.TCPChurnReport) { r.WrongSrcIP = 1 }},
		{
			name:   "private IP leak",
			mutate: func(r *runner.TCPChurnReport) { r.PrivateSrcIPLeaks = 1 },
		},
		{
			name:   "concurrent collision",
			mutate: func(r *runner.TCPChurnReport) { r.ConcurrentCollisions = 1 },
		},
		{
			name:   "too few unique ports",
			mutate: func(r *runner.TCPChurnReport) { r.UniqueNATPorts = 8 },
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				bad := good
				tc.mutate(&bad)

				if err := ValidateTCPChurnReport("isp-a", bad, 2048, 32); err == nil {
					t.Fatalf("ValidateTCPChurnReport(%s) = nil, want error", tc.name)
				}
			},
		)
	}
}

type churnLoopbackOp struct {
	ns      string
	addr    netip.Prefix
	present bool
}

type fakeChurnHost struct {
	runner.Host
	loopbackOps []churnLoopbackOp
	churnSpecs  []runner.TCPChurnSpec
	failOnCall  int
}

var errFakeChurnInjected = errors.New("injected churn failure")

func (f *fakeChurnHost) SetLoopbackAddr(
	_ context.Context,
	nsName string,
	addr netip.Prefix,
	present bool,
) error {
	f.loopbackOps = append(
		f.loopbackOps,
		churnLoopbackOp{ns: nsName, addr: addr, present: present},
	)

	return nil
}

func (f *fakeChurnHost) RunTCPChurn(
	_ context.Context,
	spec runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	f.churnSpecs = append(f.churnSpecs, spec)
	if f.failOnCall > 0 && len(f.churnSpecs) == f.failOnCall {
		return runner.TCPChurnReport{}, errFakeChurnInjected
	}

	return runner.TCPChurnReport{
		Attempted:            spec.Connections,
		Succeeded:            spec.Connections,
		Failed:               0,
		ObservedPeers:        spec.Connections,
		UniqueNATPorts:       spec.Concurrency * 2,
		WrongSrcIP:           0,
		PrivateSrcIPLeaks:    0,
		ConcurrentCollisions: 0,
		MaxConcurrentActive:  spec.Concurrency,
	}, nil
}

type fakeChurnGateway struct {
	runner.Gateway
	host *fakeChurnHost
}

func (g *fakeChurnGateway) ProviderStatuses(
	context.Context,
) ([]runner.ProviderStatus, error) {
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

func TestConnectionChurnActionRestoresBetweenMTUs(t *testing.T) {
	t.Parallel()

	noopSettle := func(context.Context, time.Duration) error { return nil }
	action := newConnectionChurnAction(noopSettle)
	host := &fakeChurnHost{}
	gw := &fakeChurnGateway{host: host}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("first churn Action failed: %v", err)
	}

	if len(host.churnSpecs) != 2 {
		t.Fatalf("first pass churnSpecs = %d, want 2", len(host.churnSpecs))
	}

	if host.churnSpecs[0].RecvNS != ispANamespace ||
		host.churnSpecs[0].ExpectedSrcIP != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("phase 1 spec = %+v, want isp-a 203.0.113.10", host.churnSpecs[0])
	}

	if host.churnSpecs[1].RecvNS != ispBNamespace ||
		host.churnSpecs[1].ExpectedSrcIP != netip.MustParseAddr("198.51.101.10") {
		t.Fatalf("phase 2 spec = %+v, want isp-b 198.51.101.10", host.churnSpecs[1])
	}

	if len(host.loopbackOps) != 2 || host.loopbackOps[0].present || host.loopbackOps[1].present {
		t.Fatalf("first pass loopbackOps = %+v, want 2 removals", host.loopbackOps)
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("second churn Action failed: %v", err)
	}

	if len(host.churnSpecs) != 4 {
		t.Fatalf("second pass total churnSpecs = %d, want 4", len(host.churnSpecs))
	}

	if len(host.loopbackOps) != 6 || !host.loopbackOps[2].present || !host.loopbackOps[3].present ||
		host.loopbackOps[4].present || host.loopbackOps[5].present {
		t.Fatalf("second pass loopbackOps = %+v, want 2 restores then 2 removals", host.loopbackOps)
	}
}

func TestConnectionChurnActionRestoresISPAOnPhase2Failure(t *testing.T) {
	t.Parallel()

	noopSettle := func(context.Context, time.Duration) error { return nil }
	action := newConnectionChurnAction(noopSettle)
	host := &fakeChurnHost{failOnCall: 2}
	gw := &fakeChurnGateway{host: host}

	if err := action(t.Context(), host, gw); err == nil {
		t.Fatal("action with phase 2 failure = nil, want error")
	}

	if len(host.loopbackOps) != 4 || host.loopbackOps[0].present || host.loopbackOps[1].present ||
		!host.loopbackOps[2].present || !host.loopbackOps[3].present {
		t.Fatalf(
			"loopbackOps after phase 2 error = %+v, want 2 removals then 2 deferred restores",
			host.loopbackOps,
		)
	}
}
