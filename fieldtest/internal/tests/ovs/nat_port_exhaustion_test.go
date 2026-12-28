package ovs

// Unit tests for shared-ipv4-nat-port-exhaustion report validation, OVS and
// BGP health checks, and recovery polling across two MTU passes without
// sleeping.
//
// Example:
//
//	TestNATPortExhaustionActionFullCycleAcrossMTUs runs the action twice
//	against in-memory fakes with a controllable clock and verifies exhaustion,
//	polling recovery, post-recovery verification, and distinct destination
//	ports across MTU 1500 and 1600.

import (
	"context"
	"errors"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestValidateNATExhaustionReport(t *testing.T) {
	t.Parallel()

	good := runner.TCPChurnReport{
		Attempted:            natExhaustConnections,
		Succeeded:            natExhaustPoolSize,
		Failed:               natExhaustConnections - natExhaustPoolSize,
		ObservedPeers:        natExhaustPoolSize,
		UniqueNATPorts:       natExhaustPoolSize,
		WrongSrcIP:           0,
		PrivateSrcIPLeaks:    0,
		ConcurrentCollisions: 0,
		MaxConcurrentActive:  natExhaustPoolSize,
	}

	if err := ValidateNATExhaustionReport(good, natExhaustPoolSize); err != nil {
		t.Fatalf("ValidateNATExhaustionReport(good) unexpected error: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*runner.TCPChurnReport)
		wantErr error
	}{
		{
			name:    "wrong src IP",
			mutate:  func(r *runner.TCPChurnReport) { r.WrongSrcIP = 1 },
			wantErr: errChurnNATLeak,
		},
		{
			name:    "private IP leak",
			mutate:  func(r *runner.TCPChurnReport) { r.PrivateSrcIPLeaks = 1 },
			wantErr: errChurnNATLeak,
		},
		{
			name:    "concurrent collision",
			mutate:  func(r *runner.TCPChurnReport) { r.ConcurrentCollisions = 1 },
			wantErr: errChurnCollision,
		},
		{
			name:    "exceeded pool range",
			mutate:  func(r *runner.TCPChurnReport) { r.UniqueNATPorts = natExhaustPoolSize + 1 },
			wantErr: errNATPoolRangeExceeded,
		},
		{
			name:    "under-exhausted unique ports",
			mutate:  func(r *runner.TCPChurnReport) { r.UniqueNATPorts = natExhaustPoolSize - 1 },
			wantErr: errNATPoolNotExhausted,
		},
		{
			name:    "under-exhausted succeeded count",
			mutate:  func(r *runner.TCPChurnReport) { r.Succeeded = natExhaustPoolSize - 1 },
			wantErr: errNATPoolNotExhausted,
		},
		{
			name:    "zero failed connections",
			mutate:  func(r *runner.TCPChurnReport) { r.Failed = 0 },
			wantErr: errNATExhaustionNoDrops,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				bad := good
				tc.mutate(&bad)

				err := ValidateNATExhaustionReport(bad, natExhaustPoolSize)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf(
						"ValidateNATExhaustionReport(%s) = %v, want %v",
						tc.name,
						err,
						tc.wantErr,
					)
				}
			},
		)
	}
}

type fakeNATExhaustHost struct {
	runner.Host
	specs               []runner.TCPChurnSpec
	recoveryFailsBefore int
	recoveryCalls       map[uint16]int
	neverRecover        bool
}

func (f *fakeNATExhaustHost) RunTCPChurn(
	_ context.Context,
	spec runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	f.specs = append(f.specs, spec)

	if spec.Connections == natExhaustConnections {
		return runner.TCPChurnReport{
			Attempted:            spec.Connections,
			Succeeded:            natExhaustPoolSize,
			Failed:               spec.Connections - natExhaustPoolSize,
			ObservedPeers:        natExhaustPoolSize,
			UniqueNATPorts:       natExhaustPoolSize,
			WrongSrcIP:           0,
			PrivateSrcIPLeaks:    0,
			ConcurrentCollisions: 0,
			MaxConcurrentActive:  natExhaustPoolSize,
		}, nil
	}

	if spec.Connections == 1 {
		if f.recoveryCalls == nil {
			f.recoveryCalls = make(map[uint16]int)
		}

		port := spec.Dst.Port()
		f.recoveryCalls[port]++

		if f.neverRecover || f.recoveryCalls[port] <= f.recoveryFailsBefore {
			return runner.TCPChurnReport{
				Attempted:            1,
				Succeeded:            0,
				Failed:               1,
				ObservedPeers:        0,
				UniqueNATPorts:       0,
				WrongSrcIP:           0,
				PrivateSrcIPLeaks:    0,
				ConcurrentCollisions: 0,
				MaxConcurrentActive:  0,
			}, nil
		}

		return runner.TCPChurnReport{
			Attempted:            1,
			Succeeded:            1,
			Failed:               0,
			ObservedPeers:        1,
			UniqueNATPorts:       1,
			WrongSrcIP:           0,
			PrivateSrcIPLeaks:    0,
			ConcurrentCollisions: 0,
			MaxConcurrentActive:  1,
		}, nil
	}

	return runner.TCPChurnReport{
		Attempted:            spec.Connections,
		Succeeded:            spec.Connections,
		Failed:               0,
		ObservedPeers:        spec.Connections,
		UniqueNATPorts:       spec.Connections,
		WrongSrcIP:           0,
		PrivateSrcIPLeaks:    0,
		ConcurrentCollisions: 0,
		MaxConcurrentActive:  spec.Concurrency,
	}, nil
}

type fakeNATExhaustGateway struct {
	runner.Gateway
	logTail     string
	logAfter    string
	logReads    int
	ovsRestarts uint64
	restartsAdd uint64
	metricReads int
	bgpStatus   runner.BGPStatus
	healthyErr  error
}

func newHealthyNATGateway() *fakeNATExhaustGateway {
	return &fakeNATExhaustGateway{
		logTail:     "2026-12-28T05:00:00Z|00001|bridge|INFO|bridge br-mwan ready\n",
		logAfter:    "2026-12-28T05:00:00Z|00001|bridge|INFO|bridge br-mwan ready\n",
		logReads:    0,
		ovsRestarts: 0,
		restartsAdd: 0,
		metricReads: 0,
		bgpStatus: runner.BGPStatus{
			Announcing:     true,
			AllEstablished: true,
			Peers:          nil,
		},
		healthyErr: nil,
	}
}

func (g *fakeNATExhaustGateway) ReadOVSLogTail(context.Context, int) (string, error) {
	g.logReads++
	if g.logReads == 1 {
		return g.logTail, nil
	}

	return g.logAfter, nil
}

func (g *fakeNATExhaustGateway) CardMetrics(context.Context) (runner.CardMetricsSample, error) {
	g.metricReads++
	restarts := g.ovsRestarts
	if g.metricReads > 1 {
		restarts += g.restartsAdd
	}

	return runner.CardMetricsSample{
		SampleSequence: uint64(g.metricReads),
		CardResources: &runner.CardResourceReport{
			OVSRestarts: restarts,
		},
	}, nil
}

func (g *fakeNATExhaustGateway) WaitHealthy(context.Context) error {
	return g.healthyErr
}

func (g *fakeNATExhaustGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	return g.bgpStatus, nil
}

func newFakeNATDeps() natExhaustionDeps {
	current := time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC)

	return natExhaustionDeps{
		now: func() time.Time { return current },
		waitPoll: func(_ context.Context, dur time.Duration) error {
			current = current.Add(dur)

			return nil
		},
		recoveryTimeout: 10 * time.Second,
		pollInterval:    2 * time.Second,
		progressEvery:   4 * time.Second,
	}
}

func TestNATPortExhaustionActionFullCycleAcrossMTUs(t *testing.T) {
	t.Parallel()

	action := newNATPortExhaustionAction(newFakeNATDeps())
	host := &fakeNATExhaustHost{recoveryFailsBefore: 2}
	gw := newHealthyNATGateway()

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1500 pass failed: %v", err)
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MTU 1600 pass failed: %v", err)
	}

	// Each pass runs: 1 exhaustion burst + 3 recovery probes + 1 verification burst = 5 calls.
	const wantSpecsPerPass = 5
	if len(host.specs) != wantSpecsPerPass*2 {
		t.Fatalf("len(host.specs) = %d, want %d", len(host.specs), wantSpecsPerPass*2)
	}

	if host.specs[0].Dst.Port() != natExhaustBaseDstPort {
		t.Fatalf("pass 1 dst port = %d, want %d", host.specs[0].Dst.Port(), natExhaustBaseDstPort)
	}

	if host.specs[wantSpecsPerPass].Dst.Port() != natExhaustBaseDstPort+1 {
		t.Fatalf(
			"pass 2 dst port = %d, want %d",
			host.specs[wantSpecsPerPass].Dst.Port(),
			natExhaustBaseDstPort+1,
		)
	}
}

func TestNATPortExhaustionActionFailsOnHealthAndRecoveryErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		setup   func(*fakeNATExhaustHost, *fakeNATExhaustGateway)
		wantErr error
	}{
		{
			name: "ovs_rcu blocked stall",
			setup: func(_ *fakeNATExhaustHost, gw *fakeNATExhaustGateway) {
				gw.logAfter = gw.logTail +
					"2026-12-28T05:00:05Z|00002|ovs_rcu|WARN|blocked 2000 ms waiting for pmd\n"
			},
			wantErr: errNATExhaustionOVSStall,
		},
		{
			name: "CQE ERR in OVS log",
			setup: func(_ *fakeNATExhaustHost, gw *fakeNATExhaustGateway) {
				gw.logAfter = gw.logTail +
					"2026-12-28T05:00:05Z|00002|dpdk|ERR|mlx5_net: CQE ERR on queue 0\n"
			},
			wantErr: errNATExhaustionOVSStall,
		},
		{
			name: "OVS restart detected",
			setup: func(_ *fakeNATExhaustHost, gw *fakeNATExhaustGateway) {
				gw.restartsAdd = 1
			},
			wantErr: errNATExhaustionOVSRestart,
		},
		{
			name: "BGP peer lost",
			setup: func(_ *fakeNATExhaustHost, gw *fakeNATExhaustGateway) {
				gw.bgpStatus.AllEstablished = false
			},
			wantErr: errNATExhaustionBGPDown,
		},
		{
			name: "recovery timeout",
			setup: func(host *fakeNATExhaustHost, _ *fakeNATExhaustGateway) {
				host.neverRecover = true
			},
			wantErr: errNATRecoveryTimeout,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				host := &fakeNATExhaustHost{recoveryFailsBefore: 0}
				gw := newHealthyNATGateway()
				tc.setup(host, gw)

				action := newNATPortExhaustionAction(newFakeNATDeps())
				err := action(t.Context(), host, gw)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("action(%s) = %v, want %v", tc.name, err, tc.wantErr)
				}
			},
		)
	}
}
