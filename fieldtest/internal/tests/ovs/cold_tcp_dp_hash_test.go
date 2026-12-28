package ovs

// Unit tests for cold-tcp-dp-hash-vs-sym-l4 verify report validation, datapath
// hash(sym_l4) vs hash(l4) inspection, flush-before-cold-session orchestration,
// and failure propagation without sleeping.
//
// Example:
//
//	TestColdTCPDPHashActionRejectsAsymmetricL4Hash injects a dpctl/dump-flows
//	snapshot with actions:hash(l4(0)) and verifies the action fails with
//	errColdTCPAsymmetricL4Hash.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestValidateColdTCPReport(t *testing.T) {
	t.Parallel()

	good := runner.ColdTCPReport{
		Attempted:   20,
		Succeeded:   20,
		Failed:      0,
		ResetErrors: 0,
		WrongSrcIP:  0,
		Targets: []runner.ColdTCPTargetReport{
			{Namespace: ispANamespace, Accepted: 13, Completed: 13, WrongSrcIP: 0},
			{Namespace: ispBNamespace, Accepted: 7, Completed: 7, WrongSrcIP: 0},
		},
	}

	if err := ValidateColdTCPReport("batch-v6", good, 20, true); err != nil {
		t.Fatalf("ValidateColdTCPReport(good) unexpected error: %v", err)
	}

	cases := []struct {
		name               string
		requireBothTargets bool
		mutate             func(*runner.ColdTCPReport)
		wantErr            error
	}{
		{
			name:               "split-ISP reset",
			requireBothTargets: true,
			mutate: func(r *runner.ColdTCPReport) {
				r.ResetErrors = 1
				r.Failed = 1
				r.Succeeded = 19
			},
			wantErr: errColdTCPReset,
		},
		{
			name:               "incomplete sessions",
			requireBothTargets: true,
			mutate: func(r *runner.ColdTCPReport) {
				r.Failed = 1
				r.Succeeded = 19
			},
			wantErr: errColdTCPIncomplete,
		},
		{
			name:               "wrong source IP",
			requireBothTargets: true,
			mutate:             func(r *runner.ColdTCPReport) { r.WrongSrcIP = 1 },
			wantErr:            errColdTCPWrongSrcIP,
		},
		{
			name:               "target accepted not completed",
			requireBothTargets: true,
			mutate:             func(r *runner.ColdTCPReport) { r.Targets[0].Accepted = 14 },
			wantErr:            errColdTCPTargetMismatch,
		},
		{
			name:               "single ISP only in batch",
			requireBothTargets: true,
			mutate: func(r *runner.ColdTCPReport) {
				r.Targets[0].Accepted = 20
				r.Targets[0].Completed = 20
				r.Targets[1].Accepted = 0
				r.Targets[1].Completed = 0
			},
			wantErr: errColdTCPSingleISPOnly,
		},
		{
			name:               "missing isp-b target",
			requireBothTargets: false,
			mutate:             func(r *runner.ColdTCPReport) { r.Targets = r.Targets[:1] },
			wantErr:            errColdTCPTargetMissing,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				bad := good
				bad.Targets = slices.Clone(good.Targets)
				tc.mutate(&bad)

				err := ValidateColdTCPReport("batch-v6", bad, 20, tc.requireBothTargets)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateColdTCPReport(%s) = %v, want %v", tc.name, err, tc.wantErr)
				}
			},
		)
	}
}

func TestValidateColdTCPDatapathFlows(t *testing.T) {
	t.Parallel()

	goodDump := "ufid:1, recirc_id(0),in_port(p1),eth_type(0x86dd),ipv6(proto=6), " +
		"packets:40, bytes:54000, used:0.1s, offloaded:yes, dp:doca, " +
		"actions:hash(sym_l4(0)),recirc(0x4)\n"

	if err := ValidateColdTCPDatapathFlows(goodDump); err != nil {
		t.Fatalf("ValidateColdTCPDatapathFlows(good) unexpected error: %v", err)
	}

	asymDump := "ufid:1, recirc_id(0),in_port(p1),eth_type(0x86dd),ipv6(proto=6), " +
		"packets:40, bytes:54000, used:0.1s, offloaded:yes, dp:doca, " +
		"actions:hash(l4(0)),recirc(0x4)\n"

	if err := ValidateColdTCPDatapathFlows(asymDump); !errors.Is(err, errColdTCPAsymmetricL4Hash) {
		t.Fatalf(
			"ValidateColdTCPDatapathFlows(asym) = %v, want %v",
			err,
			errColdTCPAsymmetricL4Hash,
		)
	}

	if err := ValidateColdTCPDatapathFlows("ufid:2, in_port(p1), actions:output(p0)\n"); !errors.Is(
		err,
		errColdTCPMissingSymL4Hash,
	) {
		t.Fatalf(
			"ValidateColdTCPDatapathFlows(missing) = %v, want %v",
			err,
			errColdTCPMissingSymL4Hash,
		)
	}

	swOnlyDump := "ufid:3, recirc_id(0),in_port(p1),eth_type(0x86dd),ipv6(proto=6), " +
		"packets:5, bytes:500, used:0.1s, dp:ovs, actions:hash(sym_l4(0)),recirc(0x4)\n"

	if err := ValidateColdTCPDatapathFlows(swOnlyDump); !errors.Is(err, errColdTCPSymL4NotOffload) {
		t.Fatalf("ValidateColdTCPDatapathFlows(sw) = %v, want %v", err, errColdTCPSymL4NotOffload)
	}
}

type fakeColdTCPHost struct {
	runner.Host
	specs          []runner.ColdTCPSpec
	resetOnCall    int
	failErrOnCall  int
	injectedErr    error
	expectedEvents *[]string
}

func (h *fakeColdTCPHost) RunColdTCP(
	_ context.Context,
	spec runner.ColdTCPSpec,
) (runner.ColdTCPReport, error) {
	h.specs = append(h.specs, spec)
	callNum := len(h.specs)

	if h.expectedEvents != nil {
		label := "tcp-v4"
		if spec.SrcIP.Is6() {
			label = "tcp-v6"
		}

		*h.expectedEvents = append(*h.expectedEvents, label)
	}

	if h.failErrOnCall == callNum {
		return runner.ColdTCPReport{}, h.injectedErr
	}

	if h.resetOnCall == callNum {
		return runner.ColdTCPReport{
			Attempted:   spec.Sessions,
			Succeeded:   spec.Sessions - 1,
			Failed:      1,
			ResetErrors: 1,
			WrongSrcIP:  0,
			Targets: []runner.ColdTCPTargetReport{
				{Namespace: ispANamespace, Accepted: spec.Sessions, Completed: spec.Sessions - 1},
				{Namespace: ispBNamespace, Accepted: 0, Completed: 0},
			},
		}, nil
	}

	ispACount := spec.Sessions
	ispBCount := 0
	if spec.Sessions > 1 {
		ispACount = (spec.Sessions * 2) / 3
		ispBCount = spec.Sessions - ispACount
	}

	return runner.ColdTCPReport{
		Attempted:   spec.Sessions,
		Succeeded:   spec.Sessions,
		Failed:      0,
		ResetErrors: 0,
		WrongSrcIP:  0,
		Targets: []runner.ColdTCPTargetReport{
			{Namespace: ispANamespace, Accepted: ispACount, Completed: ispACount},
			{Namespace: ispBNamespace, Accepted: ispBCount, Completed: ispBCount},
		},
	}, nil
}

type fakeColdTCPGateway struct {
	runner.Gateway
	flushCalls     int
	dumpCalls      int
	dpFlowsOutput  string
	flushErr       error
	expectedEvents *[]string
}

func (g *fakeColdTCPGateway) FlushDatapathFlows(context.Context) error {
	g.flushCalls++
	if g.expectedEvents != nil {
		*g.expectedEvents = append(*g.expectedEvents, "flush")
	}

	return g.flushErr
}

func (g *fakeColdTCPGateway) DumpDatapathFlows(context.Context) (string, error) {
	g.dumpCalls++
	if g.expectedEvents != nil {
		*g.expectedEvents = append(*g.expectedEvents, "dump")
	}

	return g.dpFlowsOutput, nil
}

func TestColdTCPDPHashActionFlushesRunsAndVerifiesSymL4(t *testing.T) {
	t.Parallel()

	var events []string
	host := &fakeColdTCPHost{expectedEvents: &events}
	gw := &fakeColdTCPGateway{
		dpFlowsOutput:  "ufid:1, in_port(p1), offloaded:yes, dp:doca, actions:hash(sym_l4(0)),recirc(0x4)\n",
		expectedEvents: &events,
	}

	if err := newColdTCPDPHashAction()(t.Context(), host, gw); err != nil {
		t.Fatalf("newColdTCPDPHashAction() unexpected error: %v", err)
	}

	wantFlushes := coldTCPFlushRounds + 1
	if gw.flushCalls != wantFlushes || gw.dumpCalls != 1 {
		t.Fatalf("flushes=%d dumps=%d, want %d/1", gw.flushCalls, gw.dumpCalls, wantFlushes)
	}

	wantSpecs := (coldTCPFlushRounds * 2) + 2
	if len(host.specs) != wantSpecs {
		t.Fatalf("len(host.specs) = %d, want %d", len(host.specs), wantSpecs)
	}

	if events[0] != "flush" || events[1] != "tcp-v6" || events[2] != "tcp-v4" ||
		events[len(events)-1] != "dump" {
		t.Fatalf("unexpected event order: %v", events)
	}
}

func TestColdTCPDPHashActionRejectsAsymmetricL4Hash(t *testing.T) {
	t.Parallel()

	host := &fakeColdTCPHost{}
	gw := &fakeColdTCPGateway{
		dpFlowsOutput: "ufid:1, in_port(p1), offloaded:yes, dp:doca, actions:hash(l4(0)),recirc(0x4)\n",
	}

	err := newColdTCPDPHashAction()(t.Context(), host, gw)
	if !errors.Is(err, errColdTCPAsymmetricL4Hash) {
		t.Fatalf("action error = %v, want %v", err, errColdTCPAsymmetricL4Hash)
	}
}

func TestColdTCPDPHashActionFailsOnSplitISPReset(t *testing.T) {
	t.Parallel()

	host := &fakeColdTCPHost{resetOnCall: 3}
	gw := &fakeColdTCPGateway{
		dpFlowsOutput: "ufid:1, in_port(p1), offloaded:yes, dp:doca, actions:hash(sym_l4(0)),recirc(0x4)\n",
	}

	err := newColdTCPDPHashAction()(t.Context(), host, gw)
	if !errors.Is(err, errColdTCPReset) {
		t.Fatalf("action error = %v, want %v", err, errColdTCPReset)
	}
}
