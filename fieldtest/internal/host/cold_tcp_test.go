package host

// Unit tests for RunColdTCPWithTransport verify spec validation, multi-target
// loopback payload echo completion, source-IP mismatch accounting, and TCP
// reset error classification without sleeping.
//
// Example:
//
//	TestRunColdTCPLoopback opens two loopback TCP listeners representing isp-a
//	and isp-b, runs 8 sessions of 16 KiB each, and checks zero resets and
//	complete echo delivery across both targets.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestValidateColdTCPSpec(t *testing.T) {
	t.Parallel()

	valid := runner.ColdTCPSpec{
		SendNS:       "probe",
		SrcIP:        netip.MustParseAddr("10.0.0.2"),
		Dst:          netip.MustParseAddrPort("198.51.103.2:48401"),
		BaseSrcPort:  49100,
		Sessions:     20,
		Concurrency:  4,
		DialTimeout:  time.Second,
		PayloadBytes: 4096,
		Targets: []runner.ColdTCPTarget{
			{Namespace: "isp-a", ExpectedSrcIP: netip.MustParseAddr("203.0.113.10")},
			{Namespace: "isp-b", ExpectedSrcIP: netip.MustParseAddr("198.51.101.10")},
		},
	}

	if err := ValidateColdTCPSpec(valid); err != nil {
		t.Fatalf("ValidateColdTCPSpec(valid) unexpected error: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*runner.ColdTCPSpec)
	}{
		{name: "empty send ns", mutate: func(s *runner.ColdTCPSpec) { s.SendNS = "" }},
		{
			name: "mismatched family",
			mutate: func(s *runner.ColdTCPSpec) {
				s.Dst = netip.MustParseAddrPort("[2001:db8:22::2]:48401")
			},
		},
		{
			name:   "one target only",
			mutate: func(s *runner.ColdTCPSpec) { s.Targets = s.Targets[:1] },
		},
		{
			name: "port overflow",
			mutate: func(s *runner.ColdTCPSpec) {
				s.BaseSrcPort = 65530
				s.Sessions = 10
			},
		},
		{
			name: "wrong target family",
			mutate: func(s *runner.ColdTCPSpec) {
				s.Targets[1].ExpectedSrcIP = netip.MustParseAddr("2001:db8:11::2")
			},
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				bad := valid
				bad.Targets = append([]runner.ColdTCPTarget(nil), valid.Targets...)
				tc.mutate(&bad)

				if err := ValidateColdTCPSpec(bad); !errors.Is(err, errColdTCPSpecInvalid) {
					t.Fatalf(
						"ValidateColdTCPSpec(%s) = %v, want %v",
						tc.name,
						err,
						errColdTCPSpecInvalid,
					)
				}
			},
		)
	}
}

func TestRunColdTCPLoopback(t *testing.T) {
	t.Parallel()

	listenCfg := net.ListenConfig{}

	listenerA, err := listenCfg.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target A: %v", err)
	}

	defer func() { _ = listenerA.Close() }()

	listenerB, err := listenCfg.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target B: %v", err)
	}

	defer func() { _ = listenerB.Close() }()

	addrA := listenerA.Addr().String()
	addrB := listenerB.Addr().String()
	loopbackIP := netip.MustParseAddr("127.0.0.1")

	spec := runner.ColdTCPSpec{
		SendNS:       "probe",
		SrcIP:        loopbackIP,
		Dst:          netip.MustParseAddrPort(addrA),
		BaseSrcPort:  0,
		Sessions:     8,
		Concurrency:  4,
		DialTimeout:  2 * time.Second,
		PayloadBytes: 16384,
		Targets: []runner.ColdTCPTarget{
			{Namespace: "isp-a", ExpectedSrcIP: loopbackIP},
			{Namespace: "isp-b", ExpectedSrcIP: loopbackIP},
		},
	}

	targetListeners := []ColdTCPTargetListener{
		{Target: spec.Targets[0], Listener: listenerA},
		{Target: spec.Targets[1], Listener: listenerB},
	}

	var dialCounter atomic.Int64
	dialFn := func(
		dialCtx context.Context,
		_ uint16,
		timeout time.Duration,
	) (net.Conn, error) {
		targetAddr := addrA
		if dialCounter.Add(1)%2 == 0 {
			targetAddr = addrB
		}

		dialer := net.Dialer{Timeout: timeout}

		return dialer.DialContext(dialCtx, "tcp4", targetAddr)
	}

	report, err := RunColdTCPWithTransport(
		t.Context(),
		spec,
		targetListeners,
		func(action func() error) error { return action() },
		dialFn,
		nil,
	)
	if err != nil {
		t.Fatalf("RunColdTCPWithTransport failed: %v", err)
	}

	if report.Attempted != 8 || report.Succeeded != 8 || report.Failed != 0 ||
		report.ResetErrors != 0 || report.WrongSrcIP != 0 {
		t.Fatalf("unexpected loopback report: %+v", report)
	}

	if len(report.Targets) != 2 || report.Targets[0].Completed != 4 ||
		report.Targets[1].Completed != 4 {
		t.Fatalf("unexpected per-target counts: %+v", report.Targets)
	}
}

func TestRunColdTCPCountsResetErrors(t *testing.T) {
	t.Parallel()

	listenCfg := net.ListenConfig{}

	listenerA, err := listenCfg.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target A: %v", err)
	}

	defer func() { _ = listenerA.Close() }()

	listenerB, err := listenCfg.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target B: %v", err)
	}

	defer func() { _ = listenerB.Close() }()

	loopbackIP := netip.MustParseAddr("127.0.0.1")
	spec := runner.ColdTCPSpec{
		SendNS:       "probe",
		SrcIP:        loopbackIP,
		Dst:          netip.MustParseAddrPort(listenerA.Addr().String()),
		BaseSrcPort:  0,
		Sessions:     4,
		Concurrency:  2,
		DialTimeout:  time.Second,
		PayloadBytes: 64,
		Targets: []runner.ColdTCPTarget{
			{Namespace: "isp-a", ExpectedSrcIP: loopbackIP},
			{Namespace: "isp-b", ExpectedSrcIP: loopbackIP},
		},
	}

	targetListeners := []ColdTCPTargetListener{
		{Target: spec.Targets[0], Listener: listenerA},
		{Target: spec.Targets[1], Listener: listenerB},
	}

	dialFn := func(
		_ context.Context,
		_ uint16,
		_ time.Duration,
	) (net.Conn, error) {
		return nil, syscall.ECONNRESET
	}

	report, err := RunColdTCPWithTransport(
		t.Context(),
		spec,
		targetListeners,
		func(action func() error) error { return action() },
		dialFn,
		nil,
	)
	if err != nil {
		t.Fatalf("RunColdTCPWithTransport failed: %v", err)
	}

	if report.Attempted != 4 || report.Succeeded != 0 || report.Failed != 4 ||
		report.ResetErrors != 4 {
		t.Fatalf("unexpected reset report: %+v", report)
	}
}
