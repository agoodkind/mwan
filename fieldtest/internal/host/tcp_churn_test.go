package host

// Unit tests for TCP connection churn spec validation, peer-port collision and
// private-IP leak tracking, and loopback concurrent TCP echo execution.
//
// Example:
//
//	TestRunTCPChurnLoopback runs 64 short-lived TCP connections across 8
//	workers on 127.0.0.1 and checks zero failures and zero collisions.

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestValidateTCPChurnSpec(t *testing.T) {
	t.Parallel()

	valid := runner.TCPChurnSpec{
		SendNS:        "probe",
		RecvNS:        "isp-a",
		SrcIP:         netip.MustParseAddr("10.0.0.2"),
		Dst:           netip.MustParseAddrPort("198.51.103.2:48100"),
		ExpectedSrcIP: netip.MustParseAddr("203.0.113.10"),
		Connections:   2048,
		Concurrency:   32,
		DialTimeout:   5 * time.Second,
		PayloadBytes:  32,
	}

	if err := ValidateTCPChurnSpec(valid); err != nil {
		t.Fatalf("ValidateTCPChurnSpec(valid) unexpected error: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*runner.TCPChurnSpec)
	}{
		{name: "empty send ns", mutate: func(s *runner.TCPChurnSpec) { s.SendNS = "" }},
		{name: "empty recv ns", mutate: func(s *runner.TCPChurnSpec) { s.RecvNS = "" }},
		{
			name: "zero dst port",
			mutate: func(s *runner.TCPChurnSpec) {
				s.Dst = netip.MustParseAddrPort("198.51.103.2:0")
			},
		},
		{
			name: "family mismatch",
			mutate: func(s *runner.TCPChurnSpec) {
				s.ExpectedSrcIP = netip.MustParseAddr("2001:db8:10::1")
			},
		},
		{name: "zero connections", mutate: func(s *runner.TCPChurnSpec) { s.Connections = 0 }},
		{name: "zero concurrency", mutate: func(s *runner.TCPChurnSpec) { s.Concurrency = 0 }},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				bad := valid
				tc.mutate(&bad)

				if err := ValidateTCPChurnSpec(bad); err == nil {
					t.Fatalf("ValidateTCPChurnSpec(%s) = nil, want error", tc.name)
				}
			},
		)
	}
}

func TestTCPPeerTrackerDetectsLeaksAndCollisions(t *testing.T) {
	t.Parallel()

	tracker := newTCPPeerTracker(
		netip.MustParseAddr("203.0.113.10"),
		netip.MustParseAddr("10.0.0.2"),
	)

	peer1 := netip.MustParseAddrPort("203.0.113.10:40001")
	peer2 := netip.MustParseAddrPort("203.0.113.10:40002")
	leak := netip.MustParseAddrPort("10.0.0.2:50001")

	tracker.onAccept(peer1)
	tracker.onAccept(peer2)
	// Simulate two concurrent active connections sharing peer1's NAT tuple.
	tracker.onAccept(peer1)
	tracker.onAccept(leak)

	tracker.onClose(peer1)
	tracker.onClose(peer2)
	tracker.onClose(peer1)
	tracker.onClose(leak)

	rep := tracker.report(4, 4, 0)
	if rep.ObservedPeers != 4 {
		t.Fatalf("ObservedPeers = %d, want 4", rep.ObservedPeers)
	}

	if rep.UniqueNATPorts != 2 {
		t.Fatalf("UniqueNATPorts = %d, want 2", rep.UniqueNATPorts)
	}

	if rep.WrongSrcIP != 1 {
		t.Fatalf("WrongSrcIP = %d, want 1", rep.WrongSrcIP)
	}

	if rep.PrivateSrcIPLeaks != 1 {
		t.Fatalf("PrivateSrcIPLeaks = %d, want 1", rep.PrivateSrcIPLeaks)
	}

	if rep.ConcurrentCollisions != 1 {
		t.Fatalf("ConcurrentCollisions = %d, want 1", rep.ConcurrentCollisions)
	}

	if rep.MaxConcurrentActive != 4 {
		t.Fatalf("MaxConcurrentActive = %d, want 4", rep.MaxConcurrentActive)
	}
}

func TestRunTCPChurnLoopback(t *testing.T) {
	t.Parallel()

	var listenCfg net.ListenConfig
	listener, err := listenCfg.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback failed: %v", err)
	}

	dstAddr, ok := tcpAddrPort(listener.Addr())
	if !ok {
		t.Fatalf("listener addr %v is not TCPAddr", listener.Addr())
	}

	spec := runner.TCPChurnSpec{
		SendNS:        "probe",
		RecvNS:        "isp-a",
		SrcIP:         netip.MustParseAddr("127.0.0.1"),
		Dst:           dstAddr,
		ExpectedSrcIP: netip.MustParseAddr("127.0.0.1"),
		Connections:   64,
		Concurrency:   8,
		DialTimeout:   2 * time.Second,
		PayloadBytes:  32,
	}

	dialFn := func(ctx context.Context, timeout time.Duration) (net.Conn, error) {
		dialer := net.Dialer{Timeout: timeout}

		return dialer.DialContext(ctx, "tcp4", dstAddr.String())
	}

	report, err := RunTCPChurnWithTransport(
		t.Context(),
		spec,
		listener,
		func(action func() error) error { return action() },
		dialFn,
		nil,
	)
	if err != nil {
		t.Fatalf("RunTCPChurnWithTransport failed: %v", err)
	}

	if report.Attempted != 64 || report.Succeeded != 64 || report.Failed != 0 {
		t.Fatalf("report counts = %+v, want 64/64/0", report)
	}

	if report.ObservedPeers != 64 || report.WrongSrcIP != 0 ||
		report.PrivateSrcIPLeaks != 0 || report.ConcurrentCollisions != 0 {
		t.Fatalf("report peer verification = %+v, want 64 observed and zero errors", report)
	}

	if report.UniqueNATPorts < 8 {
		t.Fatalf("UniqueNATPorts = %d, want >= 8", report.UniqueNATPorts)
	}
}
