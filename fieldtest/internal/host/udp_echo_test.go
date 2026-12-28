package host

// Unit tests for two-way UDP echo burst spec validation, loopback exchange
// completion, source-port cycling, and timeout accounting.
//
// Example:
//
//	TestRunUDPEchoBurstLoopback runs 4 concurrent workers over 127.0.0.1 for
//	20 milliseconds and verifies every attempted exchange receives its exact
//	8-byte sequence echo with zero timeouts.

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestValidateUDPEchoBurstSpec(t *testing.T) {
	t.Parallel()

	valid := runner.UDPEchoBurstSpec{
		SendNS:       "probe",
		RecvNS:       "isp",
		SrcIP:        netip.MustParseAddr("10.0.0.2"),
		Dst:          netip.MustParseAddrPort("198.51.100.2:48300"),
		BaseSrcPort:  10000,
		MaxSrcPort:   64999,
		Duration:     15 * time.Second,
		Concurrency:  64,
		ReplyTimeout: 2 * time.Second,
	}

	if err := ValidateUDPEchoBurstSpec(valid); err != nil {
		t.Fatalf("ValidateUDPEchoBurstSpec(valid) unexpected error: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*runner.UDPEchoBurstSpec)
	}{
		{name: "empty send ns", mutate: func(s *runner.UDPEchoBurstSpec) { s.SendNS = "" }},
		{name: "empty recv ns", mutate: func(s *runner.UDPEchoBurstSpec) { s.RecvNS = "" }},
		{
			name: "empty extra recv ns",
			mutate: func(s *runner.UDPEchoBurstSpec) {
				s.ExtraRecvNS = []string{"isp-b", ""}
			},
		},
		{
			name: "zero dst port",
			mutate: func(s *runner.UDPEchoBurstSpec) {
				s.Dst = netip.MustParseAddrPort("198.51.100.2:0")
			},
		},
		{
			name: "family mismatch",
			mutate: func(s *runner.UDPEchoBurstSpec) {
				s.SrcIP = netip.MustParseAddr("fd00:10::2")
			},
		},
		{name: "zero base port", mutate: func(s *runner.UDPEchoBurstSpec) { s.BaseSrcPort = 0 }},
		{
			name: "max port below base",
			mutate: func(s *runner.UDPEchoBurstSpec) {
				s.BaseSrcPort = 20000
				s.MaxSrcPort = 19999
			},
		},
		{
			name: "port range smaller than concurrency",
			mutate: func(s *runner.UDPEchoBurstSpec) {
				s.BaseSrcPort = 20000
				s.MaxSrcPort = 20009
				s.Concurrency = 16
			},
		},
		{name: "zero duration", mutate: func(s *runner.UDPEchoBurstSpec) { s.Duration = 0 }},
		{name: "zero concurrency", mutate: func(s *runner.UDPEchoBurstSpec) { s.Concurrency = 0 }},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				bad := valid
				tc.mutate(&bad)

				if err := ValidateUDPEchoBurstSpec(bad); err == nil {
					t.Fatalf("ValidateUDPEchoBurstSpec(%s) = nil, want error", tc.name)
				}
			},
		)
	}
}

func TestRunUDPEchoBurstLoopback(t *testing.T) {
	t.Parallel()

	var listenCfg net.ListenConfig
	serverConn, err := listenCfg.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback UDP failed: %v", err)
	}

	udpAddr, ok := serverConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("server addr %v is not UDPAddr", serverConn.LocalAddr())
	}

	spec := runner.UDPEchoBurstSpec{
		SendNS:       "probe",
		RecvNS:       "isp",
		SrcIP:        netip.MustParseAddr("127.0.0.1"),
		Dst:          udpAddr.AddrPort(),
		BaseSrcPort:  30000,
		MaxSrcPort:   39999,
		Duration:     20 * time.Millisecond,
		Concurrency:  4,
		ReplyTimeout: 2 * time.Second,
	}

	openClientFn := func(ctx context.Context, _ uint16) (net.PacketConn, error) {
		return listenCfg.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	}

	report, err := RunUDPEchoBurstWithTransports(
		t.Context(),
		spec,
		[]net.PacketConn{serverConn},
		func(action func() error) error { return action() },
		openClientFn,
		udpAddr,
		nil,
	)
	if err != nil {
		t.Fatalf("RunUDPEchoBurstWithTransport failed: %v", err)
	}

	if report.Attempted == 0 || report.Replied != report.Attempted || report.TimedOut != 0 {
		t.Fatalf("report = %+v, want Attempted > 0, Replied == Attempted, TimedOut == 0", report)
	}

	if report.RepliesPerSec <= 0 {
		t.Fatalf("RepliesPerSec = %f, want > 0", report.RepliesPerSec)
	}
}

type timeoutPacketConn struct {
	readErr error
}

func (c *timeoutPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, c.readErr
}

func (c *timeoutPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	return len(b), nil
}

func (c *timeoutPacketConn) Close() error { return nil }

func (c *timeoutPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10000}
}

func (c *timeoutPacketConn) SetDeadline(time.Time) error { return nil }

func (c *timeoutPacketConn) SetReadDeadline(time.Time) error { return nil }

func (c *timeoutPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestRunUDPEchoBurstCountsTimeouts(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	serverConn := &timeoutPacketConn{readErr: net.ErrClosed}
	dstAddrPort := netip.MustParseAddrPort("127.0.0.1:48300")
	dstAddr := net.UDPAddrFromAddrPort(dstAddrPort)

	spec := runner.UDPEchoBurstSpec{
		SendNS:       "probe",
		RecvNS:       "isp",
		SrcIP:        netip.MustParseAddr("127.0.0.1"),
		Dst:          dstAddrPort,
		BaseSrcPort:  10000,
		MaxSrcPort:   10099,
		Duration:     5 * time.Second,
		Concurrency:  1,
		ReplyTimeout: time.Second,
	}

	openClientFn := func(_ context.Context, _ uint16) (net.PacketConn, error) {
		cancel()

		return &timeoutPacketConn{readErr: os.ErrDeadlineExceeded}, nil
	}

	report, err := RunUDPEchoBurstWithTransports(
		ctx,
		spec,
		[]net.PacketConn{serverConn},
		func(action func() error) error { return action() },
		openClientFn,
		dstAddr,
		nil,
	)
	if err != nil {
		t.Fatalf("RunUDPEchoBurstWithTransport failed: %v", err)
	}

	if report.Attempted != 1 || report.Replied != 0 || report.TimedOut != 1 {
		t.Fatalf("report = %+v, want Attempted=1 Replied=0 TimedOut=1", report)
	}
}

func TestRunUDPEchoBurstWithMultipleResponders(t *testing.T) {
	t.Parallel()

	var listenCfg net.ListenConfig
	serverA, err := listenCfg.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback UDP A failed: %v", err)
	}

	serverB, err := listenCfg.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		_ = serverA.Close()
		t.Fatalf("listen loopback UDP B failed: %v", err)
	}

	udpAddrA, ok := serverA.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("serverA addr %v is not UDPAddr", serverA.LocalAddr())
	}

	spec := runner.UDPEchoBurstSpec{
		SendNS:       "probe",
		RecvNS:       "isp-a",
		ExtraRecvNS:  []string{"isp-b"},
		SrcIP:        netip.MustParseAddr("127.0.0.1"),
		Dst:          udpAddrA.AddrPort(),
		BaseSrcPort:  30000,
		MaxSrcPort:   39999,
		Duration:     20 * time.Millisecond,
		Concurrency:  4,
		ReplyTimeout: 2 * time.Second,
	}

	openClientFn := func(ctx context.Context, _ uint16) (net.PacketConn, error) {
		return listenCfg.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	}

	report, err := RunUDPEchoBurstWithTransports(
		t.Context(),
		spec,
		[]net.PacketConn{serverA, serverB},
		func(action func() error) error { return action() },
		openClientFn,
		udpAddrA,
		nil,
	)
	if err != nil {
		t.Fatalf("RunUDPEchoBurstWithTransports failed: %v", err)
	}

	if report.Attempted == 0 || report.Replied != report.Attempted || report.TimedOut != 0 {
		t.Fatalf("report = %+v, want Attempted > 0, Replied == Attempted, TimedOut == 0", report)
	}
}
