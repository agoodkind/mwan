package host_test

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestOpenActiveTCPWithTransportEchoAndClose(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() unexpected error: %v", err)
	}

	dst := netip.MustParseAddrPort(listener.Addr().String())
	spec := runner.ActiveTCPSpec{
		SendNS:      "probe",
		RecvNS:      "isp",
		SrcIP:       netip.MustParseAddr("127.0.0.1"),
		Dst:         dst,
		ListenAddr:  netip.AddrPort{},
		BaseSrcPort: 0,
		Connections: 4,
		DialTimeout: 2 * time.Second,
		IOTimeout:   2 * time.Second,
	}

	dialFn := func(ctx context.Context, _ uint16, timeout time.Duration) (net.Conn, error) {
		dialer := net.Dialer{Timeout: timeout}

		return dialer.DialContext(ctx, "tcp4", dst.String())
	}
	runDirect := func(action func() error) error { return action() }

	pool, err := host.OpenActiveTCPWithTransport(
		t.Context(),
		spec,
		listener,
		runDirect,
		dialFn,
		slog.New(slog.DiscardHandler),
	)
	if err != nil {
		t.Fatalf("OpenActiveTCPWithTransport() unexpected error: %v", err)
	}

	defer func() { _ = pool.Close() }()

	rep, err := pool.ProbeEcho(t.Context())
	if err != nil {
		t.Fatalf("ProbeEcho() unexpected error: %v", err)
	}

	if rep.Total != 4 || rep.Succeeded != 4 || rep.Failed != 0 {
		t.Fatalf("ProbeEcho() = %+v, want Total=4 Succeeded=4 Failed=0", rep)
	}

	if err := pool.Close(); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}
}
