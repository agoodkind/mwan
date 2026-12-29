package host

// Platform-independent long-lived TCP echo pool used by hardware tests that
// keep established TCP connections open across gateway events such as DHCPv4
// lease rotation (MWAN-748) or multi-ISP failback cohorts (MWAN-791).
//
// Example:
//
//	OpenActiveTCPWithTransport dials 8 TCP connections, records each server-side
//	observed source IP, and lets callers run ProbeEcho before and after a lease
//	rotation or failover event.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	activeTCPEchoPayload = "mwan-active-tcp-echo-probe\n"
	activeTCPMaxPort     = 65535
)

var (
	errActiveTCPInvalidSpec = errors.New("invalid active TCP spec")
	errActiveTCPClosed      = errors.New("active TCP pool is closed")
)

// ValidateActiveTCPSpec checks that spec has
// valid namespaces, addresses, port range,
// connection count, and timeouts.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	OpenActiveTCP (active_tcp_linux.go)
//	OpenActiveTCPWithTransport (active_tcp.go)
//
// Example:
//
//	A spec with 8 connections from 10.0.0.2 to
//	198.51.100.2:48500 returns nil.
func ValidateActiveTCPSpec(spec runner.ActiveTCPSpec) error {
	if spec.SendNS == "" || spec.RecvNS == "" {
		slog.Error("active TCP spec missing namespace", "err", errActiveTCPInvalidSpec)

		return fmt.Errorf("%w: send and receive namespaces are required", errActiveTCPInvalidSpec)
	}

	if !spec.SrcIP.IsValid() || !spec.Dst.IsValid() {
		slog.Error("active TCP spec missing valid address", "err", errActiveTCPInvalidSpec)

		return fmt.Errorf("%w: valid SrcIP and Dst are required", errActiveTCPInvalidSpec)
	}

	if spec.Connections <= 0 {
		slog.Error("active TCP spec connections non-positive", "err", errActiveTCPInvalidSpec)

		return fmt.Errorf("%w: connections must be positive", errActiveTCPInvalidSpec)
	}

	if spec.BaseSrcPort > 0 && int(spec.BaseSrcPort)+spec.Connections-1 > activeTCPMaxPort {
		slog.Error("active TCP spec source port range overflow", "err", errActiveTCPInvalidSpec)

		return fmt.Errorf("%w: source port range exceeds 65535", errActiveTCPInvalidSpec)
	}

	if spec.DialTimeout <= 0 || spec.IOTimeout <= 0 {
		slog.Error("active TCP spec timeouts non-positive", "err", errActiveTCPInvalidSpec)

		return fmt.Errorf("%w: dial and IO timeouts must be positive", errActiveTCPInvalidSpec)
	}

	return nil
}

type activeTCPPool struct {
	mu          sync.Mutex
	closed      bool
	listener    net.Listener
	conns       []net.Conn
	serverConns []net.Conn
	peerIPs     []netip.Addr
	ioTimeout   time.Duration
	acceptWG    sync.WaitGroup
	logger      *slog.Logger
}

// OpenActiveTCPWithTransport opens spec.Connections
// long-lived TCP connections against listener using
// dialFn and keeps them open for repeated ProbeEcho
// calls until Close runs.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	OpenActiveTCP (active_tcp_linux.go)
//
// Example:
//
//	Opening 4 connections returns a handle that
//	reports Total=4 and Succeeded=4 on ProbeEcho.
func OpenActiveTCPWithTransport(
	ctx context.Context,
	spec runner.ActiveTCPSpec,
	listener net.Listener,
	runInSendNS func(func() error) error,
	dialFn func(ctx context.Context, srcPort uint16, timeout time.Duration) (net.Conn, error),
	logger *slog.Logger,
) (*runner.ActiveTCPHandle, error) {
	if err := ValidateActiveTCPSpec(spec); err != nil {
		return nil, err
	}

	pool := &activeTCPPool{
		mu:          sync.Mutex{},
		closed:      false,
		listener:    listener,
		conns:       make([]net.Conn, 0, spec.Connections),
		serverConns: make([]net.Conn, 0, spec.Connections),
		peerIPs:     make([]netip.Addr, 0, spec.Connections),
		ioTimeout:   spec.IOTimeout,
		acceptWG:    sync.WaitGroup{},
		logger:      logger,
	}

	pool.acceptWG.Go(func() {
		pool.serveEchoListener()
	})

	for idx := range spec.Connections {
		var srcPort uint16
		if spec.BaseSrcPort > 0 {
			srcPort = spec.BaseSrcPort + uint16(idx)
		}

		var conn net.Conn
		err := runInSendNS(func() error {
			var dialErr error
			conn, dialErr = dialFn(ctx, srcPort, spec.DialTimeout)

			return dialErr
		})
		if err != nil {
			_ = pool.Close()
			logger.Error("dial active TCP connection failed", "index", idx, "err", err)

			return nil, fmt.Errorf("dial active TCP connection %d: %w", idx, err)
		}

		pool.conns = append(pool.conns, conn)
	}

	return &runner.ActiveTCPHandle{
		ProbeEcho: pool.ProbeEcho,
		Close:     pool.Close,
	}, nil
}

func (p *activeTCPPool) ProbeEcho(ctx context.Context) (runner.ActiveTCPReport, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()

		return runner.ActiveTCPReport{
			Total:          0,
			Succeeded:      0,
			Failed:         0,
			ObservedSrcIPs: nil,
		}, errActiveTCPClosed
	}

	conns := append([]net.Conn(nil), p.conns...)
	timeout := p.ioTimeout
	p.mu.Unlock()

	report := runner.ActiveTCPReport{
		Total:          len(conns),
		Succeeded:      0,
		Failed:         0,
		ObservedSrcIPs: nil,
	}

	payload := []byte(activeTCPEchoPayload)
	reply := make([]byte, len(payload))

	for _, conn := range conns {
		if err := ctx.Err(); err != nil {
			p.logger.Error("active TCP echo probe canceled", "err", err)

			return report, fmt.Errorf("active TCP echo probe canceled: %w", err)
		}

		if probeOneTCPConn(conn, payload, reply, timeout) {
			report.Succeeded++
		} else {
			report.Failed++
		}
	}

	p.mu.Lock()
	report.ObservedSrcIPs = append([]netip.Addr(nil), p.peerIPs...)
	p.mu.Unlock()

	return report, nil
}

func (p *activeTCPPool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()

		return nil
	}

	p.closed = true
	conns := p.conns
	p.conns = nil
	serverConns := p.serverConns
	p.serverConns = nil
	p.mu.Unlock()

	_ = p.listener.Close()

	for _, conn := range conns {
		_ = conn.Close()
	}

	for _, conn := range serverConns {
		_ = conn.Close()
	}

	p.acceptWG.Wait()

	return nil
}

func (p *activeTCPPool) serveEchoListener() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}

		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = conn.Close()

			return
		}

		p.serverConns = append(p.serverConns, conn)

		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			if addr, okAddr := netip.AddrFromSlice(tcpAddr.IP); okAddr {
				p.peerIPs = append(p.peerIPs, addr.Unmap())
			}
		}

		p.mu.Unlock()

		p.acceptWG.Go(func() {
			defer func() { _ = conn.Close() }()

			_, _ = io.Copy(conn, conn)
		})
	}
}

func probeOneTCPConn(
	conn net.Conn,
	payload []byte,
	reply []byte,
	timeout time.Duration,
) bool {
	deadline := time.Now().Add(timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return false
	}

	if _, err := conn.Write(payload); err != nil {
		return false
	}

	if _, err := io.ReadFull(conn, reply); err != nil {
		return false
	}

	return bytes.Equal(reply, payload)
}
