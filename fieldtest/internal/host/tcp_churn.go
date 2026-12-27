package host

// Platform-independent TCP connection churn runner and peer-port tracker for
// verifying shared-IPv4 NAT port uniqueness under concurrent short-lived TCP
// connections.
//
// Example:
//
//	RunTCPChurnWithTransport opens a TCP echo listener that records every
//	accepted connection's peer (srcIP, srcPort), dials 2048 concurrent
//	connections, and reports unique NAT ports and any concurrent collisions.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	tcpChurnDefaultTimeout      = 5 * time.Second
	tcpChurnDefaultPayloadBytes = 32
	tcpChurnMinPayloadBytes     = 8
	tcpChurnEOFWaitBytes        = 1
)

var (
	errTCPChurnSpecInvalid = errors.New(
		"TCP churn spec requires namespaces, same-family IPs, and positive counts",
	)
	errTCPChurnWorkerPanic = errors.New("TCP churn worker panicked")
)

// ValidateTCPChurnSpec checks that spec has valid
// namespaces, matching address families, and
// positive connection and concurrency counts.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunTCPChurn (tcp_churn_linux.go)
//	RunTCPChurnWithTransport (tcp_churn.go)
//
// What it does:
//  1. Rejects empty namespaces, invalid IPs or
//     zero destination port, mismatched IP
//     families, or non-positive counts.
//
// Example:
//
//	A spec with SendNS "probe", RecvNS "isp-a",
//	Connections 2048, and Concurrency 32 returns
//	nil.
func ValidateTCPChurnSpec(spec runner.TCPChurnSpec) error {
	if spec.SendNS == "" || spec.RecvNS == "" {
		return errTCPChurnSpecInvalid
	}

	if !spec.SrcIP.IsValid() || !spec.Dst.IsValid() || spec.Dst.Port() == 0 ||
		!spec.ExpectedSrcIP.IsValid() {
		return errTCPChurnSpecInvalid
	}

	if spec.SrcIP.Is4() != spec.Dst.Addr().Is4() ||
		spec.SrcIP.Is4() != spec.ExpectedSrcIP.Is4() {
		return errTCPChurnSpecInvalid
	}

	if spec.Connections <= 0 || spec.Concurrency <= 0 {
		return errTCPChurnSpecInvalid
	}

	return nil
}

func emptyTCPChurnReport() runner.TCPChurnReport {
	return runner.TCPChurnReport{
		Attempted:            0,
		Succeeded:            0,
		Failed:               0,
		ObservedPeers:        0,
		UniqueNATPorts:       0,
		WrongSrcIP:           0,
		PrivateSrcIPLeaks:    0,
		ConcurrentCollisions: 0,
		MaxConcurrentActive:  0,
	}
}

type tcpPeerTracker struct {
	mu                   sync.Mutex
	expectedSrcIP        netip.Addr
	privateSrcIP         netip.Addr
	active               map[netip.AddrPort]int
	uniquePorts          map[uint16]struct{}
	observedPeers        int
	wrongSrcIP           int
	privateSrcIPLeaks    int
	concurrentCollisions int
	currentActive        int
	maxConcurrentActive  int
}

func newTCPPeerTracker(expectedSrcIP netip.Addr, privateSrcIP netip.Addr) *tcpPeerTracker {
	return &tcpPeerTracker{
		mu:                   sync.Mutex{},
		expectedSrcIP:        expectedSrcIP.Unmap(),
		privateSrcIP:         privateSrcIP.Unmap(),
		active:               make(map[netip.AddrPort]int),
		uniquePorts:          make(map[uint16]struct{}),
		observedPeers:        0,
		wrongSrcIP:           0,
		privateSrcIPLeaks:    0,
		concurrentCollisions: 0,
		currentActive:        0,
		maxConcurrentActive:  0,
	}
}

func (t *tcpPeerTracker) onAccept(peer netip.AddrPort) {
	normalized := netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())

	t.mu.Lock()
	defer t.mu.Unlock()

	t.observedPeers++

	if normalized.Addr() == t.privateSrcIP && t.privateSrcIP != t.expectedSrcIP {
		t.privateSrcIPLeaks++
	}

	if normalized.Addr() != t.expectedSrcIP {
		t.wrongSrcIP++
	} else {
		t.uniquePorts[normalized.Port()] = struct{}{}
	}

	if t.active[normalized] > 0 {
		t.concurrentCollisions++
	}

	t.active[normalized]++
	t.currentActive++

	if t.currentActive > t.maxConcurrentActive {
		t.maxConcurrentActive = t.currentActive
	}
}

func (t *tcpPeerTracker) onClose(peer netip.AddrPort) {
	normalized := netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())

	t.mu.Lock()
	defer t.mu.Unlock()

	if count := t.active[normalized]; count <= 1 {
		delete(t.active, normalized)
	} else {
		t.active[normalized] = count - 1
	}

	if t.currentActive > 0 {
		t.currentActive--
	}
}

func (t *tcpPeerTracker) report(
	attempted int,
	succeeded int,
	failed int,
) runner.TCPChurnReport {
	t.mu.Lock()
	defer t.mu.Unlock()

	return runner.TCPChurnReport{
		Attempted:            attempted,
		Succeeded:            succeeded,
		Failed:               failed,
		ObservedPeers:        t.observedPeers,
		UniqueNATPorts:       len(t.uniquePorts),
		WrongSrcIP:           t.wrongSrcIP,
		PrivateSrcIPLeaks:    t.privateSrcIPLeaks,
		ConcurrentCollisions: t.concurrentCollisions,
		MaxConcurrentActive:  t.maxConcurrentActive,
	}
}

// RunTCPChurnWithTransport runs the TCP echo
// peer-port recorder on listener and drives
// spec.Connections concurrent short-lived TCP
// connections using dialFn inside runInSendNS.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunTCPChurn (tcp_churn_linux.go)
//	TestRunTCPChurnLoopback (tcp_churn_test.go)
//
// What it does:
//  1. Validates spec and starts the TCP echo
//     listener goroutine tracking peer tuples.
//  2. Spawns spec.Concurrency workers inside
//     runInSendNS to dial, echo, verify, and
//     close spec.Connections TCP connections.
//  3. Closes the listener, waits for all server
//     handlers to exit, and returns the report.
//
// Example:
//
//	Running 64 connections across 8 workers over
//	loopback returns Succeeded=64, Failed=0, and
//	ConcurrentCollisions=0.
func RunTCPChurnWithTransport(
	ctx context.Context,
	spec runner.TCPChurnSpec,
	listener net.Listener,
	runInSendNS func(action func() error) error,
	dialFn func(ctx context.Context, timeout time.Duration) (net.Conn, error),
	logger *slog.Logger,
) (runner.TCPChurnReport, error) {
	if err := ValidateTCPChurnSpec(spec); err != nil {
		if logger != nil {
			logger.Error("invalid TCP churn spec", "err", err)
		}

		return emptyTCPChurnReport(), err
	}

	timeout := spec.DialTimeout
	if timeout <= 0 {
		timeout = tcpChurnDefaultTimeout
	}

	payloadBytes := spec.PayloadBytes
	if payloadBytes < tcpChurnMinPayloadBytes {
		payloadBytes = tcpChurnDefaultPayloadBytes
	}

	tracker := newTCPPeerTracker(spec.ExpectedSrcIP, spec.SrcIP)
	stopServer := startTCPChurnServer(listener, payloadBytes, timeout, tracker, logger)

	var nextSeq atomic.Int64
	var attempted atomic.Int64
	var succeeded atomic.Int64
	var failed atomic.Int64

	startTime := time.Now()
	workerCount := min(spec.Concurrency, spec.Connections)
	var workerWG sync.WaitGroup
	var firstWorkerErr atomic.Pointer[error]

	for range workerCount {
		workerWG.Go(func() {
			defer func() {
				if rec := recover(); rec != nil {
					if logger != nil {
						logger.Error(
							"TCP churn client worker panicked",
							"panic",
							rec,
							"err",
							errTCPChurnWorkerPanic,
						)
					}

					errCopy := errTCPChurnWorkerPanic
					firstWorkerErr.CompareAndSwap(nil, &errCopy)
				}
			}()

			runErr := runInSendNS(func() error {
				runTCPChurnWorker(
					ctx,
					int64(spec.Connections),
					payloadBytes,
					timeout,
					dialFn,
					&nextSeq,
					&attempted,
					&succeeded,
					&failed,
				)

				return nil
			})
			if runErr != nil {
				errCopy := runErr
				firstWorkerErr.CompareAndSwap(nil, &errCopy)
			}
		})
	}

	stopProgress := startTCPChurnProgress(
		logger,
		startTime,
		spec.Connections,
		&attempted,
		&succeeded,
		&failed,
	)

	workerWG.Wait()
	stopProgress()
	stopServer()

	if errPtr := firstWorkerErr.Load(); errPtr != nil {
		return emptyTCPChurnReport(), *errPtr
	}

	return tracker.report(int(attempted.Load()), int(succeeded.Load()), int(failed.Load())), nil
}

func startTCPChurnServer(
	listener net.Listener,
	payloadBytes int,
	ioTimeout time.Duration,
	tracker *tcpPeerTracker,
	logger *slog.Logger,
) func() {
	var serverWG sync.WaitGroup

	serverWG.Go(func() {
		defer func() {
			if rec := recover(); rec != nil && logger != nil {
				logger.Error(
					"TCP churn accept loop panicked",
					"panic",
					rec,
					"err",
					errTCPChurnWorkerPanic,
				)
			}
		}()

		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			accepted := conn
			serverWG.Go(func() {
				defer func() {
					if rec := recover(); rec != nil && logger != nil {
						logger.Error(
							"TCP churn connection handler panicked",
							"panic",
							rec,
							"err",
							errTCPChurnWorkerPanic,
						)
					}
				}()

				handleTCPChurnConn(accepted, payloadBytes, ioTimeout, tracker)
			})
		}
	})

	return func() {
		_ = listener.Close()
		serverWG.Wait()
	}
}

func handleTCPChurnConn(
	conn net.Conn,
	payloadBytes int,
	ioTimeout time.Duration,
	tracker *tcpPeerTracker,
) {
	defer func() { _ = conn.Close() }()

	peer, ok := tcpAddrPort(conn.RemoteAddr())
	if ok {
		tracker.onAccept(peer)
		defer tracker.onClose(peer)
	}

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))

	buf := make([]byte, payloadBytes)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}

	if _, err := conn.Write(buf); err != nil {
		return
	}

	// Wait for the client to finish reading the echo and
	// close the socket so concurrent peer tracking covers
	// the full active lifetime of each connection.
	eofBuf := make([]byte, tcpChurnEOFWaitBytes)
	_, _ = conn.Read(eofBuf)
}

func runTCPChurnWorker(
	ctx context.Context,
	totalConnections int64,
	payloadBytes int,
	timeout time.Duration,
	dialFn func(ctx context.Context, timeout time.Duration) (net.Conn, error),
	nextSeq *atomic.Int64,
	attempted *atomic.Int64,
	succeeded *atomic.Int64,
	failed *atomic.Int64,
) {
	sendBuf := make([]byte, payloadBytes)
	recvBuf := make([]byte, payloadBytes)

	for {
		if ctx.Err() != nil {
			return
		}

		seq := nextSeq.Add(1)
		if seq > totalConnections {
			return
		}

		attempted.Add(1)
		clear(sendBuf)
		binary.PutVarint(sendBuf, seq)

		if executeOneTCPChurnConn(ctx, timeout, dialFn, sendBuf, recvBuf) {
			succeeded.Add(1)
		} else {
			failed.Add(1)
		}
	}
}

func executeOneTCPChurnConn(
	ctx context.Context,
	timeout time.Duration,
	dialFn func(ctx context.Context, timeout time.Duration) (net.Conn, error),
	sendBuf []byte,
	recvBuf []byte,
) bool {
	conn, err := dialFn(ctx, timeout)
	if err != nil {
		return false
	}

	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}

	if _, err := conn.Write(sendBuf); err != nil {
		return false
	}

	if _, err := io.ReadFull(conn, recvBuf); err != nil {
		return false
	}

	return bytes.Equal(sendBuf, recvBuf)
}

func tcpAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}

	return tcpAddr.AddrPort(), true
}

func startTCPChurnProgress(
	logger *slog.Logger,
	startTime time.Time,
	target int,
	attempted *atomic.Int64,
	succeeded *atomic.Int64,
	failed *atomic.Int64,
) func() {
	if logger == nil {
		return func() {}
	}

	return startProgressTicker(
		progressLogInterval,
		func() {
			logger.Info(
				"TCP churn progress",
				"elapsed_s",
				time.Since(startTime).Round(time.Millisecond).Seconds(),
				"attempted",
				attempted.Load(),
				"succeeded",
				succeeded.Load(),
				"failed",
				failed.Load(),
				"target",
				target,
			)
		},
	)
}
