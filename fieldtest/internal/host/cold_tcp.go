package host

// Platform-independent multi-ISP cold TCP session runner that binds echo
// listeners across candidate ISP targets, dials cold TCP sessions from one
// source namespace, echoes multi-segment payloads to verify both SYN and
// subsequent segments stay on the same ISP bucket, and counts TCP resets and
// translated source-IP mismatches.
//
// Example:
//
//	RunColdTCPWithTransport listens on 2001:db8:22::2:48400 in both isp-a and
//	isp-b, dials 20 TCP sessions from fd00:10::2, echoes 64 KiB per session,
//	and reports accepted/completed counts per ISP and any ECONNRESET failures.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	coldTCPDefaultTimeout      = 5 * time.Second
	coldTCPDefaultPayloadBytes = 65536
	coldTCPMinPayloadBytes     = 8
	coldTCPMinTargets          = 2
	coldTCPMaxPort             = 65535
	coldTCPEOFWaitBytes        = 1
	coldTCPByteMask            = 0xff
)

var (
	errColdTCPSpecInvalid = errors.New(
		"cold TCP spec requires SendNS, valid same-family IPs, positive counts, and >= 2 targets",
	)
	errColdTCPWorkerPanic     = errors.New("cold TCP worker panicked")
	errColdTCPListenerCount   = errors.New("cold TCP target listener count does not match spec")
	errColdTCPPayloadMismatch = errors.New("cold TCP echoed payload did not match sent bytes")
)

// ColdTCPTargetListener pairs one candidate ISP
// target with its active TCP listener.
type ColdTCPTargetListener struct {
	Target   runner.ColdTCPTarget
	Listener net.Listener
}

// ValidateColdTCPSpec checks that spec defines a
// valid source namespace, matching IP families
// across source, destination, and all targets,
// valid port bounds, and positive counts.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunColdTCP (cold_tcp_linux.go)
//	RunColdTCPWithTransport (cold_tcp.go)
//
// Example:
//
//	A spec with SendNS "probe", 20 sessions,
//	concurrency 4, and targets isp-a and isp-b
//	returns nil.
func ValidateColdTCPSpec(spec runner.ColdTCPSpec) error {
	if spec.SendNS == "" || !spec.SrcIP.IsValid() || !spec.Dst.IsValid() || spec.Dst.Port() == 0 {
		return errColdTCPSpecInvalid
	}

	if spec.SrcIP.Is4() != spec.Dst.Addr().Is4() {
		return errColdTCPSpecInvalid
	}

	if spec.Sessions <= 0 || spec.Concurrency <= 0 || len(spec.Targets) < coldTCPMinTargets {
		return errColdTCPSpecInvalid
	}

	if spec.BaseSrcPort > 0 && int(spec.BaseSrcPort)+spec.Sessions-1 > coldTCPMaxPort {
		return errColdTCPSpecInvalid
	}

	expectedIs4 := spec.SrcIP.Is4()
	if spec.ListenAddr.IsValid() {
		if spec.ListenAddr.Port() == 0 {
			return errColdTCPSpecInvalid
		}

		expectedIs4 = spec.ListenAddr.Addr().Is4()
	}

	for _, target := range spec.Targets {
		if target.Namespace == "" || !target.ExpectedSrcIP.IsValid() ||
			target.ExpectedSrcIP.Is4() != expectedIs4 {
			return errColdTCPSpecInvalid
		}
	}

	return nil
}

func emptyColdTCPReport() runner.ColdTCPReport {
	return runner.ColdTCPReport{
		Attempted:   0,
		Succeeded:   0,
		Failed:      0,
		ResetErrors: 0,
		WrongSrcIP:  0,
		Targets:     nil,
	}
}

type coldTCPTargetState struct {
	namespace     string
	expectedSrcIP netip.Addr
	accepted      atomic.Int64
	completed     atomic.Int64
	wrongSrcIP    atomic.Int64
}

func newColdTCPTargetState(target runner.ColdTCPTarget) *coldTCPTargetState {
	return &coldTCPTargetState{
		namespace:     target.Namespace,
		expectedSrcIP: target.ExpectedSrcIP.Unmap(),
		accepted:      atomic.Int64{},
		completed:     atomic.Int64{},
		wrongSrcIP:    atomic.Int64{},
	}
}

// RunColdTCPWithTransport runs multi-target TCP
// echo servers on targetListeners and drives
// spec.Sessions TCP sessions using dialFn inside
// runInSendNS.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunColdTCP (cold_tcp_linux.go)
//	TestRunColdTCPLoopback (cold_tcp_test.go)
//
// Example:
//
//	Running 8 sessions across 2 loopback listeners
//	returns Succeeded=8, Failed=0, ResetErrors=0,
//	and per-target accepted and completed counts.
func RunColdTCPWithTransport(
	ctx context.Context,
	spec runner.ColdTCPSpec,
	targetListeners []ColdTCPTargetListener,
	runInSendNS func(action func() error) error,
	dialFn func(ctx context.Context, srcPort uint16, timeout time.Duration) (net.Conn, error),
	logger *slog.Logger,
) (runner.ColdTCPReport, error) {
	if err := ValidateColdTCPSpec(spec); err != nil {
		if logger != nil {
			logger.Error("invalid cold TCP spec", "err", err)
		}

		return emptyColdTCPReport(), err
	}

	if len(targetListeners) != len(spec.Targets) {
		if logger != nil {
			logger.Error("cold TCP target listener count mismatch", "err", errColdTCPListenerCount)
		}

		return emptyColdTCPReport(), errColdTCPListenerCount
	}

	timeout := spec.DialTimeout
	if timeout <= 0 {
		timeout = coldTCPDefaultTimeout
	}

	payloadBytes := spec.PayloadBytes
	if payloadBytes < coldTCPMinPayloadBytes {
		payloadBytes = coldTCPDefaultPayloadBytes
	}

	states, stopServers := startColdTCPServers(targetListeners, payloadBytes, timeout, logger)
	stats, workerErr := runColdTCPWorkers(
		ctx,
		spec,
		payloadBytes,
		timeout,
		runInSendNS,
		dialFn,
		logger,
	)

	stopServers()

	if workerErr != nil {
		return emptyColdTCPReport(), workerErr
	}

	return buildColdTCPReport(
		states,
		stats.attempted,
		stats.succeeded,
		stats.failed,
		stats.resetErrors,
	), nil
}

type coldTCPWorkerStats struct {
	attempted   int
	succeeded   int
	failed      int
	resetErrors int
}

func runColdTCPWorkers(
	ctx context.Context,
	spec runner.ColdTCPSpec,
	payloadBytes int,
	timeout time.Duration,
	runInSendNS func(action func() error) error,
	dialFn func(ctx context.Context, srcPort uint16, timeout time.Duration) (net.Conn, error),
	logger *slog.Logger,
) (coldTCPWorkerStats, error) {
	var nextSeq atomic.Int64
	var attempted atomic.Int64
	var succeeded atomic.Int64
	var failed atomic.Int64
	var resetErrors atomic.Int64

	workerCount := min(spec.Concurrency, spec.Sessions)
	var workerWG sync.WaitGroup
	var firstWorkerErr atomic.Pointer[error]

	for range workerCount {
		workerWG.Go(func() {
			defer func() {
				if rec := recover(); rec != nil {
					if logger != nil {
						logger.Error(
							"cold TCP client worker panicked",
							"panic",
							rec,
							"err",
							errColdTCPWorkerPanic,
						)
					}

					errCopy := errColdTCPWorkerPanic
					firstWorkerErr.CompareAndSwap(nil, &errCopy)
				}
			}()

			runErr := runInSendNS(func() error {
				runColdTCPWorker(
					ctx,
					spec.BaseSrcPort,
					int64(spec.Sessions),
					payloadBytes,
					timeout,
					dialFn,
					&nextSeq,
					&attempted,
					&succeeded,
					&failed,
					&resetErrors,
				)

				return nil
			})
			if runErr != nil {
				errCopy := runErr
				firstWorkerErr.CompareAndSwap(nil, &errCopy)
			}
		})
	}

	workerWG.Wait()

	if errPtr := firstWorkerErr.Load(); errPtr != nil {
		return coldTCPWorkerStats{
			attempted:   0,
			succeeded:   0,
			failed:      0,
			resetErrors: 0,
		}, *errPtr
	}

	return coldTCPWorkerStats{
		attempted:   int(attempted.Load()),
		succeeded:   int(succeeded.Load()),
		failed:      int(failed.Load()),
		resetErrors: int(resetErrors.Load()),
	}, nil
}

func startColdTCPServers(
	targetListeners []ColdTCPTargetListener,
	payloadBytes int,
	ioTimeout time.Duration,
	logger *slog.Logger,
) ([]*coldTCPTargetState, func()) {
	states := make([]*coldTCPTargetState, len(targetListeners))
	var serverWG sync.WaitGroup

	for idx, entry := range targetListeners {
		state := newColdTCPTargetState(entry.Target)
		states[idx] = state
		listener := entry.Listener

		serverWG.Go(func() {
			defer func() {
				if rec := recover(); rec != nil && logger != nil {
					logger.Error(
						"cold TCP accept loop panicked",
						"ns",
						state.namespace,
						"panic",
						rec,
						"err",
						errColdTCPWorkerPanic,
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
								"cold TCP connection handler panicked",
								"ns",
								state.namespace,
								"panic",
								rec,
								"err",
								errColdTCPWorkerPanic,
							)
						}
					}()

					handleColdTCPConn(accepted, payloadBytes, ioTimeout, state)
				})
			}
		})
	}

	stop := func() {
		for _, entry := range targetListeners {
			_ = entry.Listener.Close()
		}

		serverWG.Wait()
	}

	return states, stop
}

func handleColdTCPConn(
	conn net.Conn,
	payloadBytes int,
	ioTimeout time.Duration,
	state *coldTCPTargetState,
) {
	defer func() { _ = conn.Close() }()

	state.accepted.Add(1)

	if peer, ok := tcpAddrPort(conn.RemoteAddr()); ok {
		if peer.Addr().Unmap() != state.expectedSrcIP {
			state.wrongSrcIP.Add(1)
		}
	}

	_ = conn.SetDeadline(time.Now().Add(ioTimeout))

	copied, err := io.CopyN(conn, conn, int64(payloadBytes))
	if err != nil || copied != int64(payloadBytes) {
		return
	}

	eofBuf := make([]byte, coldTCPEOFWaitBytes)
	_, _ = conn.Read(eofBuf)

	state.completed.Add(1)
}

func runColdTCPWorker(
	ctx context.Context,
	baseSrcPort uint16,
	totalSessions int64,
	payloadBytes int,
	timeout time.Duration,
	dialFn func(ctx context.Context, srcPort uint16, timeout time.Duration) (net.Conn, error),
	nextSeq *atomic.Int64,
	attempted *atomic.Int64,
	succeeded *atomic.Int64,
	failed *atomic.Int64,
	resetErrors *atomic.Int64,
) {
	sendBuf := make([]byte, payloadBytes)
	recvBuf := make([]byte, payloadBytes)

	for {
		if ctx.Err() != nil {
			return
		}

		seq := nextSeq.Add(1)
		if seq > totalSessions {
			return
		}

		attempted.Add(1)
		fillColdTCPPayload(sendBuf, seq)

		var srcPort uint16
		if baseSrcPort > 0 {
			portVal := int64(baseSrcPort) + (seq - 1)
			if portVal > 0 && portVal <= math.MaxUint16 {
				srcPort = uint16(portVal)
			}
		}

		err := executeOneColdTCPSession(ctx, srcPort, timeout, dialFn, sendBuf, recvBuf)
		if err == nil {
			succeeded.Add(1)

			continue
		}

		failed.Add(1)
		if isTCPResetError(err) {
			resetErrors.Add(1)
		}
	}
}

func fillColdTCPPayload(buf []byte, seq int64) {
	for idx := range buf {
		buf[idx] = byte((int64(idx) + seq) & coldTCPByteMask)
	}

	binary.PutVarint(buf, seq)
}

func executeOneColdTCPSession(
	ctx context.Context,
	srcPort uint16,
	timeout time.Duration,
	dialFn func(ctx context.Context, srcPort uint16, timeout time.Duration) (net.Conn, error),
	sendBuf []byte,
	recvBuf []byte,
) error {
	conn, err := dialFn(ctx, srcPort, timeout)
	if err != nil {
		return fmt.Errorf("dial cold TCP session: %w", err)
	}

	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return fmt.Errorf("set cold TCP deadline: %w", err)
	}

	writeErrCh := make(chan error, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error(
					"cold TCP writer goroutine panicked",
					"panic",
					rec,
					"err",
					errColdTCPWorkerPanic,
				)
				writeErrCh <- errColdTCPWorkerPanic
			}
		}()

		_, writeErr := conn.Write(sendBuf)
		writeErrCh <- writeErr
	}()

	_, readErr := io.ReadFull(conn, recvBuf)
	writeErr := <-writeErrCh

	if readErr != nil {
		return fmt.Errorf("read cold TCP echo: %w", readErr)
	}

	if writeErr != nil {
		return fmt.Errorf("write cold TCP payload: %w", writeErr)
	}

	if !bytes.Equal(sendBuf, recvBuf) {
		return errColdTCPPayloadMismatch
	}

	return nil
}

func isTCPResetError(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

func buildColdTCPReport(
	states []*coldTCPTargetState,
	attempted int,
	succeeded int,
	failed int,
	resetErrors int,
) runner.ColdTCPReport {
	targets := make([]runner.ColdTCPTargetReport, 0, len(states))
	totalWrongSrc := 0

	for _, state := range states {
		wrongSrc := int(state.wrongSrcIP.Load())
		totalWrongSrc += wrongSrc

		targets = append(
			targets,
			runner.ColdTCPTargetReport{
				Namespace:  state.namespace,
				Accepted:   int(state.accepted.Load()),
				Completed:  int(state.completed.Load()),
				WrongSrcIP: wrongSrc,
			},
		)
	}

	return runner.ColdTCPReport{
		Attempted:   attempted,
		Succeeded:   succeeded,
		Failed:      failed,
		ResetErrors: resetErrors,
		WrongSrcIP:  totalWrongSrc,
		Targets:     targets,
	}
}
