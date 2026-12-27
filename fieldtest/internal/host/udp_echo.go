package host

// Platform-independent two-way UDP echo burst runner that drives concurrent
// short-lived UDP sockets across a cycling source-port range and verifies
// every echo reply.
//
// Example:
//
//	RunUDPEchoBurstWithTransport starts a UDP echo responder on serverConn,
//	spawns 64 client workers cycling source ports 10000..64999 for 15 seconds,
//	closes each socket immediately after reading its 8-byte sequence echo, and
//	reports Attempted, Replied, TimedOut, and RepliesPerSec.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	udpEchoPayloadBytes   = 8
	udpEchoServerBufBytes = 64
	udpEchoDefaultTimeout = 2 * time.Second
	progressLogInterval   = 5 * time.Second
)

var (
	errUDPEchoSpecInvalid = errors.New(
		"UDP echo burst spec requires namespaces, same-family IPs, valid port range, positive duration, and concurrency",
	)
	errUDPEchoWorkerPanic = errors.New("UDP echo burst worker panicked")
)

// ValidateUDPEchoBurstSpec checks that spec has
// valid namespaces, matching address families, a
// source-port range large enough for Concurrency,
// and positive duration and concurrency.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunUDPEchoBurst (udp_echo_linux.go)
//	RunUDPEchoBurstWithTransport (udp_echo.go)
//
// What it does:
//  1. Rejects empty namespaces, invalid IPs, zero
//     destination or base ports, and family
//     mismatches.
//  2. Rejects non-positive duration, non-positive
//     concurrency, or a source-port range smaller
//     than concurrency.
//
// Example:
//
//	A spec with SendNS "probe", RecvNS "isp-a",
//	BaseSrcPort 10000, MaxSrcPort 64999, Duration
//	15s, and Concurrency 64 returns nil.
func ValidateUDPEchoBurstSpec(spec runner.UDPEchoBurstSpec) error {
	if spec.SendNS == "" || spec.RecvNS == "" {
		return errUDPEchoSpecInvalid
	}

	if !spec.SrcIP.IsValid() || !spec.Dst.IsValid() || spec.Dst.Port() == 0 {
		return errUDPEchoSpecInvalid
	}

	if spec.SrcIP.Is4() != spec.Dst.Addr().Is4() {
		return errUDPEchoSpecInvalid
	}

	if spec.BaseSrcPort == 0 || spec.MaxSrcPort < spec.BaseSrcPort {
		return errUDPEchoSpecInvalid
	}

	if spec.Duration <= 0 || spec.Concurrency <= 0 {
		return errUDPEchoSpecInvalid
	}

	portRange := int(spec.MaxSrcPort) - int(spec.BaseSrcPort) + 1
	if portRange < spec.Concurrency {
		return errUDPEchoSpecInvalid
	}

	return nil
}

func emptyUDPEchoBurstReport() runner.UDPEchoBurstReport {
	return runner.UDPEchoBurstReport{
		Attempted:     0,
		Replied:       0,
		TimedOut:      0,
		RepliesPerSec: 0,
	}
}

// RunUDPEchoBurstWithTransport runs the UDP echo
// responder on serverConn and drives uncapped
// two-way UDP exchanges for spec.Duration across
// spec.Concurrency workers inside runInSendNS.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunUDPEchoBurst (udp_echo_linux.go)
//	TestRunUDPEchoBurstLoopback (udp_echo_test.go)
//
// What it does:
//  1. Validates spec and starts the UDP echo
//     responder goroutine on serverConn.
//  2. Spawns spec.Concurrency workers inside
//     runInSendNS that cycle source ports
//     BaseSrcPort..MaxSrcPort until spec.Duration
//     elapses, closing each socket immediately.
//  3. Closes serverConn after all workers finish
//     and returns Attempted, Replied, TimedOut,
//     and RepliesPerSec.
//
// Example:
//
//	Running 8 workers for 20ms over loopback
//	returns Replied > 0, TimedOut == 0, and a
//	positive RepliesPerSec.
func RunUDPEchoBurstWithTransport(
	ctx context.Context,
	spec runner.UDPEchoBurstSpec,
	serverConn net.PacketConn,
	runInSendNS func(action func() error) error,
	openClientFn func(ctx context.Context, srcPort uint16) (net.PacketConn, error),
	dstAddr net.Addr,
	logger *slog.Logger,
) (runner.UDPEchoBurstReport, error) {
	if err := ValidateUDPEchoBurstSpec(spec); err != nil {
		if logger != nil {
			logger.Error("invalid UDP echo burst spec", "err", err)
		}

		return emptyUDPEchoBurstReport(), err
	}

	replyTimeout := spec.ReplyTimeout
	if replyTimeout <= 0 {
		replyTimeout = udpEchoDefaultTimeout
	}

	stopServer := startUDPEchoServer(serverConn, logger)
	portRange := uint64(spec.MaxSrcPort) - uint64(spec.BaseSrcPort) + 1

	var nextSeq atomic.Uint64
	var attempted atomic.Uint64
	var replied atomic.Uint64
	var timedOut atomic.Uint64

	startTime := time.Now()
	burstEnd := startTime.Add(spec.Duration)

	var workerWG sync.WaitGroup
	var firstWorkerErr atomic.Pointer[error]

	for range spec.Concurrency {
		workerWG.Go(func() {
			defer func() {
				if rec := recover(); rec != nil {
					if logger != nil {
						logger.Error(
							"UDP echo burst worker panicked",
							"panic",
							rec,
							"err",
							errUDPEchoWorkerPanic,
						)
					}

					errCopy := errUDPEchoWorkerPanic
					firstWorkerErr.CompareAndSwap(nil, &errCopy)
				}
			}()

			runErr := runInSendNS(func() error {
				runUDPEchoWorker(
					ctx,
					burstEnd,
					spec.BaseSrcPort,
					portRange,
					replyTimeout,
					openClientFn,
					dstAddr,
					&nextSeq,
					&attempted,
					&replied,
					&timedOut,
				)

				return nil
			})
			if runErr != nil {
				errCopy := runErr
				firstWorkerErr.CompareAndSwap(nil, &errCopy)
			}
		})
	}

	stopProgress := startUDPEchoProgress(logger, startTime, &attempted, &replied, &timedOut)

	workerWG.Wait()
	stopProgress()
	stopServer()

	if errPtr := firstWorkerErr.Load(); errPtr != nil {
		return emptyUDPEchoBurstReport(), *errPtr
	}

	return buildUDPEchoBurstReport(startTime, &attempted, &replied, &timedOut), nil
}

func buildUDPEchoBurstReport(
	startTime time.Time,
	attempted *atomic.Uint64,
	replied *atomic.Uint64,
	timedOut *atomic.Uint64,
) runner.UDPEchoBurstReport {
	elapsed := time.Since(startTime)
	repliedCount := replied.Load()
	repliesPerSec := 0.0
	if elapsed > 0 {
		repliesPerSec = float64(repliedCount) / elapsed.Seconds()
	}

	return runner.UDPEchoBurstReport{
		Attempted:     attempted.Load(),
		Replied:       repliedCount,
		TimedOut:      timedOut.Load(),
		RepliesPerSec: repliesPerSec,
	}
}

func startUDPEchoServer(serverConn net.PacketConn, logger *slog.Logger) func() {
	var serverWG sync.WaitGroup

	serverWG.Go(func() {
		defer func() {
			if rec := recover(); rec != nil && logger != nil {
				logger.Error(
					"UDP echo burst server panicked",
					"panic",
					rec,
					"err",
					errUDPEchoWorkerPanic,
				)
			}
		}()

		buf := make([]byte, udpEchoServerBufBytes)

		for {
			readBytes, remoteAddr, err := serverConn.ReadFrom(buf)
			if err != nil {
				return
			}

			if readBytes > 0 {
				_, _ = serverConn.WriteTo(buf[:readBytes], remoteAddr)
			}
		}
	})

	return func() {
		_ = serverConn.Close()
		serverWG.Wait()
	}
}

func runUDPEchoWorker(
	ctx context.Context,
	burstEnd time.Time,
	baseSrcPort uint16,
	portRange uint64,
	replyTimeout time.Duration,
	openClientFn func(ctx context.Context, srcPort uint16) (net.PacketConn, error),
	dstAddr net.Addr,
	nextSeq *atomic.Uint64,
	attempted *atomic.Uint64,
	replied *atomic.Uint64,
	timedOut *atomic.Uint64,
) {
	sendBuf := make([]byte, udpEchoPayloadBytes)
	recvBuf := make([]byte, udpEchoServerBufBytes)

	for ctx.Err() == nil && time.Now().Before(burstEnd) {
		seq := nextSeq.Add(1) - 1
		portOffset := seq % portRange
		if portOffset > math.MaxUint16 {
			continue
		}

		srcPort := baseSrcPort + uint16(portOffset)

		attempted.Add(1)
		binary.BigEndian.PutUint64(sendBuf, seq)

		if executeOneUDPEcho(ctx, srcPort, replyTimeout, openClientFn, dstAddr, sendBuf, recvBuf) {
			replied.Add(1)
		} else {
			timedOut.Add(1)
		}
	}
}

func executeOneUDPEcho(
	ctx context.Context,
	srcPort uint16,
	replyTimeout time.Duration,
	openClientFn func(ctx context.Context, srcPort uint16) (net.PacketConn, error),
	dstAddr net.Addr,
	sendBuf []byte,
	recvBuf []byte,
) bool {
	conn, err := openClientFn(ctx, srcPort)
	if err != nil {
		return false
	}

	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(replyTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	if err := conn.SetDeadline(deadline); err != nil {
		return false
	}

	if _, err := conn.WriteTo(sendBuf, dstAddr); err != nil {
		return false
	}

	readBytes, _, err := conn.ReadFrom(recvBuf)
	if err != nil {
		return false
	}

	return readBytes == len(sendBuf) && bytes.Equal(sendBuf, recvBuf[:readBytes])
}

func startProgressTicker(interval time.Duration, onTick func()) func() {
	done := make(chan struct{})

	var tickerWG sync.WaitGroup

	tickerWG.Go(func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				onTick()
			}
		}
	})

	return func() {
		close(done)
		tickerWG.Wait()
	}
}

func startUDPEchoProgress(
	logger *slog.Logger,
	startTime time.Time,
	attempted *atomic.Uint64,
	replied *atomic.Uint64,
	timedOut *atomic.Uint64,
) func() {
	if logger == nil {
		return func() {}
	}

	return startProgressTicker(
		progressLogInterval,
		func() {
			elapsed := time.Since(startTime)
			repliedCount := replied.Load()
			repliesPerSec := 0.0
			if elapsed > 0 {
				repliesPerSec = float64(repliedCount) / elapsed.Seconds()
			}

			logger.Info(
				"UDP echo burst progress",
				"elapsed_s",
				elapsed.Round(time.Millisecond).Seconds(),
				"attempted",
				attempted.Load(),
				"replied",
				repliedCount,
				"timed_out",
				timedOut.Load(),
				"replies_per_sec",
				repliesPerSec,
			)
		},
	)
}
