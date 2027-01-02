//go:build linux

package host

// Linux single-flow UDP GSO (UDP_SEGMENT) and
// UDP GRO (UDP_GRO) throughput adapter. Runs
// directly inside ClientNS and ServerNS via
// golang.org/x/sys/unix without external tools.
//
// Example:
//
//	LinuxHost.RunUDPGSOThroughput exchanges a
//	handshake datagram to establish NAT/conntrack,
//	enables UDP_SEGMENT and UDP_GRO, streams
//	batched datagrams for spec.Duration, and
//	returns a runner.ThroughputReport.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	udpGSOSockBufBytes      = 16 * 1024 * 1024
	udpGSOHandshakeBytes    = 8
	udpGSOHandshakeTimeout  = 2 * time.Second
	udpGSORecvPollTimeout   = 100 * time.Millisecond
	udpGSODrainWindow       = 150 * time.Millisecond
	udpGSOSendErrBackoff    = 50 * time.Microsecond
	udpGSORecvBufBytes      = 65536
	udpGSOHandshakeInterval = 20 * time.Millisecond
)

var (
	errUDPGSOHandshake = errors.New("UDP GSO handshake timed out")
	errUDPGSOOpt       = errors.New("configure Linux UDP GSO/GRO socket option failed")
	errUDPGSOPeerAddr  = errors.New("unexpected peer socket address family")
)

type udpGSOPeer struct {
	addr netip.Addr
	port int
}

type gsoAtomicCounters struct {
	clientTxBytes atomic.Uint64
	clientTxPkts  atomic.Uint64
	clientRxBytes atomic.Uint64
	clientRxPkts  atomic.Uint64
	serverTxBytes atomic.Uint64
	serverTxPkts  atomic.Uint64
	serverRxBytes atomic.Uint64
	serverRxPkts  atomic.Uint64
}

func (c *gsoAtomicCounters) snapshot() UDPGSOCounters {
	return UDPGSOCounters{
		ClientTxBytes:   c.clientTxBytes.Load(),
		ClientTxPackets: c.clientTxPkts.Load(),
		ClientRxBytes:   c.clientRxBytes.Load(),
		ClientRxPackets: c.clientRxPkts.Load(),
		ServerTxBytes:   c.serverTxBytes.Load(),
		ServerTxPackets: c.serverTxPkts.Load(),
		ServerRxBytes:   c.serverRxBytes.Load(),
		ServerRxPackets: c.serverRxPkts.Load(),
	}
}

// RunUDPGSOThroughput measures single-flow UDP
// throughput with Linux UDP_SEGMENT and UDP_GRO
// between spec.ClientNS and spec.ServerNS.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	UDPGSOThroughputDriver.Run (runner/udpgso.go)
//
// Calls:
//   - ValidateUDPGSOSpec (gso.go)
//   - BuildUDPGSOReport (gso.go)
//   - LinkCounters (linux.go)
//
// What it does:
//  1. Validates spec and opens UDP sockets with
//     16 MiB buffers and UDP_GRO enabled in
//     ServerNS and ClientNS.
//  2. Runs a two-way 8-byte handshake so NAT and
//     conntrack learn the 5-tuple before GSO
//     bursts begin.
//  3. Enables UDP_SEGMENT on active transmitters,
//     runs timed send/receive loops, and builds
//     ThroughputReport from socket and link stats.
//
// Example:
//
//	Running a 10-second bidirectional UDP GSO/GRO
//	phase returns Upload, Download, and Total Mbps
//	and PPS.
func (h *LinuxHost) RunUDPGSOThroughput(
	ctx context.Context,
	spec runner.ThroughputSpec,
	mtu int,
) (runner.ThroughputReport, error) {
	var empty runner.ThroughputReport
	empty.Protocol = protocolUDP

	params, err := ValidateUDPGSOSpec(spec, mtu)
	if err != nil {
		return empty, err
	}

	serverFD, err := h.openUDPGSOServer(spec.ServerNS, params)
	if err != nil {
		return empty, err
	}
	defer unix.Close(serverFD)

	clientFD, err := h.openUDPGSOClient(spec.ClientNS, params)
	if err != nil {
		return empty, err
	}
	defer unix.Close(clientFD)

	peerAddr, err := performUDPGSOHandshake(ctx, clientFD, serverFD)
	if err != nil {
		return empty, err
	}

	if err := enableUDPGSOSegment(clientFD, serverFD, spec, params.SegmentBytes); err != nil {
		return empty, err
	}

	uploadBefore, err := h.LinkCounters(spec.ClientNS, spec.UploadLink)
	if err != nil {
		return empty, err
	}

	downloadBefore, err := h.LinkCounters(spec.ServerNS, spec.DownloadLink)
	if err != nil {
		return empty, err
	}

	stopProgress := h.startThroughputProgress(spec, uploadBefore, downloadBefore)
	start := time.Now()
	counters, runErr := runUDPGSOLoops(ctx, clientFD, serverFD, peerAddr, spec, params)
	elapsedSec := time.Since(start).Seconds()
	stopProgress()
	if runErr != nil {
		return empty, runErr
	}

	uploadAfter, err := h.LinkCounters(spec.ClientNS, spec.UploadLink)
	if err != nil {
		return empty, err
	}

	downloadAfter, err := h.LinkCounters(spec.ServerNS, spec.DownloadLink)
	if err != nil {
		return empty, err
	}

	return BuildUDPGSOReport(
		spec,
		elapsedSec,
		counters,
		diffStats(uploadBefore, uploadAfter),
		diffStats(downloadBefore, downloadAfter),
	), nil
}

func (h *LinuxHost) openUDPGSOServer(nsName string, params UDPGSOParams) (int, error) {
	var serverFD int

	err := h.inNS(
		nsName,
		func() error {
			sockFD, sockErr := openUDPGSOSocket(params.ServerIsIPv6)
			if sockErr != nil {
				return sockErr
			}

			if err := bindUDPGSO(sockFD, params.ServerAddr, params.Port); err != nil {
				_ = unix.Close(sockFD)
				h.logger.Error(
					"bind UDP GSO server failed",
					"addr",
					params.ServerAddr,
					"port",
					params.Port,
					"err",
					err,
				)

				return fmt.Errorf(
					"bind UDP GSO server %s:%d: %w",
					params.ServerAddr,
					params.Port,
					err,
				)
			}

			serverFD = sockFD

			return nil
		},
	)
	if err != nil {
		return -1, err
	}

	return serverFD, nil
}

func (h *LinuxHost) openUDPGSOClient(nsName string, params UDPGSOParams) (int, error) {
	var clientFD int

	err := h.inNS(
		nsName,
		func() error {
			sockFD, sockErr := openUDPGSOSocket(params.ClientIsIPv6)
			if sockErr != nil {
				return sockErr
			}

			if params.ClientAddr.IsValid() {
				if err := bindUDPGSO(sockFD, params.ClientAddr, 0); err != nil {
					_ = unix.Close(sockFD)
					h.logger.Error(
						"bind UDP GSO client failed",
						"addr",
						params.ClientAddr,
						"err",
						err,
					)

					return fmt.Errorf("bind UDP GSO client %s: %w", params.ClientAddr, err)
				}
			}

			if err := connectUDPGSO(sockFD, params.TargetAddr, params.Port); err != nil {
				_ = unix.Close(sockFD)
				h.logger.Error(
					"connect UDP GSO client failed",
					"addr",
					params.TargetAddr,
					"port",
					params.Port,
					"err",
					err,
				)

				return fmt.Errorf(
					"connect UDP GSO client %s:%d: %w",
					params.TargetAddr,
					params.Port,
					err,
				)
			}

			clientFD = sockFD

			return nil
		},
	)
	if err != nil {
		return -1, err
	}

	return clientFD, nil
}

func openUDPGSOSocket(isIPv6 bool) (int, error) {
	family := unix.AF_INET
	if isIPv6 {
		family = unix.AF_INET6
	}

	sockFD, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		slog.Error("create UDP GSO socket failed", "err", err)

		return -1, fmt.Errorf("create UDP GSO socket: %w", err)
	}

	if err := unix.SetsockoptInt(sockFD, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		_ = unix.Close(sockFD)
		slog.Error("set SO_REUSEADDR failed", "err", err)

		return -1, fmt.Errorf("%w (SO_REUSEADDR): %w", errUDPGSOOpt, err)
	}

	_ = unix.SetsockoptInt(sockFD, unix.SOL_SOCKET, unix.SO_SNDBUF, udpGSOSockBufBytes)
	_ = unix.SetsockoptInt(sockFD, unix.SOL_SOCKET, unix.SO_RCVBUF, udpGSOSockBufBytes)

	if err := unix.SetsockoptInt(sockFD, unix.SOL_UDP, unix.UDP_GRO, 1); err != nil {
		_ = unix.Close(sockFD)
		slog.Error("set UDP_GRO failed", "err", err)

		return -1, fmt.Errorf("%w (UDP_GRO): %w", errUDPGSOOpt, err)
	}

	tv := unix.NsecToTimeval(udpGSORecvPollTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(sockFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(sockFD)
		slog.Error("set SO_RCVTIMEO failed", "err", err)

		return -1, fmt.Errorf("%w (SO_RCVTIMEO): %w", errUDPGSOOpt, err)
	}

	return sockFD, nil
}

func enableUDPGSOSegment(
	clientFD int,
	serverFD int,
	spec runner.ThroughputSpec,
	segmentBytes int,
) error {
	if !spec.Reverse || spec.Bidirectional {
		if err := unix.SetsockoptInt(
			clientFD,
			unix.SOL_UDP,
			unix.UDP_SEGMENT,
			segmentBytes,
		); err != nil {
			slog.Error("set client UDP_SEGMENT failed", "segment_bytes", segmentBytes, "err", err)

			return fmt.Errorf("%w (client UDP_SEGMENT=%d): %w", errUDPGSOOpt, segmentBytes, err)
		}
	}

	if spec.Reverse || spec.Bidirectional {
		if err := unix.SetsockoptInt(
			serverFD,
			unix.SOL_UDP,
			unix.UDP_SEGMENT,
			segmentBytes,
		); err != nil {
			slog.Error("set server UDP_SEGMENT failed", "segment_bytes", segmentBytes, "err", err)

			return fmt.Errorf("%w (server UDP_SEGMENT=%d): %w", errUDPGSOOpt, segmentBytes, err)
		}
	}

	return nil
}

func performUDPGSOHandshake(
	ctx context.Context,
	clientFD int,
	serverFD int,
) (udpGSOPeer, error) {
	deadline := time.Now().Add(udpGSOHandshakeTimeout)
	probe := make([]byte, udpGSOHandshakeBytes)
	recvBuf := make([]byte, udpGSORecvBufBytes)

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			slog.Error("UDP GSO handshake canceled", "err", ctx.Err())

			return udpGSOPeer{}, fmt.Errorf("UDP GSO handshake canceled: %w", ctx.Err())
		}

		if err := unix.Send(clientFD, probe, 0); err != nil {
			slog.Error("send UDP GSO handshake failed", "err", err)

			return udpGSOPeer{}, fmt.Errorf("send UDP GSO handshake: %w", err)
		}

		_, rawPeer, err := unix.Recvfrom(serverFD, recvBuf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) ||
				errors.Is(err, unix.EINTR) {
				if !sleepWithContext(ctx, udpGSOHandshakeInterval) {
					slog.Error("UDP GSO handshake wait canceled", "err", ctx.Err())

					return udpGSOPeer{}, fmt.Errorf("UDP GSO handshake wait: %w", ctx.Err())
				}

				continue
			}

			slog.Error("receive UDP GSO handshake failed", "err", err)

			return udpGSOPeer{}, fmt.Errorf("receive UDP GSO handshake: %w", err)
		}

		peer, err := parseUDPGSOpeer(rawPeer)
		if err != nil {
			slog.Error("parse UDP GSO handshake peer failed", "err", err)

			return udpGSOPeer{}, err
		}

		if err := writeUDPGSO(serverFD, probe, peer); err != nil {
			slog.Error("send UDP GSO handshake reply failed", "err", err)

			return udpGSOPeer{}, fmt.Errorf("send UDP GSO handshake reply: %w", err)
		}

		_, _, _ = unix.Recvfrom(clientFD, recvBuf, 0)

		return peer, nil
	}

	slog.Error("UDP GSO handshake timed out", "err", errUDPGSOHandshake)

	return udpGSOPeer{}, errUDPGSOHandshake
}

func runUDPGSOLoops(
	ctx context.Context,
	clientFD int,
	serverFD int,
	peerAddr udpGSOPeer,
	spec runner.ThroughputSpec,
	params UDPGSOParams,
) (UDPGSOCounters, error) {
	runCtx, cancel := context.WithTimeout(ctx, params.Duration)
	defer cancel()

	var (
		counters gsoAtomicCounters
		stopRecv atomic.Bool
		wgSend   sync.WaitGroup
		wgRecv   sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)

	recordErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}

		errMu.Unlock()
	}

	runUpload := !spec.Reverse || spec.Bidirectional
	runDownload := spec.Reverse || spec.Bidirectional

	if runUpload {
		wgRecv.Go(func() {
			drainUDPGSOSocket(
				serverFD,
				&stopRecv,
				params.SegmentBytes,
				&counters.serverRxBytes,
				&counters.serverRxPkts,
			)
		})
		wgSend.Go(func() {
			if err := sendUDPGSOBatches(
				runCtx,
				clientFD,
				udpGSOPeer{addr: netip.Addr{}, port: 0},
				params,
				&counters.clientTxBytes,
				&counters.clientTxPkts,
			); err != nil {
				recordErr(err)
			}
		})
	}

	if runDownload {
		wgRecv.Go(func() {
			drainUDPGSOSocket(
				clientFD,
				&stopRecv,
				params.SegmentBytes,
				&counters.clientRxBytes,
				&counters.clientRxPkts,
			)
		})
		wgSend.Go(func() {
			if err := sendUDPGSOBatches(
				runCtx,
				serverFD,
				peerAddr,
				params,
				&counters.serverTxBytes,
				&counters.serverTxPkts,
			); err != nil {
				recordErr(err)
			}
		})
	}

	wgSend.Wait()
	_ = sleepWithContext(ctx, udpGSODrainWindow)
	stopRecv.Store(true)
	wgRecv.Wait()

	return counters.snapshot(), firstErr
}

func sendUDPGSOBatches(
	ctx context.Context,
	sockFD int,
	peer udpGSOPeer,
	params UDPGSOParams,
	txBytes *atomic.Uint64,
	txPkts *atomic.Uint64,
) error {
	if params.BatchBytes <= 0 || params.SegmentsPerBatch <= 0 {
		return nil
	}

	buf := make([]byte, params.BatchBytes)
	batchBytes := uint64(params.BatchBytes)
	batchPkts := uint64(params.SegmentsPerBatch)

	for ctx.Err() == nil {
		var err error
		if !peer.addr.IsValid() {
			err = unix.Send(sockFD, buf, 0)
		} else {
			err = writeUDPGSO(sockFD, buf, peer)
		}

		if err != nil {
			if errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EAGAIN) ||
				errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				_ = sleepWithContext(ctx, udpGSOSendErrBackoff)

				continue
			}

			slog.Error("send UDP GSO batch failed", "err", err)

			return fmt.Errorf("send UDP GSO batch: %w", err)
		}

		txBytes.Add(batchBytes)
		txPkts.Add(batchPkts)
	}

	return nil
}

func drainUDPGSOSocket(
	sockFD int,
	stop *atomic.Bool,
	segmentBytes int,
	rxBytes *atomic.Uint64,
	rxPkts *atomic.Uint64,
) {
	if segmentBytes <= 0 {
		return
	}

	buf := make([]byte, udpGSORecvBufBytes)
	seg := uint64(segmentBytes)

	for !stop.Load() {
		readBytes, _, err := unix.Recvfrom(sockFD, buf, 0)
		if err != nil {
			continue
		}

		if readBytes > 0 {
			got := uint64(readBytes)
			rxBytes.Add(got)
			rxPkts.Add((got + seg - 1) / seg)
		}
	}
}

func bindUDPGSO(sockFD int, addr netip.Addr, port int) error {
	var err error
	if addr.Is6() {
		err = unix.Bind(
			sockFD,
			&unix.SockaddrInet6{
				Port:   port,
				ZoneId: 0,
				Addr:   addr.As16(),
			},
		)
	} else {
		err = unix.Bind(
			sockFD,
			&unix.SockaddrInet4{
				Port: port,
				Addr: addr.As4(),
			},
		)
	}

	if err != nil {
		slog.Error("unix.Bind UDP GSO failed", "addr", addr, "port", port, "err", err)

		return fmt.Errorf("unix.Bind: %w", err)
	}

	return nil
}

func connectUDPGSO(sockFD int, addr netip.Addr, port int) error {
	var err error
	if addr.Is6() {
		err = unix.Connect(
			sockFD,
			&unix.SockaddrInet6{
				Port:   port,
				ZoneId: 0,
				Addr:   addr.As16(),
			},
		)
	} else {
		err = unix.Connect(
			sockFD,
			&unix.SockaddrInet4{
				Port: port,
				Addr: addr.As4(),
			},
		)
	}

	if err != nil {
		slog.Error("unix.Connect UDP GSO failed", "addr", addr, "port", port, "err", err)

		return fmt.Errorf("unix.Connect: %w", err)
	}

	return nil
}

func writeUDPGSO(sockFD int, payload []byte, peer udpGSOPeer) error {
	var err error
	if peer.addr.Is6() {
		err = unix.Sendto(
			sockFD,
			payload,
			0,
			&unix.SockaddrInet6{
				Port:   peer.port,
				ZoneId: 0,
				Addr:   peer.addr.As16(),
			},
		)
	} else {
		err = unix.Sendto(
			sockFD,
			payload,
			0,
			&unix.SockaddrInet4{
				Port: peer.port,
				Addr: peer.addr.As4(),
			},
		)
	}

	if err != nil {
		if !errors.Is(err, unix.ENOBUFS) && !errors.Is(err, unix.EAGAIN) &&
			!errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			slog.Error(
				"unix.Sendto UDP GSO failed",
				"peer",
				peer.addr,
				"port",
				peer.port,
				"err",
				err,
			)
		}

		return fmt.Errorf("unix.Sendto: %w", err)
	}

	return nil
}

func parseUDPGSOpeer(raw unix.Sockaddr) (udpGSOPeer, error) {
	switch sockAddr := raw.(type) {
	case *unix.SockaddrInet4:
		return udpGSOPeer{
			addr: netip.AddrFrom4(sockAddr.Addr),
			port: sockAddr.Port,
		}, nil
	case *unix.SockaddrInet6:
		return udpGSOPeer{
			addr: netip.AddrFrom16(sockAddr.Addr),
			port: sockAddr.Port,
		}, nil
	default:
		slog.Error(
			"unexpected UDP GSO peer sockaddr",
			"type",
			fmt.Sprintf("%T", raw),
			"err",
			errUDPGSOPeerAddr,
		)

		return udpGSOPeer{}, fmt.Errorf("%w: %T", errUDPGSOPeerAddr, raw)
	}
}

func sleepWithContext(ctx context.Context, dur time.Duration) bool {
	timer := time.NewTimer(dur)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
