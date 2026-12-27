//go:build linux

package host

// Linux fragmented UDP probing by clearing DF (IP_PMTUDISC_DONT /
// IPV6_PMTUDISC_DONT) so the kernel fragments oversized datagrams and verifies
// reassembled delivery in the destination namespace.
//
// Example:
//
//	SendAndVerifyFragmentedUDP sends 10 2400-byte UDP datagrams across MTU
//	1500/1600 links and verifies every byte arrives reassembled.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	fragmentHeaderBytes    = 16
	fragmentDefaultTimeout = 5 * time.Second
	fragmentPollSlice      = 100 * time.Millisecond
	fragmentSendSpacing    = 10 * time.Millisecond
	fragmentByteMask       = 0xff
)

var (
	errFragmentSpecInvalid = errors.New(
		"fragmented UDP spec requires positive count and payload >= 16",
	)
	errFragmentTimeout = errors.New(
		"timed out waiting for reassembled fragmented UDP datagrams",
	)
	errFragmentWrongSrc   = errors.New("fragmented UDP datagram arrived with unexpected source")
	errFragmentBadPayload = errors.New("fragmented UDP datagram payload mismatch")
)

// SendAndVerifyFragmentedUDP clears DF on a UDP
// socket in SendNS, transmits Count numbered
// datagrams of PayloadBytes, and verifies every
// datagram arrives reassembled in RecvNS with
// matching payload and ExpectedSrc.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	fragmentationAction (internal/tests/ovs/fragmentation.go)
//
// What it does:
//  1. Opens UDP sockets in RecvNS and SendNS
//     and sets IP_PMTUDISC_DONT or
//     IPV6_PMTUDISC_DONT on the sender.
//  2. Sends Count numbered deterministic
//     datagrams of PayloadBytes.
//  3. Verifies all Count unique datagrams
//     arrive in RecvNS with exact payload and
//     ExpectedSrc match within Timeout.
//
// Example:
//
//	Sending 2400-byte payloads over a 1500-byte
//	MTU link forces Linux IPv4/IPv6
//	fragmentation and verifies OVS forwarding.
func (h *LinuxHost) SendAndVerifyFragmentedUDP(
	ctx context.Context,
	spec runner.FragmentedUDPSpec,
) error {
	if spec.Count <= 0 || spec.PayloadBytes < fragmentHeaderBytes {
		h.logger.Error(
			"invalid fragmented UDP spec",
			"count",
			spec.Count,
			"payload_bytes",
			spec.PayloadBytes,
			"err",
			errFragmentSpecInvalid,
		)

		return errFragmentSpecInvalid
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = fragmentDefaultTimeout
	}

	runID, err := h.randomRunID()
	if err != nil {
		return err
	}

	recvConn, err := h.openFragmentUDPSocket(ctx, spec.RecvNS, spec.ExpectedDst, false)
	if err != nil {
		return err
	}
	defer recvConn.Close()

	sendConn, err := h.openFragmentUDPSocket(ctx, spec.SendNS, spec.Src, true)
	if err != nil {
		return err
	}
	defer sendConn.Close()

	sendErrCh := make(chan error, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				h.logger.Error(
					"fragment sender panicked",
					"ns",
					spec.SendNS,
					"panic",
					rec,
					"err",
					errWorkerPanic,
				)
				sendErrCh <- errWorkerPanic
			}
		}()
		sendErrCh <- sendFragmentedDatagrams(ctx, sendConn, runID, spec)
	}()

	recvErr := h.recvFragmentedDatagrams(ctx, recvConn, runID, spec, timeout)
	sendErr := <-sendErrCh
	if sendErr != nil {
		return sendErr
	}

	return recvErr
}

func (h *LinuxHost) openFragmentUDPSocket(
	ctx context.Context,
	nsName string,
	bindAddr netip.AddrPort,
	allowFragment bool,
) (*net.UDPConn, error) {
	var created *net.UDPConn

	err := h.inNS(
		nsName,
		func() error {
			network := networkUDP4
			if bindAddr.Addr().Is6() {
				network = networkUDP6
			}

			listenCfg := net.ListenConfig{
				Control:   nil,
				KeepAlive: 0,
				KeepAliveConfig: net.KeepAliveConfig{
					Enable:   false,
					Idle:     0,
					Interval: 0,
					Count:    0,
				},
			}
			conn, listenErr := listenCfg.ListenPacket(ctx, network, bindAddr.String())
			if listenErr != nil {
				h.logger.Error(
					"listen fragment UDP socket failed",
					"ns",
					nsName,
					"addr",
					bindAddr,
					"err",
					listenErr,
				)

				return fmt.Errorf("listen %s in %s: %w", bindAddr, nsName, listenErr)
			}

			udpConn, ok := conn.(*net.UDPConn)
			if !ok {
				_ = conn.Close()

				return errNotUDPConn
			}

			if allowFragment {
				if dfErr := h.clearDontFragment(udpConn, bindAddr.Addr().Is6()); dfErr != nil {
					_ = udpConn.Close()

					return dfErr
				}
			}

			created = udpConn

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return created, nil
}

func (h *LinuxHost) clearDontFragment(udpConn *net.UDPConn, isV6 bool) error {
	rawConn, err := udpConn.SyscallConn()
	if err != nil {
		h.logger.Error("read raw fragment socket failed", "err", err)

		return fmt.Errorf("read raw fragment socket: %w", err)
	}

	var optErr error
	ctrlErr := rawConn.Control(func(sockFD uintptr) {
		if isV6 {
			optErr = syscall.SetsockoptInt(
				int(sockFD),
				unix.IPPROTO_IPV6,
				unix.IPV6_MTU_DISCOVER,
				unix.IPV6_PMTUDISC_DONT,
			)

			return
		}

		optErr = syscall.SetsockoptInt(
			int(sockFD),
			unix.IPPROTO_IP,
			unix.IP_MTU_DISCOVER,
			unix.IP_PMTUDISC_DONT,
		)
	})
	if ctrlErr != nil {
		h.logger.Error("fragment socket control failed", "err", ctrlErr)

		return fmt.Errorf("fragment socket control: %w", ctrlErr)
	}

	if optErr != nil {
		h.logger.Error("clear DF sockopt failed", "err", optErr)

		return fmt.Errorf("clear DF sockopt: %w", optErr)
	}

	return nil
}

func sendFragmentedDatagrams(
	ctx context.Context,
	sendConn *net.UDPConn,
	runID uint64,
	spec runner.FragmentedUDPSpec,
) error {
	dstAddr := net.UDPAddrFromAddrPort(spec.Dst)
	payload := make([]byte, spec.PayloadBytes)

	for seq := range spec.Count {
		if ctx.Err() != nil {
			slog.Error("send fragmented UDP canceled", "err", ctx.Err())

			return fmt.Errorf("send fragmented UDP canceled: %w", ctx.Err())
		}

		var seqU64 uint64
		if seq > 0 {
			seqU64 = uint64(seq)
		}

		fillFragmentPayload(payload, runID, seqU64)
		if _, err := sendConn.WriteToUDP(payload, dstAddr); err != nil {
			slog.Error("send fragmented UDP failed", "seq", seq, "ns", spec.SendNS, "err", err)

			return fmt.Errorf("send fragmented UDP seq %d from %s: %w", seq, spec.SendNS, err)
		}

		if seq+1 < spec.Count {
			timer := time.NewTimer(fragmentSendSpacing)
			select {
			case <-ctx.Done():
				timer.Stop()
				slog.Error("send fragmented UDP canceled during spacing", "err", ctx.Err())

				return fmt.Errorf("send fragmented UDP canceled: %w", ctx.Err())
			case <-timer.C:
			}
		}
	}

	return nil
}

func (h *LinuxHost) recvFragmentedDatagrams(
	ctx context.Context,
	recvConn *net.UDPConn,
	runID uint64,
	spec runner.FragmentedUDPSpec,
	timeout time.Duration,
) error {
	deadline := time.Now().Add(timeout)
	buf := make([]byte, maxUDPBufferBytes)
	expected := make([]byte, spec.PayloadBytes)
	seen := make(map[uint64]struct{}, spec.Count)

	for len(seen) < spec.Count {
		if ctx.Err() != nil {
			h.logger.Error("receive fragmented UDP canceled", "err", ctx.Err())

			return fmt.Errorf("receive fragmented UDP canceled: %w", ctx.Err())
		}

		now := time.Now()
		if !now.Before(deadline) {
			h.logger.Error(
				"timed out waiting for fragmented UDP datagrams",
				"received",
				len(seen),
				"want",
				spec.Count,
				"ns",
				spec.RecvNS,
				"err",
				errFragmentTimeout,
			)

			return fmt.Errorf(
				"%w: received %d of %d in %s",
				errFragmentTimeout,
				len(seen),
				spec.Count,
				spec.RecvNS,
			)
		}

		sliceDeadline := now.Add(fragmentPollSlice)
		if sliceDeadline.After(deadline) {
			sliceDeadline = deadline
		}

		if err := recvConn.SetReadDeadline(sliceDeadline); err != nil {
			h.logger.Error("set fragment UDP read deadline failed", "err", err)

			return fmt.Errorf("set fragment UDP read deadline: %w", err)
		}

		readBytes, srcAddr, err := recvConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}

			h.logger.Error("read fragment UDP socket failed", "ns", spec.RecvNS, "err", err)

			return fmt.Errorf("read fragment UDP in %s: %w", spec.RecvNS, err)
		}

		seq, matched, validateErr := h.validateFragmentDatagram(
			buf[:readBytes],
			expected,
			runID,
			srcAddr,
			spec,
		)
		if validateErr != nil {
			return validateErr
		}

		if matched {
			seen[seq] = struct{}{}
		}
	}

	return nil
}

func (h *LinuxHost) validateFragmentDatagram(
	packet []byte,
	expected []byte,
	runID uint64,
	srcAddr netip.AddrPort,
	spec runner.FragmentedUDPSpec,
) (uint64, bool, error) {
	if len(packet) < fragmentHeaderBytes {
		return 0, false, nil
	}

	if binary.BigEndian.Uint64(packet[0:8]) != runID {
		return 0, false, nil
	}

	var maxSeq uint64
	if spec.Count > 0 {
		maxSeq = uint64(spec.Count)
	}

	seq := binary.BigEndian.Uint64(packet[8:16])
	if seq >= maxSeq {
		return 0, false, nil
	}

	unmappedSrc := netip.AddrPortFrom(srcAddr.Addr().Unmap(), srcAddr.Port())
	if !matchSrc(unmappedSrc, spec.ExpectedSrc) {
		h.logger.Error(
			"fragmented UDP unexpected source",
			"seq",
			seq,
			"got",
			unmappedSrc,
			"want",
			spec.ExpectedSrc,
			"err",
			errFragmentWrongSrc,
		)

		return 0, false, fmt.Errorf(
			"%w: seq %d got %s want %s",
			errFragmentWrongSrc,
			seq,
			unmappedSrc,
			spec.ExpectedSrc,
		)
	}

	fillFragmentPayload(expected, runID, seq)
	if len(packet) != spec.PayloadBytes || !bytes.Equal(packet, expected) {
		h.logger.Error(
			"fragmented UDP payload mismatch",
			"seq",
			seq,
			"len",
			len(packet),
			"want",
			spec.PayloadBytes,
			"err",
			errFragmentBadPayload,
		)

		return 0, false, fmt.Errorf(
			"%w: seq %d len=%d want=%d",
			errFragmentBadPayload,
			seq,
			len(packet),
			spec.PayloadBytes,
		)
	}

	return seq, true, nil
}

func fillFragmentPayload(buf []byte, runID uint64, seq uint64) {
	binary.BigEndian.PutUint64(buf[0:8], runID)
	binary.BigEndian.PutUint64(buf[8:16], seq)

	offset := uint64(fragmentHeaderBytes)
	for idx := fragmentHeaderBytes; idx < len(buf); idx++ {
		buf[idx] = byte((offset + seq) & fragmentByteMask)
		offset++
	}
}
