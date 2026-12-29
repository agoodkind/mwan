//go:build linux

package host

// Minimal RFC 2131 DHCPv4 responder running inside a load-host network
// namespace with an atomically adjustable reply delay.
//
// Example:
//
//	StartDHCPv4Server binds UDP port 67 on nic1 inside namespace isp,
//	answers DHCPDISCOVER/DHCPREQUEST with 203.0.113.10/24, and delays each
//	reply by the duration configured through SetDHCPv4Delay.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	dhcpv4ServerAddr     = "0.0.0.0:67"
	dhcpv4ClientPort     = 68
	dhcpv4ReadBufSize    = 2048
	dhcpv4MaxInFlight    = 64
	dhcpv4StopWaitPeriod = 5 * time.Second
)

var (
	errDHCPv4NotUDPConn  = errors.New("DHCPv4 listener did not return a UDP connection")
	errDHCPv4StopTimeout = errors.New("DHCPv4 server shutdown exceeded wait limit")
)

// SetDHCPv4Delay updates the per-reply delay
// applied by the running DHCPv4 responder.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	slowDHCPRestartAction (internal/tests/ovs/slow_dhcp_restart.go)
//
// What it does:
//  1. Clamps negative values to zero.
//  2. Stores the delay atomically in nanoseconds.
//
// Example:
//
//	SetDHCPv4Delay(5 * time.Second) delays every
//	subsequent DHCPOFFER and DHCPACK by 5 seconds.
func (h *LinuxHost) SetDHCPv4Delay(delay time.Duration) {
	if delay < 0 {
		delay = 0
	}

	h.dhcpDelayNanos.Store(delay.Nanoseconds())
}

// SetDHCPv4ClientIP updates the IPv4 address
// offered by the running DHCPv4 responder.
// Subsequent DHCPREQUEST renewals for a
// different IP receive a DHCPNAK so the client
// immediately re-acquires the new address.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Stores ip under dhcpv4Mu for subsequent
//     DHCPOFFER, DHCPACK, and DHCPNAK decisions.
//
// Example:
//
//	SetDHCPv4ClientIP(203.0.113.20) rotates the
//	offered lease from 203.0.113.10 to .20.
func (h *LinuxHost) SetDHCPv4ClientIP(ip netip.Addr) {
	h.dhcpv4Mu.Lock()
	h.dhcpv4Client = ip
	h.dhcpv4Mu.Unlock()
}

// WaitDHCPv4ClientIP blocks until the running
// DHCPv4 responder sends a DHCPACK for ip or
// ctx expires.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Checks the most recently ACKed address
//     under dhcpv4Mu.
//  2. Waits on dhcpv4Notify until an ACK for ip
//     is sent or ctx is canceled.
//
// Example:
//
//	WaitDHCPv4ClientIP(ctx, 203.0.113.20) returns
//	nil once mwan-daemon acquires 203.0.113.20.
func (h *LinuxHost) WaitDHCPv4ClientIP(ctx context.Context, wantIP netip.Addr) error {
	for {
		h.dhcpv4Mu.Lock()
		if h.dhcpv4Acked == wantIP {
			h.dhcpv4Mu.Unlock()

			return nil
		}

		notify := h.dhcpv4Notify
		h.dhcpv4Mu.Unlock()

		select {
		case <-notify:
		case <-ctx.Done():
			h.logger.Error(
				"timed out waiting for DHCPv4 ACK",
				"want_ip",
				wantIP.String(),
				"err",
				ctx.Err(),
			)

			return fmt.Errorf("wait DHCPv4 ACK for %s: %w", wantIP, ctx.Err())
		}
	}
}

// WaitDHCPv4Renewal blocks until the running
// DHCPv4 responder sends a new DHCPACK for
// wantIP after this call begins, confirming an
// RFC 2131 renewal exchange completed.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	newCTFlushNoOpAction (internal/tests/ovs/noop_ct_flush.go)
//
// What it does:
//  1. Snapshots the current DHCPACK sequence
//     counter under dhcpv4Mu.
//  2. Waits on dhcpv4Notify until a subsequent
//     DHCPACK matches wantIP or ctx expires.
//
// Example:
//
//	WaitDHCPv4Renewal(ctx, 203.0.113.10) returns
//	nil once mwan-daemon completes its next T1
//	renewal keeping 203.0.113.10.
func (h *LinuxHost) WaitDHCPv4Renewal(ctx context.Context, wantIP netip.Addr) error {
	h.dhcpv4Mu.Lock()
	startCount := h.dhcpv4AckCount
	h.dhcpv4Mu.Unlock()

	for {
		h.dhcpv4Mu.Lock()
		if h.dhcpv4AckCount > startCount && h.dhcpv4Acked == wantIP {
			h.dhcpv4Mu.Unlock()

			return nil
		}

		notify := h.dhcpv4Notify
		h.dhcpv4Mu.Unlock()

		select {
		case <-notify:
		case <-ctx.Done():
			h.logger.Error(
				"timed out waiting for DHCPv4 renewal ACK",
				"want_ip",
				wantIP.String(),
				"err",
				ctx.Err(),
			)

			return fmt.Errorf("wait DHCPv4 renewal ACK for %s: %w", wantIP, ctx.Err())
		}
	}
}

func (h *LinuxHost) currentDHCPv4ClientIP(fallback netip.Addr) netip.Addr {
	h.dhcpv4Mu.Lock()
	ip := h.dhcpv4Client
	h.dhcpv4Mu.Unlock()

	if ip.Is4() {
		return ip
	}

	return fallback
}

func (h *LinuxHost) recordDHCPv4Ack(ip netip.Addr) {
	h.dhcpv4Mu.Lock()
	h.dhcpv4Acked = ip
	h.dhcpv4AckCount++
	close(h.dhcpv4Notify)
	h.dhcpv4Notify = make(chan struct{})
	h.dhcpv4Mu.Unlock()
}

// StartDHCPv4Server starts a pure-Go RFC 2131
// DHCPv4 responder listening on UDP port 67
// inside spec.Namespace bound to spec.Link.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Validates spec and initializes the reply
//     delay from spec.InitialDelay.
//  2. Opens a UDP port 67 socket inside
//     spec.Namespace with SO_BINDTODEVICE and
//     SO_BROADCAST.
//  3. Serves DHCPDISCOVER and DHCPREQUEST in a
//     background loop and returns an Undo that
//     stops the server and closes the socket.
//
// Example:
//
//	Starting on isp/nic1 offers 203.0.113.10/24
//	and stops cleanly when Undo runs.
func (h *LinuxHost) StartDHCPv4Server(
	ctx context.Context,
	spec runner.DHCPv4ServerSpec,
) (runner.Undo, error) {
	if err := ValidateDHCPv4ServerSpec(spec); err != nil {
		h.logger.Error("invalid DHCPv4 server spec", "err", err)

		return nil, err
	}

	h.SetDHCPv4Delay(spec.InitialDelay)
	h.dhcpv4Mu.Lock()
	h.dhcpv4Client = spec.ClientIP
	h.dhcpv4Acked = netip.Addr{}
	h.dhcpv4AckCount = 0
	h.dhcpv4Mu.Unlock()

	conn, err := h.listenDHCPv4(ctx, spec.Namespace, spec.Link)
	if err != nil {
		return nil, err
	}

	serverCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	readDone := make(chan struct{})
	sem := make(chan struct{}, dhcpv4MaxInFlight)

	var workers sync.WaitGroup

	go func() {
		defer close(readDone)
		defer func() {
			if rec := recover(); rec != nil {
				h.logger.Error("DHCPv4 server loop panicked", "panic", rec, "err", errWorkerPanic)
			}
		}()

		h.serveDHCPv4(serverCtx, conn, spec, sem, &workers)
	}()

	return h.dhcpServerUndo("DHCPv4", cancel, conn, readDone, &workers), nil
}

func (h *LinuxHost) dhcpServerUndo(
	label string,
	cancel context.CancelFunc,
	conn *net.UDPConn,
	readDone <-chan struct{},
	workers *sync.WaitGroup,
) runner.Undo {
	return func(undoCtx context.Context) error {
		cancel()

		closeErr := conn.Close()
		waitDone := make(chan struct{})

		go func() {
			defer close(waitDone)
			defer func() {
				if rec := recover(); rec != nil {
					h.logger.Error(
						"DHCP server shutdown waiter panicked",
						"protocol",
						label,
						"panic",
						rec,
						"err",
						errWorkerPanic,
					)
				}
			}()

			<-readDone
			workers.Wait()
		}()

		select {
		case <-waitDone:
		case <-undoCtx.Done():
			h.logger.Error(
				"timed out waiting for DHCP server shutdown",
				"protocol",
				label,
				"err",
				undoCtx.Err(),
			)

			return errors.Join(closeErr, fmt.Errorf("stop %s server: %w", label, undoCtx.Err()))
		case <-time.After(dhcpv4StopWaitPeriod):
			h.logger.Error(
				"DHCP server shutdown exceeded wait limit",
				"protocol",
				label,
				"timeout",
				dhcpv4StopWaitPeriod,
				"err",
				errDHCPv4StopTimeout,
			)
		}

		if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			return fmt.Errorf("close %s socket: %w", label, closeErr)
		}

		return nil
	}
}

func (h *LinuxHost) listenDHCPv4(
	ctx context.Context,
	nsName string,
	linkName string,
) (*net.UDPConn, error) {
	var udpConn *net.UDPConn

	err := h.inNS(
		nsName,
		func() error {
			listenCfg := net.ListenConfig{
				Control: func(_ string, _ string, rawConn syscall.RawConn) error {
					var ctrlErr error

					if err := rawConn.Control(func(sockFD uintptr) {
						if setErr := unix.SetsockoptInt(
							int(sockFD),
							unix.SOL_SOCKET,
							unix.SO_REUSEADDR,
							1,
						); setErr != nil {
							ctrlErr = fmt.Errorf("SO_REUSEADDR: %w", setErr)

							return
						}

						if setErr := unix.SetsockoptInt(
							int(sockFD),
							unix.SOL_SOCKET,
							unix.SO_BROADCAST,
							1,
						); setErr != nil {
							ctrlErr = fmt.Errorf("SO_BROADCAST: %w", setErr)

							return
						}

						if setErr := unix.SetsockoptString(
							int(sockFD),
							unix.SOL_SOCKET,
							unix.SO_BINDTODEVICE,
							linkName,
						); setErr != nil {
							ctrlErr = fmt.Errorf("SO_BINDTODEVICE %s: %w", linkName, setErr)
						}
					}); err != nil {
						return fmt.Errorf("configure DHCPv4 socket: %w", err)
					}

					return ctrlErr
				},
				KeepAlive:       0,
				KeepAliveConfig: net.KeepAliveConfig{Enable: false, Idle: 0, Interval: 0, Count: 0},
			}

			pktConn, listenErr := listenCfg.ListenPacket(ctx, networkUDP4, dhcpv4ServerAddr)
			if listenErr != nil {
				h.logger.Error(
					"listen DHCPv4 socket failed",
					"ns",
					nsName,
					"link",
					linkName,
					"err",
					listenErr,
				)

				return fmt.Errorf("listen DHCPv4 on %s/%s: %w", nsName, linkName, listenErr)
			}

			typed, ok := pktConn.(*net.UDPConn)
			if !ok {
				_ = pktConn.Close()

				return errDHCPv4NotUDPConn
			}

			udpConn = typed

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return udpConn, nil
}

func (h *LinuxHost) serveDHCPv4(
	ctx context.Context,
	conn *net.UDPConn,
	spec runner.DHCPv4ServerSpec,
	sem chan struct{},
	workers *sync.WaitGroup,
) {
	buf := make([]byte, dhcpv4ReadBufSize)

	for {
		bytesRead, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}

			h.logger.Error("read DHCPv4 packet failed", "link", spec.Link, "err", err)

			continue
		}

		pkt := make([]byte, bytesRead)
		copy(pkt, buf[:bytesRead])

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}

		workers.Go(func() {
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					h.logger.Error(
						"DHCPv4 packet handler panicked",
						"panic",
						rec,
						"err",
						errWorkerPanic,
					)
				}
			}()

			h.handleDHCPv4Packet(ctx, conn, pkt, spec)
		})
	}
}

func (h *LinuxHost) handleDHCPv4Packet(
	ctx context.Context,
	conn *net.UDPConn,
	packet []byte,
	spec runner.DHCPv4ServerSpec,
) {
	req, err := ParseDHCPv4Request(packet)
	if err != nil {
		return
	}

	effectiveSpec := spec
	effectiveSpec.ClientIP = h.currentDHCPv4ClientIP(spec.ClientIP)

	reply, shouldSend, err := BuildDHCPv4Reply(req, effectiveSpec)
	if err != nil || !shouldSend {
		return
	}

	delay := time.Duration(h.dhcpDelayNanos.Load())
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()

		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}

	dst := &net.UDPAddr{
		IP:   DHCPv4ReplyDest(req),
		Port: dhcpv4ClientPort,
		Zone: "",
	}
	if _, err := conn.WriteToUDP(reply, dst); err != nil {
		if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			h.logger.Error(
				"send DHCPv4 reply failed",
				"link",
				spec.Link,
				"dst",
				dst.String(),
				"err",
				err,
			)
		}

		return
	}

	if len(reply) > dhcpv4OffOpts+2 && reply[dhcpv4OffOpts+2] == DHCPv4MsgAck {
		h.recordDHCPv4Ack(effectiveSpec.ClientIP)
	}
}
