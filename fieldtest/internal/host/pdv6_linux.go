//go:build linux

package host

// Minimal RFC 8415 DHCPv6-PD responder running inside a load-host network
// namespace with runtime prefix rotation and synchronous reply notification.
//
// Example:
//
//	StartDHCPv6Server binds UDP port 547 on nic1 inside namespace isp, joins
//	multicast group ff02::1:2, delegates 2001:db8:10::/48, and rotates to
//	2001:db8:11::/48 when SetDHCPv6Prefix is called.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	dhcpv6ServerAddr  = "[::]:547"
	dhcpv6ClientPort  = 546
	dhcpv6ReadBufSize = 2048
	dhcpv6MaxInFlight = 64
)

var (
	errDHCPv6NotUDPConn = errors.New("DHCPv6 listener did not return a UDP connection")
	errDHCPv6BadIfIndex = errors.New("DHCPv6 interface has invalid non-positive index")
)

func allDHCPServersMulticast() [16]byte {
	return netip.MustParseAddr("ff02::1:2").As16()
}

// SetDHCPv6Prefix updates the delegated IPv6
// prefix offered by the running DHCPv6-PD
// responder.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Stores prefix.Masked() under dhcpv6Mu for
//     subsequent ADVERTISE and REPLY messages.
//
// Example:
//
//	SetDHCPv6Prefix(2001:db8:11::/48) rotates the
//	delegation from 2001:db8:10::/48 to :11::/48.
func (h *LinuxHost) SetDHCPv6Prefix(prefix netip.Prefix) {
	h.dhcpv6Mu.Lock()
	h.dhcpv6Prefix = prefix.Masked()
	h.dhcpv6Mu.Unlock()
}

// WaitDHCPv6Prefix blocks until the running
// DHCPv6-PD responder sends a REPLY delegating
// prefix or ctx expires.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	dhcpLeasePrefixChangeAction (internal/tests/ovs/dhcp_lease_prefix_change.go)
//
// What it does:
//  1. Checks the most recently replied prefix
//     under dhcpv6Mu.
//  2. Waits on dhcpv6Notify until a REPLY for
//     prefix is sent or ctx is canceled.
//
// Example:
//
//	WaitDHCPv6Prefix(ctx, 2001:db8:11::/48)
//	returns nil once mwan-daemon renews onto it.
func (h *LinuxHost) WaitDHCPv6Prefix(ctx context.Context, prefix netip.Prefix) error {
	want := prefix.Masked()

	for {
		h.dhcpv6Mu.Lock()
		if h.dhcpv6Replied == want {
			h.dhcpv6Mu.Unlock()

			return nil
		}

		notify := h.dhcpv6Notify
		h.dhcpv6Mu.Unlock()

		select {
		case <-notify:
		case <-ctx.Done():
			h.logger.Error(
				"timed out waiting for DHCPv6 REPLY",
				"want_prefix",
				want.String(),
				"err",
				ctx.Err(),
			)

			return fmt.Errorf("wait DHCPv6 REPLY for %s: %w", want, ctx.Err())
		}
	}
}

func (h *LinuxHost) currentDHCPv6Prefix(fallback netip.Prefix) netip.Prefix {
	h.dhcpv6Mu.Lock()
	prefix := h.dhcpv6Prefix
	h.dhcpv6Mu.Unlock()

	if prefix.IsValid() {
		return prefix
	}

	return fallback.Masked()
}

func (h *LinuxHost) recordDHCPv6Reply(prefix netip.Prefix) {
	h.dhcpv6Mu.Lock()
	h.dhcpv6Replied = prefix.Masked()
	close(h.dhcpv6Notify)
	h.dhcpv6Notify = make(chan struct{})
	h.dhcpv6Mu.Unlock()
}

// StartDHCPv6Server starts a pure-Go RFC 8415
// DHCPv6-PD responder listening on UDP port 547
// inside spec.Namespace bound to spec.Link and
// joined to multicast group ff02::1:2.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	prepareSteps (internal/runner/engine.go)
//
// What it does:
//  1. Validates spec and initializes the active
//     delegated prefix.
//  2. Opens a UDP port 547 IPv6 socket inside
//     spec.Namespace with SO_BINDTODEVICE and
//     IPV6_JOIN_GROUP for ff02::1:2.
//  3. Serves SOLICIT, REQUEST, RENEW, and REBIND
//     in a background loop and returns an Undo
//     that stops the server and closes the socket.
//
// Example:
//
//	Starting on isp/nic1 delegates
//	2001:db8:10::/48 and stops cleanly on Undo.
func (h *LinuxHost) StartDHCPv6Server(
	ctx context.Context,
	spec runner.DHCPv6ServerSpec,
) (runner.Undo, error) {
	if err := ValidateDHCPv6ServerSpec(spec); err != nil {
		h.logger.Error("invalid DHCPv6 server spec", "err", err)

		return nil, err
	}

	h.dhcpv6Mu.Lock()
	h.dhcpv6Prefix = spec.DelegatedPrefix.Masked()
	h.dhcpv6Replied = netip.Prefix{}
	h.dhcpv6Mu.Unlock()

	conn, err := h.listenDHCPv6(ctx, spec.Namespace, spec.Link)
	if err != nil {
		return nil, err
	}

	serverCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	readDone := make(chan struct{})
	sem := make(chan struct{}, dhcpv6MaxInFlight)

	var workers sync.WaitGroup

	go func() {
		defer close(readDone)
		defer func() {
			if rec := recover(); rec != nil {
				h.logger.Error("DHCPv6 server loop panicked", "panic", rec, "err", errWorkerPanic)
			}
		}()

		h.serveDHCPv6(serverCtx, conn, spec, sem, &workers)
	}()

	return h.dhcpServerUndo("DHCPv6", cancel, conn, readDone, &workers), nil
}

func (h *LinuxHost) listenDHCPv6(
	ctx context.Context,
	nsName string,
	linkName string,
) (*net.UDPConn, error) {
	var udpConn *net.UDPConn

	err := h.inNS(
		nsName,
		func() error {
			iface, ifaceErr := net.InterfaceByName(linkName)
			if ifaceErr != nil {
				h.logger.Error(
					"lookup DHCPv6 interface failed",
					"ns",
					nsName,
					"link",
					linkName,
					"err",
					ifaceErr,
				)

				return fmt.Errorf("lookup DHCPv6 interface %s/%s: %w", nsName, linkName, ifaceErr)
			}

			if iface.Index <= 0 || iface.Index > math.MaxUint32 {
				h.logger.Error(
					"invalid DHCPv6 interface index",
					"ns",
					nsName,
					"link",
					linkName,
					"index",
					iface.Index,
					"err",
					errDHCPv6BadIfIndex,
				)

				return fmt.Errorf(
					"%w: %s/%s index %d",
					errDHCPv6BadIfIndex,
					nsName,
					linkName,
					iface.Index,
				)
			}

			mreq := &unix.IPv6Mreq{
				Multiaddr: allDHCPServersMulticast(),
				Interface: uint32(iface.Index),
			}

			listenCfg := net.ListenConfig{
				Control:         h.dhcpv6SocketControl(linkName, mreq),
				KeepAlive:       0,
				KeepAliveConfig: net.KeepAliveConfig{Enable: false, Idle: 0, Interval: 0, Count: 0},
			}

			pktConn, listenErr := listenCfg.ListenPacket(ctx, networkUDP6, dhcpv6ServerAddr)
			if listenErr != nil {
				h.logger.Error(
					"listen DHCPv6 socket failed",
					"ns",
					nsName,
					"link",
					linkName,
					"err",
					listenErr,
				)

				return fmt.Errorf("listen DHCPv6 on %s/%s: %w", nsName, linkName, listenErr)
			}

			typed, ok := pktConn.(*net.UDPConn)
			if !ok {
				_ = pktConn.Close()

				return errDHCPv6NotUDPConn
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

func (h *LinuxHost) dhcpv6SocketControl(
	linkName string,
	mreq *unix.IPv6Mreq,
) func(string, string, syscall.RawConn) error {
	return func(_ string, _ string, rawConn syscall.RawConn) error {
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

			if setErr := unix.SetsockoptString(
				int(sockFD),
				unix.SOL_SOCKET,
				unix.SO_BINDTODEVICE,
				linkName,
			); setErr != nil {
				ctrlErr = fmt.Errorf("SO_BINDTODEVICE %s: %w", linkName, setErr)

				return
			}

			if setErr := unix.SetsockoptIPv6Mreq(
				int(sockFD),
				unix.IPPROTO_IPV6,
				unix.IPV6_JOIN_GROUP,
				mreq,
			); setErr != nil {
				ctrlErr = fmt.Errorf("IPV6_JOIN_GROUP ff02::1:2: %w", setErr)
			}
		}); err != nil {
			h.logger.Error("configure DHCPv6 socket failed", "link", linkName, "err", err)

			return fmt.Errorf("configure DHCPv6 socket: %w", err)
		}

		return ctrlErr
	}
}

func (h *LinuxHost) serveDHCPv6(
	ctx context.Context,
	conn *net.UDPConn,
	spec runner.DHCPv6ServerSpec,
	sem chan struct{},
	workers *sync.WaitGroup,
) {
	buf := make([]byte, dhcpv6ReadBufSize)

	for {
		bytesRead, srcAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}

			h.logger.Error("read DHCPv6 packet failed", "link", spec.Link, "err", err)

			continue
		}

		pkt := make([]byte, bytesRead)
		copy(pkt, buf[:bytesRead])

		srcCopy := &net.UDPAddr{
			IP:   append(net.IP(nil), srcAddr.IP...),
			Port: srcAddr.Port,
			Zone: srcAddr.Zone,
		}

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
						"DHCPv6 packet handler panicked",
						"panic",
						rec,
						"err",
						errWorkerPanic,
					)
				}
			}()

			h.handleDHCPv6Packet(ctx, conn, pkt, srcCopy, spec)
		})
	}
}

func (h *LinuxHost) handleDHCPv6Packet(
	ctx context.Context,
	conn *net.UDPConn,
	packet []byte,
	srcAddr *net.UDPAddr,
	spec runner.DHCPv6ServerSpec,
) {
	req, err := ParseDHCPv6Request(packet)
	if err != nil {
		return
	}

	effectiveSpec := spec
	effectiveSpec.DelegatedPrefix = h.currentDHCPv6Prefix(spec.DelegatedPrefix)

	reply, shouldSend, err := BuildDHCPv6Reply(req, effectiveSpec)
	if err != nil || !shouldSend {
		return
	}

	dstPort := srcAddr.Port
	if dstPort == 0 {
		dstPort = dhcpv6ClientPort
	}

	dstZone := srcAddr.Zone
	if dstZone == "" {
		dstZone = spec.Link
	}

	dst := &net.UDPAddr{
		IP:   srcAddr.IP,
		Port: dstPort,
		Zone: dstZone,
	}
	if _, err := conn.WriteToUDP(reply, dst); err != nil {
		if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			h.logger.Error(
				"send DHCPv6 reply failed",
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

	if len(reply) > 0 && reply[0] == DHCPv6MsgReply {
		h.recordDHCPv6Reply(effectiveSpec.DelegatedPrefix)
	}
}
