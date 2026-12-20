package netif

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const (
	icmpReadBufferBytes = 1500
	icmpV6Protocol      = 58
	icmpEchoIDMask      = 0xffff
	icmpEchoSeqMask     = 0x7fff
)

var (
	errPing6TargetNotIPv6       = errors.New("PingICMP6 target is not IPv6")
	errUnexpectedPacketConnType = errors.New("bind v6 probe: unexpected packet conn type")
)

// V6Probe sends ICMPv6 Echo Requests from a specific interface and waits
// for the reply. Used by slaac_health and connectivity_probe to verify
// that an interface can actually reach a target, independent of whether
// SLAAC and routes look correct.
//
// Implementation uses golang.org/x/net/icmp to open a raw ICMPv6 socket
// (ipv6:ipv6-icmp), then writes Echo Request and reads matching Echo
// Reply. Matched on identifier+sequence so multiple concurrent probes
// from the same daemon don't cross-talk.
//
// Capabilities required: CAP_NET_RAW.
type V6Probe struct {
	iface string
	log   *slog.Logger
	clock clock
}

// NewV6Probe builds an ICMPv6 echo prober bound to iface for WAN IPv6
// connectivity checks in the health module.
//
// When log is nil it falls back to [slog.Default]. Opening the raw ICMPv6
// socket is deferred until PingICMP6 runs.
//
// Example:
//
//	Input:  WAN interface enatt0 for IPv6 health monitoring
//	Output: V6Probe pinning egress via SO_BINDTODEVICE to enatt0.
func NewV6Probe(iface string, log *slog.Logger) *V6Probe {
	if log == nil {
		log = slog.Default()
	}

	return &V6Probe{
		iface: iface,
		log:   log.With("component", "v6probe", "iface", iface),
		clock: realClock{},
	}
}

// PingICMP6 sends one ICMPv6 Echo Request to target via the configured
// interface and returns the round-trip time on success.
//
// The wait is bounded by timeout; on timeout it returns
// [context.DeadlineExceeded]. If the interface has no usable global IPv6
// source address, the kernel fails the send with EADDRNOTAVAIL.
//
// Example:
//
//	Input:  ICMPv6 echo to 2606:4700:4700::1111 over enatt0 with 2s timeout
//	Output: measured round-trip duration returned when echo reply arrives.
func (p *V6Probe) PingICMP6(
	ctx context.Context,
	target netip.Addr,
	timeout time.Duration,
) (time.Duration, error) {
	result, err := p.pingICMP6Source(ctx, netip.Addr{}, target, timeout, false)

	return result.RoundTripTime, err
}

func (p *V6Probe) pingICMP6Source(
	ctx context.Context,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
	observe bool,
) (PingProbeResult, error) {
	opLog := p.log.With(
		"op",
		"PingICMP6",
		"target",
		target.String(),
		"timeout_ms",
		timeout.Milliseconds(),
	)
	opLog.DebugContext(ctx, "v6probe: PingICMP6 entry")

	if !target.Is6() {
		opLog.WarnContext(ctx, "v6probe: target is not IPv6", "err", errPing6TargetNotIPv6)

		return PingProbeResult{}, probeSetupError(
			fmt.Errorf("%w: %q", errPing6TargetNotIPv6, target),
		)
	}

	conn, err := p.openICMP6Conn(ctx, opLog, source, target, timeout, observe)
	if err != nil {
		return PingProbeResult{}, err
	}
	defer conn.Close()

	startTime := p.clock.Now()
	msg, echoID, seq := newEchoRequest(startTime)
	writeBuf, err := msg.Marshal(nil)
	if err != nil {
		opLog.WarnContext(ctx, "v6probe: marshal echo failed", "err", err)

		return PingProbeResult{}, probeSetupError(fmt.Errorf("marshal echo: %w", err))
	}

	if err := conn.SetReadDeadline(startTime.Add(timeout)); err != nil {
		opLog.WarnContext(ctx, "v6probe: SetReadDeadline failed", "err", err)

		return PingProbeResult{}, probeSetupError(fmt.Errorf("SetReadDeadline: %w", err))
	}

	dst := &net.IPAddr{IP: target.AsSlice()}
	if _, err := conn.WriteTo(writeBuf, dst); err != nil {
		opLog.WarnContext(ctx, "v6probe: WriteTo failed", "err", err)

		return PingProbeResult{}, fmt.Errorf("WriteTo(%s): %w", target, err)
	}

	opLog.DebugContext(ctx, "v6probe: echo sent", "id", echoID, "seq", seq)

	return p.readICMP6Reply(ctx, opLog, conn, startTime, target, echoID, seq, observe)
}

func (p *V6Probe) openICMP6Conn(
	ctx context.Context,
	opLog *slog.Logger,
	source netip.Addr,
	target netip.Addr,
	timeout time.Duration,
	observe bool,
) (*icmp.PacketConn, error) {
	listenAddress := "::"
	if source.IsValid() {
		listenAddress = source.String()
	}

	conn, err := icmp.ListenPacket("ip6:ipv6-icmp", listenAddress)
	if err != nil {
		p.log.WarnContext(
			ctx,
			"v6probe: ListenPacket failed",
			"op",
			"PingICMP6",
			"target",
			target.String(),
			"timeout_ms",
			timeout.Milliseconds(),
			"err",
			err,
		)

		return nil, probeSetupError(fmt.Errorf("ListenPacket: %w", err))
	}

	if p.iface != "" {
		if err := p.bindProbeToDevice(ctx, conn); err != nil {
			_ = conn.Close()

			return nil, probeSetupError(fmt.Errorf("PingICMP6: %w", err))
		}

		p.setMulticastInterface(ctx, opLog, conn)
	}

	if observe {
		if err := conn.IPv6PacketConn().SetControlMessage(ipv6.FlagDst, true); err != nil {
			_ = conn.Close()

			return nil, probeSetupError(fmt.Errorf("Ping6 source metadata: %w", err))
		}
	}

	return conn, nil
}

func (p *V6Probe) readICMP6Reply(
	ctx context.Context,
	opLog *slog.Logger,
	conn *icmp.PacketConn,
	startTime time.Time,
	target netip.Addr,
	echoID int,
	seq int,
	observe bool,
) (PingProbeResult, error) {
	readBuf := make([]byte, icmpReadBufferBytes)

	for {
		select {
		case <-ctx.Done():
			ctxErr := ctx.Err()
			opLog.WarnContext(ctx, "v6probe: ctx cancelled while waiting for reply", "err", ctxErr)

			return PingProbeResult{}, fmt.Errorf("PingICMP6: %w", ctxErr)
		default:
		}

		var bytesRead int
		var peer net.Addr
		var err error
		var control *ipv6.ControlMessage
		if observe {
			bytesRead, control, peer, err = conn.IPv6PacketConn().ReadFrom(readBuf)
		} else {
			bytesRead, peer, err = conn.ReadFrom(readBuf)
		}

		dur := p.clock.Now().Sub(startTime)
		if err != nil {
			return PingProbeResult{}, classifyPingReadError(ctx, p.log, err)
		}

		if !matchesProbeReply6(readBuf[:bytesRead], echoID, seq) {
			continue
		}

		opLog.DebugContext(
			ctx,
			"v6probe: echo reply received",
			"from",
			peer.String(),
			"rtt_ms",
			dur.Milliseconds(),
		)
		if observe && !peerMatchesTarget(peer, target) {
			continue
		}

		result := PingProbeResult{RoundTripTime: dur, Source: netip.Addr{}}
		if observe && control != nil {
			result.Source, _ = netip.AddrFromSlice(control.Dst)
		}

		return result, nil
	}
}

func matchesProbeReply6(packet []byte, echoID, sequence int) bool {
	message, err := icmp.ParseMessage(icmpV6Protocol, packet)
	if err != nil || message.Type != ipv6.ICMPTypeEchoReply {
		return false
	}

	echo, ok := message.Body.(*icmp.Echo)

	return ok && echo.ID == echoID && echo.Seq == sequence
}

// bindProbeToDevice pins the raw ICMPv6 socket to p.iface via
// SO_BINDTODEVICE so unicast probes egress that interface. The underlying
// conn is a [net.IPConn] whose file descriptor accepts the sockopt.
func (p *V6Probe) bindProbeToDevice(ctx context.Context, conn *icmp.PacketConn) error {
	ipConn, ok := conn.IPv6PacketConn().PacketConn.(*net.IPConn)
	if !ok {
		err := fmt.Errorf("%w: %T", errUnexpectedPacketConnType, conn.IPv6PacketConn().PacketConn)
		p.log.WarnContext(ctx, "v6probe: bind to device failed", "iface", p.iface, "err", err)

		return err
	}

	syscallConn, err := ipConn.SyscallConn()
	if err != nil {
		p.log.WarnContext(ctx, "v6probe: SyscallConn failed", "iface", p.iface, "err", err)

		return fmt.Errorf("bind v6 probe: SyscallConn: %w", err)
	}

	var bindErr error
	controlErr := syscallConn.Control(func(fileDescriptor uintptr) {
		bindErr = unix.SetsockoptString(
			int(fileDescriptor),
			unix.SOL_SOCKET,
			unix.SO_BINDTODEVICE,
			p.iface,
		)
	})
	if controlErr != nil {
		p.log.WarnContext(
			ctx,
			"v6probe: socket control failed",
			"iface",
			p.iface,
			"err",
			controlErr,
		)

		return fmt.Errorf("bind v6 probe: access socket for %q: %w", p.iface, controlErr)
	}

	if bindErr != nil {
		p.log.WarnContext(ctx, "v6probe: SO_BINDTODEVICE failed", "iface", p.iface, "err", bindErr)

		return fmt.Errorf("bind v6 probe: setsockopt SO_BINDTODEVICE %q: %w", p.iface, bindErr)
	}

	return nil
}

// setMulticastInterface keeps the multicast egress interface pinned to the
// same device for parity with multicast and link-local targets.
func (p *V6Probe) setMulticastInterface(
	ctx context.Context,
	opLog *slog.Logger,
	conn *icmp.PacketConn,
) {
	netIface, err := net.InterfaceByName(p.iface)
	if err != nil {
		opLog.DebugContext(
			ctx,
			"v6probe: InterfaceByName failed (non-fatal)",
			"iface",
			p.iface,
			"err",
			err,
		)

		return
	}

	pktConn := ipv6.NewPacketConn(conn.IPv6PacketConn().PacketConn)
	if err := pktConn.SetMulticastInterface(netIface); err != nil {
		opLog.DebugContext(
			ctx,
			"v6probe: SetMulticastInterface failed (non-fatal)",
			"iface",
			p.iface,
			"err",
			err,
		)
	}
}

func newEchoRequest(startTime time.Time) (icmp.Message, int, int) {
	echoID := os.Getpid() & icmpEchoIDMask
	seq := int(startTime.UnixNano() & icmpEchoSeqMask)

	return icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Code: 0,
		Body: &icmp.Echo{
			ID:   echoID,
			Seq:  seq,
			Data: []byte("mwan-v6probe"),
		},
	}, echoID, seq
}
