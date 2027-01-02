package runtime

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
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

const (
	defaultPingCount          = 2
	defaultPingTimeoutSeconds = 3
	icmpProtocolV4            = 1
	icmpProtocolV6            = 58
	icmpEchoIDMask            = 0xffff
	icmpReadBufferBytes       = 1500
)

var (
	errPingNoAddresses          = errors.New("no IP addresses found for ping target")
	errUnexpectedPacketConnType = errors.New("bind ping socket: unexpected packet conn type")
)

type pingParams struct {
	target        string
	count         int32
	timeout       time.Duration
	bindInterface string
}

type pingResult struct {
	packetsReceived int32
}

type icmpFamilySpec struct {
	isIPv6     bool
	network    string
	listenAddr string
	echoType   icmp.Type
	replyType  icmp.Type
	protoNum   int
}

func icmpSpecForAddr(addr netip.Addr) icmpFamilySpec {
	if addr.Is6() {
		return icmpFamilySpec{
			isIPv6:     true,
			network:    "ip6:ipv6-icmp",
			listenAddr: "::",
			echoType:   ipv6.ICMPTypeEchoRequest,
			replyType:  ipv6.ICMPTypeEchoReply,
			protoNum:   icmpProtocolV6,
		}
	}

	return icmpFamilySpec{
		isIPv6:     false,
		network:    "ip4:icmp",
		listenAddr: "0.0.0.0",
		echoType:   ipv4.ICMPTypeEcho,
		replyType:  ipv4.ICMPTypeEchoReply,
		protoNum:   icmpProtocolV4,
	}
}

func resolvePingTarget(ctx context.Context, target string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr.Unmap(), nil
	}

	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", target)
	if err != nil {
		slog.WarnContext(ctx, "resolve ping target failed", "target", target, "err", err)

		return netip.Addr{}, fmt.Errorf("resolve %q: %w", target, err)
	}

	for _, addr := range addrs {
		if addr.IsValid() {
			return addr.Unmap(), nil
		}
	}

	return netip.Addr{}, fmt.Errorf("%w: %q", errPingNoAddresses, target)
}

func runICMPPing(ctx context.Context, params pingParams) (pingResult, error) {
	targetAddr, err := resolvePingTarget(ctx, params.target)
	if err != nil {
		return pingResult{}, err
	}

	spec := icmpSpecForAddr(targetAddr)
	conn, err := icmp.ListenPacket(spec.network, spec.listenAddr)
	if err != nil {
		slog.WarnContext(ctx, "open ICMP socket failed", "network", spec.network, "err", err)

		return pingResult{}, fmt.Errorf("listen %s: %w", spec.network, err)
	}

	defer func() { _ = conn.Close() }()

	if params.bindInterface != "" {
		if err := bindICMPToDevice(conn, spec.isIPv6, params.bindInterface); err != nil {
			return pingResult{}, err
		}
	}

	echoID := os.Getpid() & icmpEchoIDMask
	dst := &net.IPAddr{IP: targetAddr.AsSlice()}
	readBuf := make([]byte, icmpReadBufferBytes)
	var received int32

	for seq := 1; seq <= int(params.count); seq++ {
		if ctx.Err() != nil {
			break
		}

		msg := icmp.Message{
			Type: spec.echoType,
			Code: 0,
			Body: &icmp.Echo{
				ID:   echoID,
				Seq:  seq,
				Data: []byte("mwan-ping"),
			},
		}
		payload, marshalErr := msg.Marshal(nil)
		if marshalErr != nil {
			slog.WarnContext(ctx, "marshal ICMP echo failed", "err", marshalErr)

			return pingResult{}, fmt.Errorf("marshal echo: %w", marshalErr)
		}

		deadline := time.Now().Add(params.timeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}

		if err := conn.SetReadDeadline(deadline); err != nil {
			slog.WarnContext(ctx, "set ICMP read deadline failed", "err", err)

			return pingResult{}, fmt.Errorf("set read deadline: %w", err)
		}

		if _, err := conn.WriteTo(payload, dst); err != nil {
			slog.WarnContext(ctx, "send ICMP echo failed", "target", targetAddr, "err", err)

			return pingResult{}, fmt.Errorf("send echo to %s: %w", targetAddr, err)
		}

		if waitForEchoReply(conn, readBuf, spec, targetAddr, echoID, seq) {
			received++
		}
	}

	return pingResult{packetsReceived: received}, nil
}

func waitForEchoReply(
	conn *icmp.PacketConn,
	readBuf []byte,
	spec icmpFamilySpec,
	targetAddr netip.Addr,
	echoID int,
	seq int,
) bool {
	for {
		bytesRead, peer, err := conn.ReadFrom(readBuf)
		if err != nil {
			return false
		}

		if !matchesICMPReply(readBuf[:bytesRead], spec, echoID, seq) {
			continue
		}

		if peerMatchesAddr(peer, targetAddr) {
			return true
		}
	}
}

func matchesICMPReply(packet []byte, spec icmpFamilySpec, echoID int, seq int) bool {
	msg, err := icmp.ParseMessage(spec.protoNum, packet)
	if err != nil || msg.Type != spec.replyType {
		return false
	}

	echo, ok := msg.Body.(*icmp.Echo)

	return ok && echo.ID == echoID && echo.Seq == seq
}

func peerMatchesAddr(peer net.Addr, target netip.Addr) bool {
	ipAddr, isIPAddr := peer.(*net.IPAddr)
	if !isIPAddr {
		return false
	}

	peerAddr, validAddr := netip.AddrFromSlice(ipAddr.IP)
	if !validAddr {
		return false
	}

	return peerAddr.Unmap() == target.Unmap()
}

func bindICMPToDevice(conn *icmp.PacketConn, isIPv6 bool, iface string) error {
	var packetConn net.PacketConn
	if isIPv6 {
		packetConn = conn.IPv6PacketConn().PacketConn
	} else {
		packetConn = conn.IPv4PacketConn().PacketConn
	}

	ipConn, ok := packetConn.(*net.IPConn)
	if !ok {
		slog.Warn(
			"bind ping socket got unexpected conn type",
			"iface",
			iface,
			"type",
			fmt.Sprintf("%T", packetConn),
		)

		return fmt.Errorf("%w: %T", errUnexpectedPacketConnType, packetConn)
	}

	syscallConn, err := ipConn.SyscallConn()
	if err != nil {
		slog.Warn("bind ping socket SyscallConn failed", "iface", iface, "err", err)

		return fmt.Errorf("bind ping socket: SyscallConn: %w", err)
	}

	var bindErr error
	controlErr := syscallConn.Control(func(fileDescriptor uintptr) {
		bindErr = unix.SetsockoptString(
			int(fileDescriptor),
			unix.SOL_SOCKET,
			unix.SO_BINDTODEVICE,
			iface,
		)
	})
	if controlErr != nil {
		slog.Warn("bind ping socket control failed", "iface", iface, "err", controlErr)

		return fmt.Errorf("bind ping socket for %q: %w", iface, controlErr)
	}

	if bindErr != nil {
		slog.Warn("bind ping socket SO_BINDTODEVICE failed", "iface", iface, "err", bindErr)

		return fmt.Errorf("setsockopt SO_BINDTODEVICE %q: %w", iface, bindErr)
	}

	return nil
}
