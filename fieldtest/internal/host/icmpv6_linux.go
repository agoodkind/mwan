//go:build linux

package host

// Linux raw ICMPv6 Packet Too Big probing and trap-meter flood generation
// across load-host network namespaces.
//
// Example:
//
//	SendAndVerifyICMPv6Error sends a Type 2 PTB from probe and verifies NPTv6
//	outer and quoted prefix translation in isp.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/ipv6"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	icmpv6Network        = "ip6:ipv6-icmp"
	icmpv6ReadBufferSize = 4096
	icmpv6DefaultTimeout = 5 * time.Second
	icmpv6PollSlice      = 100 * time.Millisecond
)

var (
	errICMPv6Timeout       = errors.New("timed out waiting for translated ICMPv6 Packet Too Big")
	errICMPv6InvalidFlood  = errors.New("ICMPv6 flood requires positive pps and duration")
	errICMPv6UnexpectedSrc = errors.New("raw ICMPv6 read returned non-IPAddr source")
)

// SendAndVerifyICMPv6Error sends one ICMPv6
// Packet Too Big (Type 2) from SendNS and waits
// in RecvNS until the translated outer and
// inner headers and RFC 4443 checksum match.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	icmpv6ErrorsAction (internal/tests/ovs/icmpv6_errors.go)
//
// What it does:
//  1. Builds the ICMPv6 Type 2 message with
//     quoted IPv6+UDP packet.
//  2. Opens raw ICMPv6 sockets in RecvNS and
//     SendNS and sends the PTB frame.
//  3. Reads from RecvNS until a matching-port
//     PTB arrives and validates translated
//     addresses, MTU, and checksum.
//
// Example:
//
//	Verifies outbound and inbound NPTv6 ICMPv6
//	error translation through OVS packet-trap.
func (h *LinuxHost) SendAndVerifyICMPv6Error(
	ctx context.Context,
	spec runner.ICMPv6ErrorSpec,
) error {
	payload, err := BuildICMPv6PacketTooBig(spec)
	if err != nil {
		h.logger.Error("build ICMPv6 Packet Too Big failed", "err", err)

		return fmt.Errorf("build ICMPv6 Packet Too Big: %w", err)
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = icmpv6DefaultTimeout
	}

	recvConn, recvP6, err := h.openRawICMPv6Socket(spec.RecvNS, spec.ExpectedDstIP)
	if err != nil {
		return err
	}
	defer recvConn.Close()

	sendConn, _, err := h.openRawICMPv6Socket(spec.SendNS, spec.SrcIP)
	if err != nil {
		return err
	}
	defer sendConn.Close()

	dstAddr := &net.IPAddr{IP: spec.DstIP.AsSlice(), Zone: ""}
	if _, err := sendConn.WriteToIP(payload, dstAddr); err != nil {
		h.logger.Error(
			"send ICMPv6 Packet Too Big failed",
			"ns",
			spec.SendNS,
			"dst",
			spec.DstIP,
			"err",
			err,
		)

		return fmt.Errorf("send ICMPv6 Packet Too Big from %s: %w", spec.SendNS, err)
	}

	return h.waitMatchingICMPv6Error(ctx, recvConn, recvP6, spec, timeout)
}

// SendICMPv6ErrorFlood sends ICMPv6 Packet Too
// Big frames from SendNS at pps for duration to
// exercise the gateway packet-trap rate meter.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	icmpv6ErrorsAction (internal/tests/ovs/icmpv6_errors.go)
//
// What it does:
//  1. Validates pps and duration and builds the
//     ICMPv6 Type 2 frame once.
//  2. Opens a raw ICMPv6 socket in SendNS and
//     transmits at pps until duration elapses
//     or ctx is canceled.
//
// Example:
//
//	Sending 2000 pps for 2s exceeds a 1000 pps
//	trap meter without disrupting offloaded
//	ordinary streams.
func (h *LinuxHost) SendICMPv6ErrorFlood(
	ctx context.Context,
	spec runner.ICMPv6ErrorSpec,
	pps int,
	duration time.Duration,
) error {
	if pps <= 0 || duration <= 0 {
		h.logger.Error(
			"invalid ICMPv6 flood parameters",
			"pps",
			pps,
			"duration",
			duration,
			"err",
			errICMPv6InvalidFlood,
		)

		return errICMPv6InvalidFlood
	}

	payload, err := BuildICMPv6PacketTooBig(spec)
	if err != nil {
		h.logger.Error("build ICMPv6 flood frame failed", "err", err)

		return fmt.Errorf("build ICMPv6 flood frame: %w", err)
	}

	sendConn, _, err := h.openRawICMPv6Socket(spec.SendNS, spec.SrcIP)
	if err != nil {
		return err
	}
	defer sendConn.Close()

	dstAddr := &net.IPAddr{IP: spec.DstIP.AsSlice(), Zone: ""}
	interval := time.Second / time.Duration(pps)
	if interval <= 0 {
		interval = time.Microsecond
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	timer := time.NewTimer(duration)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			h.logger.Error("ICMPv6 error flood canceled", "err", ctx.Err())

			return fmt.Errorf("ICMPv6 error flood canceled: %w", ctx.Err())
		case <-timer.C:
			return nil
		case <-ticker.C:
			if _, writeErr := sendConn.WriteToIP(payload, dstAddr); writeErr != nil {
				h.logger.Error(
					"write ICMPv6 flood frame failed",
					"ns",
					spec.SendNS,
					"dst",
					spec.DstIP,
					"err",
					writeErr,
				)

				return fmt.Errorf("write ICMPv6 flood frame from %s: %w", spec.SendNS, writeErr)
			}
		}
	}
}

func (h *LinuxHost) openRawICMPv6Socket(
	nsName string,
	bindIP netip.Addr,
) (*net.IPConn, *ipv6.PacketConn, error) {
	var created *net.IPConn
	var createdP6 *ipv6.PacketConn

	err := h.inNS(
		nsName,
		func() error {
			conn, listenErr := net.ListenIP(
				icmpv6Network,
				&net.IPAddr{IP: bindIP.AsSlice(), Zone: ""},
			)
			if listenErr != nil {
				h.logger.Error(
					"listen raw ICMPv6 socket failed",
					"ns",
					nsName,
					"ip",
					bindIP,
					"err",
					listenErr,
				)

				return fmt.Errorf(
					"listen %s %s in %s: %w",
					icmpv6Network,
					bindIP,
					nsName,
					listenErr,
				)
			}

			conn6 := ipv6.NewPacketConn(conn)
			if cmErr := conn6.SetControlMessage(ipv6.FlagDst, true); cmErr != nil {
				_ = conn.Close()
				h.logger.Error("enable ipv6 FlagDst on raw socket failed", "err", cmErr)

				return fmt.Errorf("enable ipv6 FlagDst: %w", cmErr)
			}

			created = conn
			createdP6 = conn6

			return nil
		},
	)
	if err != nil {
		return nil, nil, err
	}

	return created, createdP6, nil
}

func (h *LinuxHost) waitMatchingICMPv6Error(
	ctx context.Context,
	conn *net.IPConn,
	conn6 *ipv6.PacketConn,
	spec runner.ICMPv6ErrorSpec,
	timeout time.Duration,
) error {
	deadline := time.Now().Add(timeout)
	buf := make([]byte, icmpv6ReadBufferSize)
	var lastValidationErr error

	for {
		if ctx.Err() != nil {
			h.logger.Error("wait ICMPv6 Packet Too Big canceled", "err", ctx.Err())

			return fmt.Errorf("wait ICMPv6 Packet Too Big canceled: %w", ctx.Err())
		}

		now := time.Now()
		if !now.Before(deadline) {
			if lastValidationErr != nil {
				h.logger.Error(
					"ICMPv6 Packet Too Big validation failed before timeout",
					"err",
					lastValidationErr,
				)

				return fmt.Errorf("%w: last mismatch: %w", errICMPv6Timeout, lastValidationErr)
			}

			h.logger.Error(
				"timed out waiting for translated ICMPv6 Packet Too Big",
				"ns",
				spec.RecvNS,
				"err",
				errICMPv6Timeout,
			)

			return fmt.Errorf(
				"%w in %s for %s -> %s",
				errICMPv6Timeout,
				spec.RecvNS,
				spec.ExpectedSrcIP,
				spec.ExpectedDstIP,
			)
		}

		sliceDeadline := now.Add(icmpv6PollSlice)
		if sliceDeadline.After(deadline) {
			sliceDeadline = deadline
		}

		if err := conn.SetReadDeadline(sliceDeadline); err != nil {
			h.logger.Error("set raw ICMPv6 read deadline failed", "err", err)

			return fmt.Errorf("set raw ICMPv6 read deadline: %w", err)
		}

		readBytes, ctrlMsg, rawSrc, err := conn6.ReadFrom(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}

			h.logger.Error("read raw ICMPv6 socket failed", "ns", spec.RecvNS, "err", err)

			return fmt.Errorf("read raw ICMPv6 in %s: %w", spec.RecvNS, err)
		}

		if !MatchICMPv6PacketTooBigPorts(buf[:readBytes], spec) {
			continue
		}

		outerSrc, outerDst, err := extractOuterIPv6Addrs(rawSrc, ctrlMsg, spec.ExpectedDstIP)
		if err != nil {
			lastValidationErr = err

			continue
		}

		if err := ValidateICMPv6PacketTooBig(
			buf[:readBytes],
			outerSrc,
			outerDst,
			spec,
		); err != nil {
			lastValidationErr = err

			continue
		}

		return nil
	}
}

func extractOuterIPv6Addrs(
	rawSrc net.Addr,
	ctrlMsg *ipv6.ControlMessage,
	fallbackDst netip.Addr,
) (netip.Addr, netip.Addr, error) {
	ipAddr, matched := rawSrc.(*net.IPAddr)
	if !matched {
		return netip.Addr{}, netip.Addr{}, errICMPv6UnexpectedSrc
	}

	outerSrc, parsed := netip.AddrFromSlice(ipAddr.IP)
	if !parsed {
		return netip.Addr{}, netip.Addr{}, errICMPv6InvalidAddr
	}

	outerDst := fallbackDst
	if ctrlMsg != nil && len(ctrlMsg.Dst) > 0 {
		if dst, valid := netip.AddrFromSlice(ctrlMsg.Dst); valid {
			outerDst = dst.Unmap()
		}
	}

	return outerSrc.Unmap(), outerDst, nil
}
