//go:build linux

package host

// Linux multi-tuple UDP burst generator that opens distinct source-port UDP
// sockets inside a load-host network namespace to populate multiple OVS
// conntrack entries concurrently.
//
// Example:
//
//	SendMultiTupleUDP opens 20 UDP sockets on 10.0.0.2:43000..43019 in probe
//	and sends repeated bursts to 198.51.100.2:42500 so conntrack utilization
//	exceeds a configured alert threshold.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	multiTuplePayloadBytes = 64
	multiTupleMaxPort      = 65535
)

var errMultiTupleSpecInvalid = errors.New(
	"multi-tuple UDP spec requires SendNS, valid SrcIP and Dst, positive FlowCount and Repeat, and ports in 1..65535",
)

// SendMultiTupleUDP opens FlowCount UDP sockets
// in SendNS across BaseSrcPort..BaseSrcPort+FlowCount-1
// and sends Repeat bursts separated by Interval.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	cardAlertsAction (internal/tests/ovs/card_alerts.go)
//
// What it does:
//  1. Validates spec and opens FlowCount UDP
//     sockets bound to consecutive source ports
//     inside SendNS.
//  2. Sends Repeat bursts across all sockets,
//     waiting Interval between bursts.
//  3. Closes every socket before returning.
//
// Example:
//
//	Sending 20 flows repeated 15 times every
//	200ms populates 20 conntrack entries over 3s.
func (h *LinuxHost) SendMultiTupleUDP(
	ctx context.Context,
	spec runner.MultiTupleUDPSpec,
) error {
	if err := validateMultiTupleSpec(spec); err != nil {
		h.logger.Error("invalid multi-tuple UDP spec", "err", err)

		return err
	}

	conns, err := h.openMultiTupleSockets(ctx, spec)
	if err != nil {
		return err
	}
	defer closeUDPConns(conns)

	dstAddr := net.UDPAddrFromAddrPort(spec.Dst)
	payload := make([]byte, multiTuplePayloadBytes)

	for burst := range spec.Repeat {
		if ctx.Err() != nil {
			h.logger.Error("multi-tuple UDP burst canceled", "err", ctx.Err())

			return fmt.Errorf("multi-tuple UDP canceled: %w", ctx.Err())
		}

		for flowIdx, conn := range conns {
			binary.BigEndian.PutUint32(payload[0:4], uint32(burst))
			binary.BigEndian.PutUint32(payload[4:8], uint32(flowIdx))

			if _, writeErr := conn.WriteToUDP(payload, dstAddr); writeErr != nil {
				h.logger.Error(
					"send multi-tuple UDP failed",
					"ns",
					spec.SendNS,
					"burst",
					burst,
					"flow",
					flowIdx,
					"err",
					writeErr,
				)

				return fmt.Errorf(
					"send multi-tuple UDP burst %d flow %d from %s: %w",
					burst,
					flowIdx,
					spec.SendNS,
					writeErr,
				)
			}
		}

		if burst+1 < spec.Repeat && spec.Interval > 0 {
			if err := h.sleepContext(ctx, spec.Interval); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateMultiTupleSpec(spec runner.MultiTupleUDPSpec) error {
	if spec.SendNS == "" || !spec.SrcIP.IsValid() || !spec.Dst.IsValid() {
		return errMultiTupleSpecInvalid
	}

	if spec.FlowCount <= 0 || spec.Repeat <= 0 || spec.BaseSrcPort == 0 {
		return errMultiTupleSpecInvalid
	}

	if int(spec.BaseSrcPort)+spec.FlowCount-1 > multiTupleMaxPort {
		return errMultiTupleSpecInvalid
	}

	return nil
}

func (h *LinuxHost) openMultiTupleSockets(
	ctx context.Context,
	spec runner.MultiTupleUDPSpec,
) ([]*net.UDPConn, error) {
	conns := make([]*net.UDPConn, 0, spec.FlowCount)

	err := h.inNS(
		spec.SendNS,
		func() error {
			network := networkUDP4
			if spec.SrcIP.Is6() {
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

			for idx := range spec.FlowCount {
				srcPort := spec.BaseSrcPort + uint16(idx)
				bindAddr := netip.AddrPortFrom(spec.SrcIP, srcPort)

				packetConn, listenErr := listenCfg.ListenPacket(ctx, network, bindAddr.String())
				if listenErr != nil {
					h.logger.Error(
						"listen multi-tuple UDP socket failed",
						"ns",
						spec.SendNS,
						"addr",
						bindAddr,
						"err",
						listenErr,
					)

					return fmt.Errorf("listen %s in %s: %w", bindAddr, spec.SendNS, listenErr)
				}

				udpConn, ok := packetConn.(*net.UDPConn)
				if !ok {
					_ = packetConn.Close()

					return errNotUDPConn
				}

				conns = append(conns, udpConn)
			}

			return nil
		},
	)
	if err != nil {
		closeUDPConns(conns)

		return nil, err
	}

	return conns, nil
}

func closeUDPConns(conns []*net.UDPConn) {
	for _, conn := range conns {
		_ = conn.Close()
	}
}

func (h *LinuxHost) sleepContext(ctx context.Context, dur time.Duration) error {
	timer := time.NewTimer(dur)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		h.logger.Error("multi-tuple UDP wait canceled", "err", ctx.Err())

		return fmt.Errorf("multi-tuple UDP wait canceled: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}
