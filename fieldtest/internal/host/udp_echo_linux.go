//go:build linux

package host

// Linux namespace wrapper for RunUDPEchoBurst that binds a UDP echo responder
// inside the target ISP namespace and runs concurrent short-lived UDP echo
// clients inside the probe namespace.
//
// Example:
//
//	RunUDPEchoBurst listens on 198.51.100.2:48300 in isp, runs 64 workers in
//	probe cycling source ports 10000..64999 for 15 seconds, and returns the
//	attempted, replied, timed-out, and replies-per-second totals.

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

// RunUDPEchoBurst starts a UDP echo responder in
// spec.RecvNS and drives concurrent two-way UDP
// exchanges from spec.SendNS for spec.Duration.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runUnidirUDPBurstAndVerifyLogs (internal/tests/ovs/unidir_udp_freeze.go)
//
// What it does:
//  1. Validates spec and binds a UDP listener on
//     spec.Dst inside spec.RecvNS.
//  2. Spawns spec.Concurrency workers inside
//     spec.SendNS cycling source ports across
//     BaseSrcPort..MaxSrcPort for spec.Duration.
//  3. Returns Attempted, Replied, TimedOut, and
//     RepliesPerSec.
//
// Example:
//
//	Running 64 workers for 15 seconds between
//	probe and isp exercises two-way UDP conntrack
//	offload turnover without leaving open sockets.
func (h *LinuxHost) RunUDPEchoBurst(
	ctx context.Context,
	spec runner.UDPEchoBurstSpec,
) (runner.UDPEchoBurstReport, error) {
	if err := ValidateUDPEchoBurstSpec(spec); err != nil {
		h.logger.Error("invalid UDP echo burst spec", "err", err)

		return emptyUDPEchoBurstReport(), err
	}

	dialNetwork := networkUDP4
	if spec.Dst.Addr().Is6() {
		dialNetwork = networkUDP6
	}

	listenAddr := spec.Dst
	if spec.ListenAddr.IsValid() {
		listenAddr = spec.ListenAddr
	}

	listenNetwork := networkUDP4
	if listenAddr.Addr().Is6() {
		listenNetwork = networkUDP6
	}

	recvNamespaces := make([]string, 0, 1+len(spec.ExtraRecvNS))
	recvNamespaces = append(recvNamespaces, spec.RecvNS)
	recvNamespaces = append(recvNamespaces, spec.ExtraRecvNS...)

	serverConns := make([]net.PacketConn, 0, len(recvNamespaces))
	for _, recvNS := range recvNamespaces {
		serverConn, err := h.listenUDPInNS(ctx, recvNS, listenNetwork, listenAddr.String())
		if err != nil {
			for _, openConn := range serverConns {
				_ = openConn.Close()
			}

			return emptyUDPEchoBurstReport(), err
		}

		serverConns = append(serverConns, serverConn)
	}

	runInSendNS := func(action func() error) error {
		return h.inNS(spec.SendNS, action)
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

	openClientFn := func(clientCtx context.Context, srcPort uint16) (net.PacketConn, error) {
		bindAddr := netip.AddrPortFrom(spec.SrcIP, srcPort)

		return listenCfg.ListenPacket(clientCtx, dialNetwork, bindAddr.String())
	}

	dstAddr := net.UDPAddrFromAddrPort(spec.Dst)

	return RunUDPEchoBurstWithTransports(
		ctx,
		spec,
		serverConns,
		runInSendNS,
		openClientFn,
		dstAddr,
		h.logger,
	)
}

func (h *LinuxHost) listenUDPInNS(
	ctx context.Context,
	nsName string,
	network string,
	address string,
) (net.PacketConn, error) {
	var conn net.PacketConn

	err := h.inNS(
		nsName,
		func() error {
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

			var listenErr error
			conn, listenErr = listenCfg.ListenPacket(ctx, network, address)
			if listenErr != nil {
				h.logger.Error(
					"listen UDP echo burst socket failed",
					"ns",
					nsName,
					"addr",
					address,
					"err",
					listenErr,
				)

				return fmt.Errorf("listen %s in %s: %w", address, nsName, listenErr)
			}

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	return conn, nil
}
