//go:build linux

package host

// Linux namespace wrapper for OpenActiveTCP that binds one TCP echo listener
// inside spec.RecvNS and opens long-lived TCP connections from spec.SendNS.
//
// Example:
//
//	OpenActiveTCP binds 198.51.100.2:48500 in isp, dials 8 TCP connections
//	from 10.0.0.2 in probe, and keeps them open for repeated ProbeEcho calls.

import (
	"context"
	"net"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

// OpenActiveTCP binds a TCP echo listener in
// spec.RecvNS and opens spec.Connections
// long-lived TCP connections from spec.SendNS.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	newCTFlushActiveTCPAction (internal/tests/ovs/ct_flush_active_tcp.go)
//
// Example:
//
//	Opening 8 IPv4 TCP connections from probe to
//	isp returns an ActiveTCPPool ready for
//	ProbeEcho before and after lease rotation.
func (h *LinuxHost) OpenActiveTCP(
	ctx context.Context,
	spec runner.ActiveTCPSpec,
) (*runner.ActiveTCPHandle, error) {
	if err := ValidateActiveTCPSpec(spec); err != nil {
		h.logger.Error("invalid active TCP spec", "err", err)

		return nil, err
	}

	dialNetwork := networkTCP4
	if spec.Dst.Addr().Is6() {
		dialNetwork = networkTCP6
	}

	listenAddr := spec.Dst
	if spec.ListenAddr.IsValid() {
		listenAddr = spec.ListenAddr
	}

	listenNetwork := networkTCP4
	if listenAddr.Addr().Is6() {
		listenNetwork = networkTCP6
	}

	listener, err := h.listenTCPInNS(ctx, spec.RecvNS, listenNetwork, listenAddr.String())
	if err != nil {
		return nil, err
	}

	runInSendNS := func(action func() error) error {
		return h.inNS(spec.SendNS, action)
	}

	dialFn := func(
		dialCtx context.Context,
		srcPort uint16,
		timeout time.Duration,
	) (net.Conn, error) {
		dialer := net.Dialer{
			Timeout:   timeout,
			LocalAddr: &net.TCPAddr{IP: spec.SrcIP.AsSlice(), Port: int(srcPort), Zone: ""},
		}

		return dialer.DialContext(dialCtx, dialNetwork, spec.Dst.String())
	}

	return OpenActiveTCPWithTransport(ctx, spec, listener, runInSendNS, dialFn, h.logger)
}
