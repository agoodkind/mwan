//go:build linux

package host

// Linux namespace wrapper for RunColdTCP that binds one TCP echo listener on
// spec.Dst inside every candidate ISP namespace and dials cold TCP sessions
// from spec.SendNS.
//
// Example:
//
//	RunColdTCP binds 2001:db8:22::2:48400 in both isp-a and isp-b, dials 20
//	TCP sessions from fd00:10::2 in probe, and returns per-ISP accepted counts
//	and any TCP reset failures.

import (
	"context"
	"net"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

// RunColdTCP binds TCP echo listeners in every
// target namespace and drives cold TCP sessions
// from spec.SendNS.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	newColdTCPDPHashAction (internal/tests/ovs/cold_tcp_dp_hash.go)
//
// Example:
//
//	Running 20 IPv6 sessions from probe across
//	isp-a and isp-b returns Succeeded=20,
//	ResetErrors=0, and per-ISP accepted counts.
func (h *LinuxHost) RunColdTCP(
	ctx context.Context,
	spec runner.ColdTCPSpec,
) (runner.ColdTCPReport, error) {
	if err := ValidateColdTCPSpec(spec); err != nil {
		h.logger.Error("invalid cold TCP spec", "err", err)

		return emptyColdTCPReport(), err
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

	targetListeners, closeListeners, err := h.listenColdTCPTargets(
		ctx,
		listenNetwork,
		listenAddr,
		spec,
	)
	if err != nil {
		return emptyColdTCPReport(), err
	}
	defer closeListeners()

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

	return RunColdTCPWithTransport(ctx, spec, targetListeners, runInSendNS, dialFn, h.logger)
}

func (h *LinuxHost) listenColdTCPTargets(
	ctx context.Context,
	network string,
	listenAddr netip.AddrPort,
	spec runner.ColdTCPSpec,
) ([]ColdTCPTargetListener, func(), error) {
	listeners := make([]ColdTCPTargetListener, 0, len(spec.Targets))
	closeAll := func() {
		for _, entry := range listeners {
			_ = entry.Listener.Close()
		}
	}

	for _, target := range spec.Targets {
		listener, err := h.listenTCPInNS(ctx, target.Namespace, network, listenAddr.String())
		if err != nil {
			closeAll()

			return nil, func() {}, err
		}

		listeners = append(
			listeners,
			ColdTCPTargetListener{
				Target:   target,
				Listener: listener,
			},
		)
	}

	return listeners, closeAll, nil
}
