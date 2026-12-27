//go:build linux

package host

// Linux namespace wrapper for RunTCPChurn that binds a TCP echo and peer-port
// recorder inside the target ISP namespace and runs concurrent short-lived TCP
// dialers inside the client probe namespace.
//
// Example:
//
//	RunTCPChurn listens on 198.51.103.2:48100 in isp-a, dials 2048 concurrent
//	TCP connections from 10.0.0.2 in probe, and reports observed NAT ports and
//	any concurrent (srcIP, srcPort) collisions.

import (
	"context"
	"fmt"
	"net"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	networkTCP4 = "tcp4"
	networkTCP6 = "tcp6"
)

// RunTCPChurn runs a TCP echo and peer-port
// recorder in spec.RecvNS and drives concurrent
// short-lived TCP connections from spec.SendNS.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	connectionChurnAction (internal/tests/ovs/connection_churn.go)
//
// What it does:
//  1. Validates spec and opens a TCP listener on
//     spec.Dst inside spec.RecvNS.
//  2. Runs spec.Concurrency workers inside
//     spec.SendNS that dial spec.Dst from
//     spec.SrcIP with ephemeral source ports.
//  3. Returns connection counts, unique observed
//     NAT ports, private-IP leak counts, and
//     concurrent (srcIP, srcPort) collisions.
//
// Example:
//
//	Running 2048 connections across 32 workers
//	from probe to isp-a verifies every connection
//	arrives with 203.0.113.10 and zero collisions.
func (h *LinuxHost) RunTCPChurn(
	ctx context.Context,
	spec runner.TCPChurnSpec,
) (runner.TCPChurnReport, error) {
	if err := ValidateTCPChurnSpec(spec); err != nil {
		h.logger.Error("invalid TCP churn spec", "err", err)

		return emptyTCPChurnReport(), err
	}

	network := networkTCP4
	if spec.Dst.Addr().Is6() {
		network = networkTCP6
	}

	listener, err := h.listenTCPInNS(ctx, spec.RecvNS, network, spec.Dst.String())
	if err != nil {
		return emptyTCPChurnReport(), err
	}

	runInSendNS := func(action func() error) error {
		return h.inNS(spec.SendNS, action)
	}

	dialFn := func(dialCtx context.Context, timeout time.Duration) (net.Conn, error) {
		dialer := net.Dialer{
			Timeout:   timeout,
			LocalAddr: &net.TCPAddr{IP: spec.SrcIP.AsSlice(), Port: 0, Zone: ""},
		}

		return dialer.DialContext(dialCtx, network, spec.Dst.String())
	}

	return RunTCPChurnWithTransport(ctx, spec, listener, runInSendNS, dialFn, h.logger)
}

func (h *LinuxHost) listenTCPInNS(
	ctx context.Context,
	nsName string,
	network string,
	address string,
) (net.Listener, error) {
	var listener net.Listener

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
			listener, listenErr = listenCfg.Listen(ctx, network, address)
			if listenErr != nil {
				h.logger.Error(
					"listen TCP churn socket failed",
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

	return listener, nil
}
