//go:build linux

package host

// TCP connectivity probe checks whether a gateway
// port accepts or drops connections from a given
// load-host network namespace and source address.
//
// Example:
//
//	ProbeTCPConnect dials 10.0.0.1:22 from probe
//	and returns connected=false when nftables
//	drops unsolicited SSH on data ports.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const defaultTCPProbeTimeout = 2 * time.Second

var (
	errInvalidProbeSrcIP  = errors.New("TCP probe requires a valid source IP")
	errInvalidProbeTarget = errors.New("TCP probe requires a valid target address and port")
)

// ProbeTCPConnect dials target from inside nsName
// bound to srcIP and reports whether a TCP
// handshake completed within timeout.
//
// Callstack: cli > runner > tests > [host]
//
// Called by:
//
//	verifyCardHostFirewallAction (ops/card_host_firewall.go)
//
// What it does:
//  1. Validates srcIP and target and applies a
//     default timeout when timeout <= 0.
//  2. Enters nsName and dials target with TCP
//     bound to srcIP.
//  3. Returns (true, nil) on successful connect
//     and (false, nil) when the connection fails
//     or times out.
//
// Example:
//
//	Dialing 10.0.0.1:22 from probe returns false
//	when BlueField-2 drops SSH on data ports.
func (h *LinuxHost) ProbeTCPConnect(
	ctx context.Context,
	nsName string,
	srcIP netip.Addr,
	target netip.AddrPort,
	timeout time.Duration,
) (bool, error) {
	if !srcIP.IsValid() {
		return false, errInvalidProbeSrcIP
	}

	if !target.IsValid() || target.Port() == 0 {
		return false, errInvalidProbeTarget
	}

	if timeout <= 0 {
		timeout = defaultTCPProbeTimeout
	}

	network := networkTCP4
	if target.Addr().Is6() {
		network = networkTCP6
	}

	connected := false

	err := h.inNS(
		nsName,
		func() error {
			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			dialer := net.Dialer{
				Timeout:   timeout,
				LocalAddr: &net.TCPAddr{IP: srcIP.AsSlice(), Port: 0, Zone: ""},
			}

			conn, dialErr := dialer.DialContext(dialCtx, network, target.String())
			if dialErr != nil {
				return nil
			}

			connected = true
			_ = conn.Close()

			return nil
		},
	)
	if err != nil {
		h.logger.Error(
			"TCP probe namespace switch failed",
			"ns",
			nsName,
			"target",
			target,
			"err",
			err,
		)

		return false, fmt.Errorf("probe TCP %s from %s: %w", target, nsName, err)
	}

	return connected, nil
}
