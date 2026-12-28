package runner

// BGP peer readiness verification before starting route
// monitoring and traffic in an MTU run (MWAN-876).
// Ensures every address family required by a test has an
// established BGP peer before WaitRoute and WatchRoute run.
//
// Example:
//
//	When a test requires 0.0.0.0/0 and ::/0, waitBGPEstablished
//	polls BGPStatus until both an IPv4 peer and an IPv6 peer
//	report Established with AllEstablished true.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"
)

const (
	bgpReadyTimeout = 30 * time.Second
	bgpAFIIPv4      = "ipv4"
	bgpAFIIPv6      = "ipv6"
)

var errBGPNotReady = errors.New("BGP peers did not establish for required routes")

func waitBGPEstablished(
	ctx context.Context,
	requiredRoutes []netip.Prefix,
	gatewayClient Gateway,
	logger *slog.Logger,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, bgpReadyTimeout)
	defer cancel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var lastStatus BGPStatus
	var lastErr error

	for {
		status, err := gatewayClient.BGPStatus(waitCtx)
		if err == nil {
			lastStatus = status
			if bgpPeersReadyForRoutes(status, requiredRoutes) {
				return nil
			}
		} else {
			lastErr = err
		}

		select {
		case <-waitCtx.Done():
			logger.Error(
				"BGP peers did not establish before traffic",
				"all_established",
				lastStatus.AllEstablished,
				"peers",
				len(lastStatus.Peers),
				"last_err",
				lastErr,
				"err",
				errBGPNotReady,
			)

			if lastErr != nil {
				return fmt.Errorf("%w: %w", errBGPNotReady, lastErr)
			}

			return errBGPNotReady
		case <-ticker.C:
		}
	}
}

func bgpPeersReadyForRoutes(status BGPStatus, requiredRoutes []netip.Prefix) bool {
	if !status.AllEstablished || len(status.Peers) == 0 {
		return false
	}

	var wantIPv4 bool
	var wantIPv6 bool

	for _, route := range requiredRoutes {
		if route.Addr().Is4() {
			wantIPv4 = true
		} else if route.Addr().Is6() {
			wantIPv6 = true
		}
	}

	var hasIPv4 bool
	var hasIPv6 bool

	for _, peer := range status.Peers {
		if !peer.Established {
			continue
		}

		if peerMatchesFamily(peer, true) {
			hasIPv4 = true
		}

		if peerMatchesFamily(peer, false) {
			hasIPv6 = true
		}
	}

	if wantIPv4 && !hasIPv4 {
		return false
	}

	if wantIPv6 && !hasIPv6 {
		return false
	}

	return true
}

func peerMatchesFamily(peer BGPPeerStatus, wantIPv4 bool) bool {
	if addr, err := netip.ParseAddr(peer.Address); err == nil {
		if wantIPv4 {
			return addr.Is4()
		}

		return addr.Is6()
	}

	if strings.EqualFold(peer.AFI, bgpAFIIPv4) {
		return wantIPv4
	}

	if strings.EqualFold(peer.AFI, bgpAFIIPv6) {
		return !wantIPv4
	}

	return false
}
