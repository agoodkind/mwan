// Package bgp provides pure-Go BGP session, internal
// speaker, policy, forwarding gate, and FIB logic.
package bgp

import (
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/core/bfd"
)

const (
	// BFDSingleHopPort is the UDP port for single-hop BFD.
	BFDSingleHopPort = 3784
	// AlertKindIBGPBFDDown identifies a non-UP internal BFD session.
	AlertKindIBGPBFDDown = "ibgp_bfd_down"
	// BFDStateUp is the normalized BFD state string for a healthy session.
	BFDStateUp = "UP"

	bfdMicrosPerMilli = uint32(time.Millisecond / time.Microsecond)
)

// BFDParamsFromTimers converts millisecond BFD timers
// into microsecond BFDPeerConfig settings for a peer.
//
// Callstack: bgp > [bfd params]
//
// Called by:
//
//	Speaker peer builders (speaker.go)
//
// What it does:
//  1. Returns nil when timers is nil.
//  2. Multiplies millisecond intervals by 1000 for
//     the speaker backend configuration.
//
// Example:
//
//	A 300ms transmit timer becomes 300000 micros.
func BFDParamsFromTimers(timers *bfd.Timers, port uint16, multihop bool) *BFDPeerConfig {
	if timers == nil {
		return nil
	}

	return &BFDPeerConfig{
		Enabled:             true,
		Port:                uint32(port),
		Multihop:            multihop,
		MinTxMicros:         timers.MinTxMillis * bfdMicrosPerMilli,
		MinRxMicros:         timers.MinRxMillis * bfdMicrosPerMilli,
		DetectionMultiplier: uint32(timers.Multiplier),
	}
}

// BFDPeerAddress attaches iface as the IPv6 zone for
// link-local unicast addresses that omit a zone.
//
// Callstack: bgp > speaker > [BFDPeerAddress]
//
// What it does:
//  1. Preserves addresses that are not IPv6 link-local
//     or already carry a zone, and adds iface otherwise.
//
// Example output for "fe80::1" and "eth0":
//
//	"fe80::1%eth0"
func BFDPeerAddress(address netip.Addr, iface string) netip.Addr {
	if address.Is6() && address.IsLinkLocalUnicast() && address.Zone() == "" && iface != "" {
		return address.WithZone(iface)
	}

	return address
}

// FormatBFDState strips the GoBGP enum prefix from a BFD
// session state string.
//
// Callstack: bgp > [FormatBFDState]
//
// What it does:
//  1. FormatBFDState removes the protobuf enum prefix
//     so callers receive a short status label.
//
// Example output for "BFD_SESSION_STATE_UP":
//
//	"UP"
func FormatBFDState(raw string) string {
	return strings.TrimPrefix(raw, "BFD_SESSION_STATE_")
}

// BFDAlertDiff lists peers that need BFD down alerts raised
// and peer addresses with alerts to resolve.
type BFDAlertDiff struct {
	Notify  []PeerState
	Resolve []string
}

// BFDAlertTracker tracks which peers have active BFD down
// alerts across successive peer state snapshots.
type BFDAlertTracker struct {
	alerted map[string]struct{}
}

// NewBFDAlertTracker returns an empty BFDAlertTracker.
//
// Callstack: bgp > [NewBFDAlertTracker]
//
// What it does:
//  1. NewBFDAlertTracker initializes an empty map
//     for tracking BFD down alerts across polls.
//
// Example state:
//
//	map[string]struct{}{}
func NewBFDAlertTracker() *BFDAlertTracker {
	return &BFDAlertTracker{
		alerted: make(map[string]struct{}),
	}
}

// Evaluate compares peers against previously alerted addresses
// and returns which peers to notify or resolve.
//
// Callstack: bgp > [Evaluate]
//
// What it does:
//  1. Evaluate raises alerts for newly down BFD
//     peers and resolves alerts for recovered peers.
//
// Example diff:
//
//	BFDAlertDiff{Resolve: []string{"192.0.2.1"}}
func (t *BFDAlertTracker) Evaluate(
	peers []PeerState,
	isActive func(addr string) bool,
) BFDAlertDiff {
	var diff BFDAlertDiff
	nextAlerted := make(map[string]struct{})
	seen := make(map[string]struct{}, len(peers))

	for _, peer := range peers {
		if peer.Address == "" {
			continue
		}

		seen[peer.Address] = struct{}{}
		if peer.BFDConfigured && peer.BFDState != BFDStateUp {
			nextAlerted[peer.Address] = struct{}{}
			diff.Notify = append(diff.Notify, peer)
		} else {
			_, wasAlerted := t.alerted[peer.Address]
			if wasAlerted || (isActive != nil && isActive(peer.Address)) {
				diff.Resolve = append(diff.Resolve, peer.Address)
			}
		}
	}

	for addr := range t.alerted {
		if _, stillPresent := seen[addr]; !stillPresent {
			diff.Resolve = append(diff.Resolve, addr)
		}
	}

	t.alerted = nextAlerted

	return diff
}
