package bgp

import "goodkind.io/mwan/core/forwarding"

// IsDeterminedStatus reports whether forwarding status has a
// concrete up or down verdict.
//
// Callstack: bgp > speaker > [IsDeterminedStatus]
//
// What it does:
//  1. Returns true only after forwarding checks finish
//     with StatusUp or StatusDown.
//
// Example input and result:
//
//	forwarding.StatusUp -> true
func IsDeterminedStatus(status forwarding.Status) bool {
	return status == forwarding.StatusUp || status == forwarding.StatusDown
}

// ForwardingActions specifies the speaker operations required
// after evaluating a forwarding status update.
type ForwardingActions struct {
	StartBGP        bool
	AddIPv4         []string
	DeleteIPv4      []string
	AddIPv6         []string
	DeleteIPv6      []string
	AddIPv4Peers    bool
	AddIPv6Peers    bool
	AddDynamicPeers bool
}

// ForwardingGate implements the forwarding-gated default route
// announcement state machine for the internal BGP speaker.
type ForwardingGate struct {
	bgpStarted     bool
	ipv4Determined bool
	ipv6Determined bool
	ipv4PeersAdded bool
	ipv6PeersAdded bool
	dynPeersAdded  bool
	announcing     bool
	announcingV4   bool
	announcingV6   bool
}

// NewForwardingGate returns an initialized gate.
//
// Callstack: start > bgp > [forwarding gate]
//
// Called by:
//
//	NewSpeaker (speaker.go)
//
// What it does:
//  1. Allocates a gate with BGP stopped, forwarding
//     undetermined, and no peers or prefixes added.
//
// Example:
//
//	Speaker startup creates one gate to track when
//	IPv4 and IPv6 peers and routes should announce.
func NewForwardingGate() *ForwardingGate {
	return &ForwardingGate{
		bgpStarted:     false,
		ipv4Determined: false,
		ipv6Determined: false,
		ipv4PeersAdded: false,
		ipv6PeersAdded: false,
		dynPeersAdded:  false,
		announcing:     false,
		announcingV4:   false,
		announcingV6:   false,
	}
}

// Announcing reports whether all configured families are
// currently announced.
//
// Callstack: bgp > [Announcing]
//
// What it does:
//  1. Announcing returns true when both IPv4 and IPv6
//     default routes are actively advertised.
//
// Example value:
//
//	true
func (g *ForwardingGate) Announcing() bool {
	return g.announcing
}

// AnnouncingV4 reports whether IPv4 prefixes are announced.
//
// Callstack: bgp > [AnnouncingV4]
//
// What it does:
//  1. AnnouncingV4 reports whether IPv4 default route
//     advertisement is currently active.
//
// Example value:
//
//	true
func (g *ForwardingGate) AnnouncingV4() bool {
	return g.announcingV4
}

// AnnouncingV6 reports whether IPv6 prefixes are announced.
//
// Callstack: bgp > [AnnouncingV6]
//
// What it does:
//  1. AnnouncingV6 reports whether IPv6 default route
//     advertisement is currently active.
//
// Example value:
//
//	false
func (g *ForwardingGate) AnnouncingV6() bool {
	return g.announcingV6
}

// Evaluate computes the speaker startup, RIB path, and peer
// registration actions for the given forwarding statuses.
// Path additions and withdrawals precede peer activation so
// GoBGP sends routes before its End-of-RIB marker.
//
// Example actions:
//
//	ForwardingActions{StartBGP: true, AddIPv4: []string{"0.0.0.0/0"}}
func (g *ForwardingGate) Evaluate(
	announce AnnounceConfig,
	ipv4 forwarding.Status,
	ipv6 forwarding.Status,
) ForwardingActions {
	var actions ForwardingActions

	updateV4 := IsDeterminedStatus(ipv4)
	updateV6 := IsDeterminedStatus(ipv6)
	if updateV4 {
		g.ipv4Determined = true
	}

	if updateV6 {
		g.ipv6Determined = true
	}

	if !g.ipv4Determined && !g.ipv6Determined {
		return actions
	}

	if !g.bgpStarted {
		actions.StartBGP = true
		g.bgpStarted = true
	}

	wantV4 := ipv4 == forwarding.StatusUp
	if updateV4 && len(announce.IPv4) > 0 && wantV4 != g.announcingV4 {
		if wantV4 {
			actions.AddIPv4 = append(actions.AddIPv4, announce.IPv4...)
		} else {
			actions.DeleteIPv4 = append(actions.DeleteIPv4, announce.IPv4...)
		}

		g.announcingV4 = wantV4
	}

	wantV6 := ipv6 == forwarding.StatusUp
	if updateV6 && len(announce.IPv6) > 0 && wantV6 != g.announcingV6 {
		if wantV6 {
			actions.AddIPv6 = append(actions.AddIPv6, announce.IPv6...)
		} else {
			actions.DeleteIPv6 = append(actions.DeleteIPv6, announce.IPv6...)
		}

		g.announcingV6 = wantV6
	}

	g.announcing = (len(announce.IPv4) == 0 || g.announcingV4) &&
		(len(announce.IPv6) == 0 || g.announcingV6) &&
		(len(announce.IPv4) > 0 || len(announce.IPv6) > 0)

	if g.ipv4Determined && !g.ipv4PeersAdded {
		actions.AddIPv4Peers = true
		g.ipv4PeersAdded = true
	}

	if g.ipv6Determined && !g.ipv6PeersAdded {
		actions.AddIPv6Peers = true
		g.ipv6PeersAdded = true
	}

	v4ReadyForDynamic := g.ipv4Determined || len(announce.IPv4) == 0
	v6ReadyForDynamic := g.ipv6Determined || len(announce.IPv6) == 0
	if v4ReadyForDynamic && v6ReadyForDynamic && !g.dynPeersAdded {
		actions.AddDynamicPeers = true
		g.dynPeersAdded = true
	}

	return actions
}

// MarkPeersAdded records that static and dynamic peers
// were already registered at startup.
//
// Callstack: start > bgp > [forwarding gate]
//
// Called by:
//
//	Speaker.Start (speaker.go)
//
// What it does:
//  1. Marks BGP started and marks IPv4, IPv6, and dynamic
//     peer groups as added so later readiness updates do
//     not register duplicate neighbors.
//
// Example:
//
//	When RequireReady is false, Speaker.Start adds every
//	configured peer immediately and calls MarkPeersAdded.
func (g *ForwardingGate) MarkPeersAdded() {
	g.bgpStarted = true
	g.ipv4PeersAdded = true
	g.ipv6PeersAdded = true
	g.dynPeersAdded = true
}
