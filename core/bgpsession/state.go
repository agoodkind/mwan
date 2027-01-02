package bgpsession

import (
	"cmp"
	"net/netip"
	"time"
)

// MaxSessionRejections limits the number of rejected
// prefixes a SessionState reports.
const MaxSessionRejections = 32

const (
	// LearnedRouteFamilyIPv4 identifies an IPv4 unicast
	// learned route.
	LearnedRouteFamilyIPv4 = "ipv4"
	// LearnedRouteFamilyIPv6 identifies an IPv6 unicast
	// learned route.
	LearnedRouteFamilyIPv6 = "ipv6"
)

// Rejection records one learned prefix with the reason
// the session did not install that prefix.
type Rejection struct {
	Prefix netip.Prefix
	Reason string
}

// SessionState is a snapshot of one external BGP
// session. FSMState stores the GoBGP finite state
// machine state name. UpSince is the zero time while
// the session is not established. Accepted,
// Advertised, and Retained are sorted. Retained lists
// the prefixes of kernel routes that the previous
// process installed. Rejected lists the most recent
// rejection last.
type SessionState struct {
	Name        string
	FSMState    string
	Established bool
	UpSince     time.Time
	Accepted    []netip.Prefix
	Advertised  []netip.Prefix
	Retained    []netip.Prefix
	Rejected    []Rejection
}

// LearnedRoute records one accepted internal BGP best
// path from a trusted internal router.
type LearnedRoute struct {
	Family           string
	Prefix           netip.Prefix
	NextHop          netip.Addr
	Peer             netip.Addr
	Communities      []Community
	LargeCommunities []LargeCommunity
}

// LearnedRouteSink receives deterministic snapshots of
// accepted internal BGP best paths whenever the
// learned route set changes.
type LearnedRouteSink interface {
	SetLearnedRoutes(routes []LearnedRoute)
}

// CompareLearnedRoutes defines deterministic ordering
// for LearnedRoute slices.
//
// Callstack: bgp > wanstate > [learned routes]
//
// Called by:
//
//	wanstate.Store.SetLearnedRoutes (learned_routes.go)
//	ibgp.Speaker.publishLearnedRoutes (speaker.go)
//
// What it does:
//  1. Orders routes by family, prefix address,
//     prefix length, next hop, and peer address.
//
// Example:
//
//	10.0.0.0/24 sorts before fd00:10::/48.
func CompareLearnedRoutes(left, right LearnedRoute) int {
	if order := cmp.Compare(left.Family, right.Family); order != 0 {
		return order
	}

	if order := left.Prefix.Addr().Compare(right.Prefix.Addr()); order != 0 {
		return order
	}

	if order := cmp.Compare(left.Prefix.Bits(), right.Prefix.Bits()); order != 0 {
		return order
	}

	if order := left.NextHop.Compare(right.NextHop); order != 0 {
		return order
	}

	return left.Peer.Compare(right.Peer)
}
