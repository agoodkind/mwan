package bgp

import (
	"cmp"
	"net/netip"
	"slices"

	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

const (
	// LearnedRouteFamilyIPv4 identifies an IPv4 unicast learned route.
	LearnedRouteFamilyIPv4 = "ipv4"
	// LearnedRouteFamilyIPv6 identifies an IPv6 unicast learned route.
	LearnedRouteFamilyIPv6 = "ipv6"

	communityValueMask = 0xffff
)

// LearnedRoute records one accepted internal BGP best path from a trusted
// internal router.
type LearnedRoute struct {
	Family           string
	Prefix           netip.Prefix
	NextHop          netip.Addr
	Peer             netip.Addr
	Communities      []Community
	LargeCommunities []LargeCommunity
}

// LearnedRouteSink receives deterministic snapshots of accepted internal BGP
// best paths whenever the learned route set changes.
type LearnedRouteSink interface {
	SetLearnedRoutes(routes []LearnedRoute)
}

// ExtractCommunities reads RFC 1997 standard and
// RFC 8092 large communities from BGP attributes.
//
// Callstack: bgp > ibgp > [communities]
//
// Called by:
//
//	ibgp.Speaker.applyLearnedBestPathLocked
//	(learned_routes.go)
//
// What it does:
//  1. Extracts all standard 32-bit communities
//     and 96-bit large communities from attrs.
//  2. Sorts and deduplicates both slices so
//     route snapshots compare deterministically.
//
// Example:
//
//	Attributes carrying 65000:2 and 65000:1
//	return [65000:1, 65000:2].
func ExtractCommunities(
	attrs []bgppkt.PathAttributeInterface,
) ([]Community, []LargeCommunity) {
	var standard []Community
	var large []LargeCommunity

	for _, attr := range attrs {
		switch typed := attr.(type) {
		case *bgppkt.PathAttributeCommunities:
			for _, raw := range typed.Value {
				standard = append(
					standard,
					Community{
						ASN:   uint16(raw >> communityASNShift),
						Value: uint16(raw & communityValueMask),
					},
				)
			}
		case *bgppkt.PathAttributeLargeCommunities:
			for _, value := range typed.Values {
				if value == nil {
					continue
				}

				large = append(
					large,
					LargeCommunity{
						GlobalAdmin: value.ASN,
						LocalData1:  value.LocalData1,
						LocalData2:  value.LocalData2,
					},
				)
			}
		}
	}

	slices.SortFunc(standard, compareCommunity)
	standard = slices.Compact(standard)

	slices.SortFunc(large, compareLargeCommunity)
	large = slices.Compact(large)

	return standard, large
}

// CompareLearnedRoutes orders two learned routes
// deterministically for snapshot comparison.
//
// Callstack: wanstate > [learned routes] > sort
//
// Called by:
//
//	wanstate.Store.SetLearnedRoutes
//	(learned_routes.go)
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

func compareCommunity(left, right Community) int {
	if order := cmp.Compare(left.ASN, right.ASN); order != 0 {
		return order
	}

	return cmp.Compare(left.Value, right.Value)
}

func compareLargeCommunity(left, right LargeCommunity) int {
	if order := cmp.Compare(left.GlobalAdmin, right.GlobalAdmin); order != 0 {
		return order
	}

	if order := cmp.Compare(left.LocalData1, right.LocalData1); order != 0 {
		return order
	}

	return cmp.Compare(left.LocalData2, right.LocalData2)
}
