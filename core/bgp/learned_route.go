package bgp

import (
	"net/netip"
	"slices"

	"goodkind.io/mwan/core/bgpsession"
)

// CompareLearnedRoutes orders two learned routes by
// family, prefix, next hop, and peer address.
//
// Callstack: bgp > [learned routes]
//
// Called by:
//
//	LearnedRouteTable.Snapshot (learned_route.go)
//
// Calls:
//   - bgpsession.CompareLearnedRoutes (in bgpsession)
//
// What it does:
//  1. Delegates deterministic route ordering to the
//     shared bgpsession comparator.
//
// Example:
//
//	Snapshots sort IPv4 routes before IPv6 routes
//	and tie-break by prefix, next hop, and peer.
func CompareLearnedRoutes(left, right bgpsession.LearnedRoute) int {
	return bgpsession.CompareLearnedRoutes(left, right)
}

// LearnedRouteTable tracks accepted internal BGP best paths
// in memory and produces deterministic sorted snapshots.
type LearnedRouteTable struct {
	routes map[netip.Prefix]bgpsession.LearnedRoute
}

// NewLearnedRouteTable returns an empty LearnedRouteTable.
//
// Callstack: bgp > [NewLearnedRouteTable]
//
// What it does:
//  1. NewLearnedRouteTable initializes the prefix map
//     that stores routes learned from BGP peers.
//
// Example initial map:
//
//	map[netip.Prefix]bgpsession.LearnedRoute{}
func NewLearnedRouteTable() *LearnedRouteTable {
	return &LearnedRouteTable{
		routes: make(map[netip.Prefix]bgpsession.LearnedRoute),
	}
}

// Apply records an announced learned route or removes a
// withdrawn prefix. It returns true when the table changed.
//
// Callstack: bgp > [Apply]
//
// What it does:
//  1. Apply validates the route path and updates or
//     deletes the prefix entry in memory.
//
// Example change result:
//
//	true
func (t *LearnedRouteTable) Apply(path RoutePath) bool {
	if path.Family != RouteFamilyIPv4Unicast && path.Family != RouteFamilyIPv6Unicast {
		return false
	}

	if !path.PeerAddress.IsValid() || !path.Prefix.IsValid() {
		return false
	}

	if path.Prefix.Bits() == 0 {
		return false
	}

	prefix := path.Prefix.Masked()
	if path.Withdrawal {
		if _, exists := t.routes[prefix]; !exists {
			return false
		}

		delete(t.routes, prefix)

		return true
	}

	if !path.NextHop.IsValid() {
		return false
	}

	family := bgpsession.LearnedRouteFamilyIPv4
	if path.Family == RouteFamilyIPv6Unicast {
		family = bgpsession.LearnedRouteFamilyIPv6
	}

	standard, large := NormalizeCommunities(path.Communities, path.LargeCommunities)
	next := bgpsession.LearnedRoute{
		Family:           family,
		Prefix:           prefix,
		NextHop:          path.NextHop,
		Peer:             path.PeerAddress,
		Communities:      standard,
		LargeCommunities: large,
	}

	t.routes[prefix] = next

	return true
}

// WithdrawPeer removes every learned route originated by peer.
// It returns true when at least one route was removed.
//
// Callstack: bgp > [WithdrawPeer]
//
// What it does:
//  1. WithdrawPeer deletes all table entries that
//     have a Peer matching the supplied address.
//
// Example change result:
//
//	true
func (t *LearnedRouteTable) WithdrawPeer(peer netip.Addr) bool {
	if !peer.IsValid() {
		return false
	}

	changed := false

	for prefix, route := range t.routes {
		if route.Peer == peer {
			delete(t.routes, prefix)
			changed = true
		}
	}

	return changed
}

// Snapshot returns all stored learned routes sorted by
// CompareLearnedRoutes.
//
// Callstack: bgp > [Snapshot]
//
// What it does:
//  1. Copies all tracked learned routes into a new
//     slice and sorts them deterministically.
//
// Example empty result:
//
//	[]bgpsession.LearnedRoute{}
func (t *LearnedRouteTable) Snapshot() []bgpsession.LearnedRoute {
	if len(t.routes) == 0 {
		return nil
	}

	snapshot := make([]bgpsession.LearnedRoute, 0, len(t.routes))
	for _, route := range t.routes {
		snapshot = append(snapshot, route)
	}

	slices.SortFunc(snapshot, CompareLearnedRoutes)

	return snapshot
}
