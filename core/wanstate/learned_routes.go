package wanstate

import (
	"slices"

	"goodkind.io/mwan/core/bgpsession"
)

func cloneLearnedRoutes(routes []bgpsession.LearnedRoute) []bgpsession.LearnedRoute {
	if len(routes) == 0 {
		return nil
	}

	copied := make([]bgpsession.LearnedRoute, len(routes))
	for idx, route := range routes {
		copied[idx] = bgpsession.LearnedRoute{
			Family:           route.Family,
			Prefix:           route.Prefix.Masked(),
			NextHop:          route.NextHop,
			Peer:             route.Peer,
			Communities:      slices.Clone(route.Communities),
			LargeCommunities: slices.Clone(route.LargeCommunities),
		}
	}

	slices.SortFunc(copied, bgpsession.CompareLearnedRoutes)

	return copied
}

func learnedRoutesEqual(left, right []bgpsession.LearnedRoute) bool {
	if len(left) != len(right) {
		return false
	}

	for idx := range left {
		if left[idx].Family != right[idx].Family ||
			left[idx].Prefix != right[idx].Prefix ||
			left[idx].NextHop != right[idx].NextHop ||
			left[idx].Peer != right[idx].Peer ||
			!slices.Equal(left[idx].Communities, right[idx].Communities) ||
			!slices.Equal(left[idx].LargeCommunities, right[idx].LargeCommunities) {
			return false
		}
	}

	return true
}

// SetLearnedRoutes replaces the live internal BGP
// route snapshot and notifies listeners on change.
//
// Callstack: bgp > ibgp > [wanstate] > controller
//
// Called by:
//
//	ibgp.Speaker.publishLearnedRoutes (speaker.go)
//
// Calls:
//   - cloneLearnedRoutes (learned_routes.go)
//   - learnedRoutesEqual (learned_routes.go)
//
// What it does:
//  1. Deep-clones and sorts routes canonically.
//  2. Skips notification when the snapshot matches
//     the previously stored route list.
//  3. Invokes the registered listener outside the
//     store lock when the route list changed.
//
// Example:
//
//	Learning 10.20.0.0/24 with community 65000:1
//	updates the snapshot and wakes reconciliation.
func (s *Store) SetLearnedRoutes(routes []bgpsession.LearnedRoute) {
	copied := cloneLearnedRoutes(routes)

	s.mu.Lock()
	if learnedRoutesEqual(s.learnedRoutes, copied) {
		s.mu.Unlock()

		return
	}

	s.learnedRoutes = copied
	listener := s.learnedRoutesListener
	s.mu.Unlock()

	if listener != nil {
		listener()
	}
}

// LearnedRoutes returns a cloned snapshot of all
// accepted internal BGP best paths.
//
// Callstack: controller > dataplane > [wanstate]
//
// Called by:
//
//	OVS and kernel steering modules
//
// Calls:
//   - cloneLearnedRoutes (learned_routes.go)
//
// What it does:
//  1. Reads the current learned route list under
//     the store read lock and returns a deep copy.
//
// Example:
//
//	A reconcile pass reads [10.20.0.0/24 via
//	10.0.0.2] without holding the store lock.
func (s *Store) LearnedRoutes() []bgpsession.LearnedRoute {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return cloneLearnedRoutes(s.learnedRoutes)
}

// SetLearnedRoutesListener registers a callback
// invoked after learned BGP routes change.
//
// Callstack: start > runtime > [wanstate]
//
// Called by:
//
//	BGPRunner.Start (service.go)
//
// What it does:
//  1. Stores listener under the write lock so
//     future route changes request a reconcile.
//
// Example:
//
//	Daemon startup wires RequestReconcile so OVS
//	and kernel modules react to new iBGP routes.
func (s *Store) SetLearnedRoutesListener(listener func()) {
	s.mu.Lock()
	s.learnedRoutesListener = listener
	s.mu.Unlock()
}
