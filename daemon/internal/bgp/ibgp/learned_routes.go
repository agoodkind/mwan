package ibgp

import (
	"context"
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"goodkind.io/mwan/daemon/internal/bgp"
)

// SetRouteSink attaches a sink that receives live
// snapshots of accepted internal BGP best paths.
//
// Callstack: start > runtime > [ibgp] > wanstate
//
// Called by:
//
//	BGPRunner.Start (service.go)
//
// Calls:
//   - publishLearnedRoutes (learned_routes.go)
//
// What it does:
//  1. Stores sink under the speaker mutex.
//  2. Publishes the current learned route snapshot
//     so dataplane readers see existing routes.
//
// Example:
//
//	Wiring wanstate.Store lets OVS and kernel
//	modules react to learned iBGP prefixes.
func (s *Speaker) SetRouteSink(sink bgp.LearnedRouteSink) {
	s.mu.Lock()
	s.routeSink = sink
	snapshot := s.snapshotLearnedRoutesLocked()
	s.mu.Unlock()

	if sink != nil {
		sink.SetLearnedRoutes(snapshot)
	}
}

func (s *Speaker) recordLearnedBestPaths(ctx context.Context, paths []*apiutil.Path) {
	if len(paths) == 0 {
		return
	}

	s.mu.Lock()
	if s.learnedRoutes == nil {
		s.learnedRoutes = make(map[netip.Prefix]bgp.LearnedRoute)
	}

	changed := false

	for _, path := range paths {
		if s.applyLearnedBestPathLocked(ctx, path) {
			changed = true
		}
	}

	sink := s.routeSink
	var snapshot []bgp.LearnedRoute
	if changed && sink != nil {
		snapshot = s.snapshotLearnedRoutesLocked()
	}

	s.mu.Unlock()

	if changed && sink != nil {
		sink.SetLearnedRoutes(snapshot)
	}
}

func (s *Speaker) applyLearnedBestPathLocked(
	ctx context.Context,
	path *apiutil.Path,
) bool {
	if path == nil || !learnedRouteFamily(path.Family) || path.Nlri == nil {
		return false
	}

	if !path.PeerAddress.IsValid() {
		return false
	}

	prefix, err := netip.ParsePrefix(path.Nlri.String())
	if err != nil {
		s.log.WarnContext(
			ctx,
			"ignore learned BGP route with invalid prefix",
			"peer",
			path.PeerAddress.String(),
			"error",
			err,
		)

		return false
	}

	if prefix.Bits() == 0 {
		return false
	}

	prefix = prefix.Masked()
	if path.Withdrawal {
		if _, exists := s.learnedRoutes[prefix]; !exists {
			return false
		}

		delete(s.learnedRoutes, prefix)

		return true
	}

	nextHop, err := bestPathNextHop(path)
	if err != nil {
		s.log.WarnContext(
			ctx,
			"ignore learned BGP route with invalid next hop",
			"peer",
			path.PeerAddress.String(),
			"prefix",
			prefix,
			"error",
			err,
		)

		return false
	}

	family := bgp.LearnedRouteFamilyIPv4
	if path.Family == bgppkt.RF_IPv6_UC {
		family = bgp.LearnedRouteFamilyIPv6
	}

	standard, large := bgp.ExtractCommunities(path.Attrs)
	s.learnedRoutes[prefix] = bgp.LearnedRoute{
		Family:           family,
		Prefix:           prefix,
		NextHop:          nextHop,
		Peer:             path.PeerAddress,
		Communities:      standard,
		LargeCommunities: large,
	}

	return true
}

func (s *Speaker) withdrawLearnedPeerRoutes(peer string) {
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil {
		return
	}

	s.mu.Lock()
	changed := false

	for prefix, route := range s.learnedRoutes {
		if route.Peer == peerAddr {
			delete(s.learnedRoutes, prefix)
			changed = true
		}
	}

	sink := s.routeSink
	var snapshot []bgp.LearnedRoute
	if changed && sink != nil {
		snapshot = s.snapshotLearnedRoutesLocked()
	}

	s.mu.Unlock()

	if changed && sink != nil {
		sink.SetLearnedRoutes(snapshot)
	}
}

func (s *Speaker) snapshotLearnedRoutesLocked() []bgp.LearnedRoute {
	if len(s.learnedRoutes) == 0 {
		return nil
	}

	routes := make([]bgp.LearnedRoute, 0, len(s.learnedRoutes))
	for _, route := range s.learnedRoutes {
		routes = append(routes, route)
	}

	return routes
}
