package bgp

import (
	"errors"
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// SweepTimer is the cancellation handle returned when scheduling a stale-route
// sweep timer.
type SweepTimer interface {
	Stop() bool
}

type sweepTimer = SweepTimer

var errMissingNextHop = errors.New("missing next hop")

// BestPathNextHop extracts the next-hop IP address from a GoBGP path's
// MP_REACH_NLRI or NEXT_HOP attribute.
//
// Both the internal BGP speaker and external BGP session path handlers call
// BestPathNextHop when converting GoBGP best paths into kernel FIB events.
//
// Example:
//
//	A GoBGP path carrying MP_REACH_NLRI next hop 2001:db8::1 returns
//	2001:db8::1 for kernel route installation.
func BestPathNextHop(path *apiutil.Path) (netip.Addr, error) {
	for _, attribute := range path.Attrs {
		switch value := attribute.(type) {
		case *bgppkt.PathAttributeMpReachNLRI:
			if value.Nexthop.IsValid() {
				return value.Nexthop, nil
			}
		case *bgppkt.PathAttributeNextHop:
			if value.Value.IsValid() {
				return value.Value, nil
			}
		}
	}

	return netip.Addr{}, errMissingNextHop
}

func bestPathNextHop(path *apiutil.Path) (netip.Addr, error) {
	return BestPathNextHop(path)
}
