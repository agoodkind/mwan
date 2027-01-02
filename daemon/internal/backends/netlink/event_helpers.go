package netlink

// Netlink event helpers translate kernel route updates into netif events and
// manage monitor retry delays.
//
// For example, observedRouteNextHops reads multipath next hops from a netlink
// route and resolves each link index to its interface name.

import (
	"context"
	"time"

	"goodkind.io/mwan/core/netstate"

	"github.com/vishvananda/netlink"
)

func sleepMonitorRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func routeUsesIndex(route netlink.Route, index int) bool {
	if route.LinkIndex == index {
		return true
	}

	for _, hop := range route.MultiPath {
		if hop != nil && hop.LinkIndex == index {
			return true
		}
	}

	return false
}

func observedRouteNextHops(route netlink.Route) []netstate.RouteNextHop {
	hops := make([]netstate.RouteNextHop, 0, len(route.MultiPath)+1)
	if route.LinkIndex != 0 {
		var hop netstate.RouteNextHop
		hop.LinkIndex = route.LinkIndex
		hop.Weight = 1
		if route.Gw != nil {
			hop.Via = route.Gw.String()
		}

		hops = append(hops, hop)
	}

	for _, next := range route.MultiPath {
		if next == nil {
			continue
		}

		var hop netstate.RouteNextHop
		hop.LinkIndex = next.LinkIndex
		hop.Weight = next.Hops + 1
		if next.Gw != nil {
			hop.Via = next.Gw.String()
		}

		hops = append(hops, hop)
	}

	for i := range hops {
		link, err := netlink.LinkByIndex(hops[i].LinkIndex)
		if err == nil && link.Attrs() != nil {
			hops[i].Dev = link.Attrs().Name
		}
	}

	return hops
}

func unknownEvent() netstate.Event {
	var event netstate.Event
	event.Kind = netstate.EvUnknown

	return event
}
