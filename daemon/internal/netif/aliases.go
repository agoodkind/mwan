package netif

import "goodkind.io/mwan/core/netstate"

type (
	// CurrentAddr is one address observed on an interface.
	CurrentAddr = netstate.CurrentAddr
	// CurrentRoute is one route observed via netlink.
	CurrentRoute = netstate.CurrentRoute
	// RouteNextHop is one next hop in a multipath route.
	RouteNextHop = netstate.RouteNextHop
	// CurrentNeighbor is one kernel neighbor entry.
	CurrentNeighbor = netstate.CurrentNeighbor
	// EventKind classifies a kernel netlink event.
	EventKind = netstate.EventKind
	// Event contains one parsed netlink update.
	Event = netstate.Event
	// Snapshot stores full observed state after a gap.
	Snapshot = netstate.Snapshot
)

const (
	// IFAFTemporary marks a temporary IPv6 address.
	IFAFTemporary = netstate.IFAFTemporary
	// IFAFNoDAD skips duplicate address detection.
	IFAFNoDAD = netstate.IFAFNoDAD
	// IFAFOptimistic marks an optimistic IPv6 address.
	IFAFOptimistic = netstate.IFAFOptimistic
	// IFAFDADFailed marks a failed duplicate address check.
	IFAFDADFailed = netstate.IFAFDADFailed
	// IFAFHomeAddress marks a Mobile IPv6 home address.
	IFAFHomeAddress = netstate.IFAFHomeAddress
	// IFAFDeprecated marks a deprecated address.
	IFAFDeprecated = netstate.IFAFDeprecated
	// IFAFTentative marks a tentative IPv6 address.
	IFAFTentative = netstate.IFAFTentative
	// IFAFPermanent marks a permanent static address.
	IFAFPermanent = netstate.IFAFPermanent
	// IFAFManageTempAddr manages temporary privacy addresses.
	IFAFManageTempAddr = netstate.IFAFManageTempAddr
	// IFAFNoPrefixRoute suppresses automatic prefix routes.
	IFAFNoPrefixRoute = netstate.IFAFNoPrefixRoute
	// IFAFMcAutoJoin enables multicast auto-join.
	IFAFMcAutoJoin = netstate.IFAFMcAutoJoin
	// IFAFStablePrivacy enables RFC 7217 stable privacy addresses.
	IFAFStablePrivacy = netstate.IFAFStablePrivacy

	// EvUnknown marks an unrecognized netlink event.
	EvUnknown = netstate.EvUnknown
	// EvRouteAdded fires when a route is added.
	EvRouteAdded = netstate.EvRouteAdded
	// EvRouteDeleted fires when a route is deleted.
	EvRouteDeleted = netstate.EvRouteDeleted
	// EvAddrAdded fires when an address is added.
	EvAddrAdded = netstate.EvAddrAdded
	// EvAddrDeleted fires when an address is deleted.
	EvAddrDeleted = netstate.EvAddrDeleted
	// EvLinkUp fires when a link transitions up.
	EvLinkUp = netstate.EvLinkUp
	// EvLinkDown fires when a link transitions down.
	EvLinkDown = netstate.EvLinkDown
	// EvResync delivers a full state snapshot.
	EvResync = netstate.EvResync
	// EvObservationStale marks incomplete state before resync.
	EvObservationStale = netstate.EvObservationStale
	// EvObservationFailed reports a monitor failure.
	EvObservationFailed = netstate.EvObservationFailed
	// EvUplinkReturned fires when a bridge uplink returns.
	EvUplinkReturned = netstate.EvUplinkReturned
	// EvNeighUpdated fires when a neighbor entry changes.
	EvNeighUpdated = netstate.EvNeighUpdated
	// EvNeighDeleted fires when a neighbor entry ends.
	EvNeighDeleted = netstate.EvNeighDeleted
)

// IsResolvedNeighborState reports whether a Linux
// neighbor state contains a usable link-layer address.
//
// It delegates Linux NUD bitmask classification to
// core/netstate.
//
// Example return value for NUD_REACHABLE:
//
//	true
func IsResolvedNeighborState(state int) bool {
	return netstate.IsResolvedNeighborState(state)
}
