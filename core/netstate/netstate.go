// Package netstate defines pure-Go observed network
// interface state types shared between kernel monitors
// and wanstate.
package netstate

import "time"

// CurrentAddr is one address present on an interface,
// as observed via kernel netlink.
type CurrentAddr struct {
	CIDR              string
	Family            string
	Flags             int
	Scope             int
	PreferredLifetime int
	ValidLifetime     int
	ObservedAt        time.Time
	Origin            string
}

// IFA_F_* flag constants from linux/if_addr.h.
const (
	IFAFTemporary      = 0x01
	IFAFNoDAD          = 0x02
	IFAFOptimistic     = 0x04
	IFAFDADFailed      = 0x08
	IFAFHomeAddress    = 0x10
	IFAFDeprecated     = 0x20
	IFAFTentative      = 0x40
	IFAFPermanent      = 0x80
	IFAFManageTempAddr = 0x100
	IFAFNoPrefixRoute  = 0x200
	IFAFMcAutoJoin     = 0x400
	IFAFStablePrivacy  = 0x800
)

// CurrentRoute records the route fields returned by
// Linux netlink.
type CurrentRoute struct {
	Family   string
	Dest     string
	Via      string
	Dev      string
	TableID  int
	Protocol int
	Metric   int
	Scope    int
	Type     int
	NextHops []RouteNextHop
}

// RouteNextHop records one kernel next hop in a
// multipath route.
type RouteNextHop struct {
	Via       string
	Dev       string
	LinkIndex int
	Weight    int
}

// CurrentNeighbor records one kernel neighbor entry
// on a watched interface.
type CurrentNeighbor struct {
	Family       string
	IP           string
	HardwareAddr string
	State        int
}

// Linux neighbor NUD_* state bitmask constants from
// linux/neighbour.h.
const (
	NUDIncomplete = 0x01
	NUDReachable  = 0x02
	NUDStale      = 0x04
	NUDDelay      = 0x08
	NUDProbe      = 0x10
	NUDFailed     = 0x20
	NUDPermanent  = 0x80

	resolvedNUDMask = NUDReachable |
		NUDStale |
		NUDDelay |
		NUDProbe |
		NUDPermanent
	unresolvedNUDMask = NUDIncomplete | NUDFailed
)

// IsResolvedNeighborState reports whether a Linux
// neighbor state contains a usable link-layer address.
//
// Callstack: netif > wanstate > [neighbor state]
//
// Called by:
//
//	wanstate.resolvedNeighborMap (neighbors.go)
//	netif.ResolvedNeighborMAC (neighbor.go)
//
// What it does:
//  1. Checks that state sets at least one resolved
//     NUD bit and clears both incomplete and failed
//     NUD bits.
//
// Example:
//
//	State NUD_REACHABLE returns true; state
//	NUD_INCOMPLETE returns false.
func IsResolvedNeighborState(state int) bool {
	return state&resolvedNUDMask != 0 && state&unresolvedNUDMask == 0
}

// EventKind classifies a kernel netlink event.
type EventKind int

const (
	// EvUnknown is emitted when a netlink update did
	// not match any known pattern for the watched
	// interface.
	EvUnknown EventKind = iota
	// EvRouteAdded fires when a route via the watched
	// interface is added.
	EvRouteAdded
	// EvRouteDeleted fires when a route via the
	// watched interface is removed.
	EvRouteDeleted
	// EvAddrAdded fires when an address is added on
	// the watched interface.
	EvAddrAdded
	// EvAddrDeleted fires when an address is removed
	// from the watched interface.
	EvAddrDeleted
	// EvLinkUp fires when the watched interface
	// transitions to UP or LOWER_UP.
	EvLinkUp
	// EvLinkDown fires when the watched interface goes
	// administratively or operationally down.
	EvLinkDown
	// EvResync reports a complete kernel snapshot
	// after observation gaps.
	EvResync
	// EvObservationStale reports incomplete state
	// before resynchronization.
	EvObservationStale
	// EvObservationFailed reports a subscription or
	// snapshot failure.
	EvObservationFailed
	// EvUplinkReturned fires when a watched bridge
	// port returns to operational state after down.
	EvUplinkReturned
	// EvNeighUpdated fires when a neighbor entry on
	// the interface changes.
	EvNeighUpdated
	// EvNeighDeleted fires when a neighbor entry on
	// the interface ends.
	EvNeighDeleted
)

const stateUnknown = "unknown"

// String returns the stable log name for an event
// kind.
//
// Callstack: netif > [event kind] > log
//
// Called by:
//
//	Netlink monitor and watcher logs.
//
// What it does:
//  1. Maps each EventKind constant to its hyphenated
//     log token.
//
// Example:
//
//	EvLinkUp.String() returns "link-up".
func (k EventKind) String() string {
	switch k {
	case EvUnknown:
		return stateUnknown
	case EvRouteAdded:
		return "route-added"
	case EvRouteDeleted:
		return "route-deleted"
	case EvAddrAdded:
		return "addr-added"
	case EvAddrDeleted:
		return "addr-deleted"
	case EvLinkUp:
		return "link-up"
	case EvLinkDown:
		return "link-down"
	case EvResync:
		return "resync"
	case EvObservationStale:
		return "observation-stale"
	case EvObservationFailed:
		return "observation-failed"
	case EvUplinkReturned:
		return "uplink-returned"
	case EvNeighUpdated:
		return "neigh-updated"
	case EvNeighDeleted:
		return "neigh-deleted"
	}

	return stateUnknown
}

// Event contains one parsed netlink update for a
// watched interface. Resync events include a complete
// Snapshot.
type Event struct {
	Kind                 EventKind
	Family               string
	Iface                string
	ConnectionID         string
	ActualIface          string
	IfIndex              int
	ObservedAt           time.Time
	Reason               string
	SnapshotReplay       bool
	Dest                 string
	Via                  string
	Dev                  string
	TableID              int
	Protocol             int
	Metric               int
	Scope                int
	Type                 int
	NextHops             []RouteNextHop
	CIDR                 string
	Flags                int
	PreferredLifetime    int
	ValidLifetime        int
	Origin               string
	NeighborIP           string
	NeighborHardwareAddr string
	NeighborState        int
	Snapshot             *Snapshot
}

// Snapshot is the observed link, address, route, and
// neighbor state after a gap.
type Snapshot struct {
	ConnectionID string
	Iface        string
	ActualIface  string
	IfIndex      int
	LinkUp       bool
	Addresses    []CurrentAddr
	Routes       []CurrentRoute
	Neighbors    []CurrentNeighbor
	ObservedAt   time.Time
}
