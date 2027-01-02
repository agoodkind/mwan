package netif

import (
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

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
	// RouteSpec defines one kernel routing table entry.
	RouteSpec = netstate.RouteSpec
	// OwnedLinkStatus reports link reconciliation state.
	OwnedLinkStatus = netstate.OwnedLinkStatus
	// OwnedLinkResult records one connection's link result.
	OwnedLinkResult = netstate.OwnedLinkResult
	// OwnedLinkPreparer prepares an owned link before UP.
	OwnedLinkPreparer = netstate.OwnedLinkPreparer
	// NPTEdgeRequest authorizes a provider edge address.
	NPTEdgeRequest = netstate.NPTEdgeRequest
	// NPTEdgeRecord stores a verified provider edge record.
	NPTEdgeRecord = netstate.NPTEdgeRecord
	// SysctlRunner reads and writes kernel sysctl keys.
	SysctlRunner = netstate.SysctlRunner
	// DelegatedPrefix records a DHCPv6-PD prefix.
	DelegatedPrefix = netstate.DelegatedPrefix
	// DelegatedAddress records a DHCPv6 IA_NA address.
	DelegatedAddress = netstate.DelegatedAddress
	// DHCPv6PDLease retains DHCPv6 protocol metadata.
	DHCPv6PDLease = netstate.DHCPv6PDLease
	// DHCPv6PDStore publishes MWAN-owned DHCPv6 leases.
	DHCPv6PDStore = netstate.DHCPv6PDStore
	// HealthStates maps WAN IDs to health verdict strings.
	HealthStates = netstate.HealthStates
	// TierMember pairs a WAN key with its steering tier.
	TierMember = netstate.TierMember
	// DesiredRule defines one Linux ip rule entry.
	DesiredRule = netstate.DesiredRule
	// RuleEvent records one policy rule netlink event.
	RuleEvent = netstate.RuleEvent
	// OwnedRoute is one main-table route for a connection.
	OwnedRoute = netstate.OwnedRoute
	// OwnedAddressLifetime stores address lifetimes.
	OwnedAddressLifetime = netstate.OwnedAddressLifetime
	// RecordedRetention selects kept journaled objects.
	RecordedRetention = netstate.RecordedRetention
	// OwnedStaticPruneError reports a prune failure.
	OwnedStaticPruneError = netstate.OwnedStaticPruneError
	// LeaseProtocol identifies DHCPv4 or DHCPv6 leases.
	LeaseProtocol = netstate.LeaseProtocol
	// LeaseState classifies DHCPv4 state transitions.
	LeaseState = netstate.LeaseState
	// LeaseRoute stores one route from a DHCPv4 ACK.
	LeaseRoute = netstate.LeaseRoute
	// LeaseInfo stores one snapshot of DHCPv4 state.
	LeaseInfo = netstate.LeaseInfo
	// DHCPConfig configures a DHCPv4 client session.
	DHCPConfig = netstate.DHCPConfig
	// DHCPv6PDConfig configures a DHCPv6 client session.
	DHCPv6PDConfig = netstate.DHCPv6PDConfig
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

	// OwnedLinkReady marks a link present with applied settings.
	OwnedLinkReady = netstate.OwnedLinkReady
	// OwnedLinkWaiting marks a required absent link.
	OwnedLinkWaiting = netstate.OwnedLinkWaiting
	// OwnedLinkPendingRename marks a link awaiting rename.
	OwnedLinkPendingRename = netstate.OwnedLinkPendingRename
	// OwnedLinkFailed marks a failed link operation.
	OwnedLinkFailed = netstate.OwnedLinkFailed
	// OwnedLinkRemoved marks a deleted stale virtual link.
	OwnedLinkRemoved = netstate.OwnedLinkRemoved

	// TunnelEndpointRouteProtocol marks tunnel endpoint routes.
	TunnelEndpointRouteProtocol = netstate.TunnelEndpointRouteProtocol
	// OwnedStaticRouteProtocol marks owned static routes.
	OwnedStaticRouteProtocol = netstate.OwnedStaticRouteProtocol
	// IBGPRouteProtocol marks internal BGP routes.
	IBGPRouteProtocol = netstate.IBGPRouteProtocol
	// EBGPRouteProtocol marks external BGP routes.
	EBGPRouteProtocol = netstate.EBGPRouteProtocol
	// OwnedRuleProtocol marks MWAN policy routing rules.
	OwnedRuleProtocol = netstate.OwnedRuleProtocol

	// HealthStateHealthy marks a healthy WAN.
	HealthStateHealthy = netstate.HealthStateHealthy
	// HealthStateUnhealthy marks an unhealthy WAN.
	HealthStateUnhealthy = netstate.HealthStateUnhealthy
	// HealthStateUnknown marks an unprobed WAN.
	HealthStateUnknown = netstate.HealthStateUnknown

	// LeaseProtocolDHCPv4 identifies a DHCPv4 lease.
	LeaseProtocolDHCPv4 = netstate.LeaseProtocolDHCPv4
	// LeaseProtocolDHCPv6 identifies a DHCPv6 lease.
	LeaseProtocolDHCPv6 = netstate.LeaseProtocolDHCPv6

	// LeaseInit indicates the DHCPv4 client has not started discovery yet.
	LeaseInit = netstate.LeaseInit
	// LeaseSelecting indicates the DHCPv4 client is collecting offers.
	LeaseSelecting = netstate.LeaseSelecting
	// LeaseRequesting indicates the DHCPv4 client requested an offered lease.
	LeaseRequesting = netstate.LeaseRequesting
	// LeaseBound indicates the DHCPv4 client holds an active lease.
	LeaseBound = netstate.LeaseBound
	// LeaseRenewing indicates the DHCPv4 client is renewing before T2.
	LeaseRenewing = netstate.LeaseRenewing
	// LeaseRebinding indicates the DHCPv4 client is broadcasting to rebind.
	LeaseRebinding = netstate.LeaseRebinding
	// LeaseExpired indicates the DHCPv4 lease expired without renewal.
	LeaseExpired = netstate.LeaseExpired
)

// HealthIsHealthy delegates to netstate.HealthIsHealthy.
//
// Callstack: netif > [aliases] > netstate
//
// Called by:
//
//	netif and daemon tests.
//
// What it does:
//  1. Reports whether state allows WAN routing.
//
// Example:
//
//	HealthIsHealthy("unhealthy") returns false.
func HealthIsHealthy(state string) bool {
	return netstate.HealthIsHealthy(state)
}

// ActiveTier delegates to netstate.ActiveTier.
//
// Callstack: netif > [aliases] > netstate
//
// Called by:
//
//	netif and daemon tests.
//
// What it does:
//  1. Selects the lowest-numbered tier with a usable WAN.
//
// Example:
//
//	ActiveTier returns (2, true) when tier 1 is unhealthy.
func ActiveTier(members []TierMember, health HealthStates) (uint8, bool) {
	return netstate.ActiveTier(members, health)
}

// OwnedRoutesFromIntent delegates to netstate.
//
// Callstack: netif > [aliases] > netstate
//
// Called by:
//
//	netif tests and callers.
//
// What it does:
//  1. Converts RouteIntent slices to OwnedRoute slices.
//
// Example:
//
//	OwnedRoutesFromIntent preserves destination, gateway,
//	and metric.
func OwnedRoutesFromIntent(routes []interfaceintent.RouteIntent) []OwnedRoute {
	return netstate.OwnedRoutesFromIntent(routes)
}

// NewDHCPv6PDStore allocates a concurrency-safe
// DHCPv6PDStore via core/netstate.
//
// Callstack: addresses > [netif] > netstate
//
// Called by:
//
//	addresses module and DHCPv6 tests.
//
// Calls:
//   - netstate.NewDHCPv6PDStore
//
// What it does:
//  1. Delegates to netstate.NewDHCPv6PDStore.
//
// Example:
//
//	NewDHCPv6PDStore returns an empty store ready to
//	record per-interface DHCPv6 leases.
func NewDHCPv6PDStore() *DHCPv6PDStore {
	return netstate.NewDHCPv6PDStore()
}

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
