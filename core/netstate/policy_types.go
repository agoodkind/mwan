package netstate

import (
	"net"
	"net/netip"
	"time"

	"goodkind.io/mwan/core/interfaceintent"
)

const (
	// TunnelEndpointRouteProtocol marks tunnel endpoint
	// routes installed in the kernel.
	TunnelEndpointRouteProtocol = 147
	// OwnedStaticRouteProtocol marks static routes
	// installed by the addresses module.
	OwnedStaticRouteProtocol = 150
	// IBGPRouteProtocol marks routes installed by the
	// internal BGP speaker.
	IBGPRouteProtocol = 151
	// EBGPRouteProtocol marks routes installed by
	// external BGP sessions.
	EBGPRouteProtocol = 152
	// OwnedRuleProtocol marks Linux policy routing
	// rules installed by MWAN.
	OwnedRuleProtocol uint8 = OwnedStaticRouteProtocol
)

const (
	// HealthStateHealthy marks a WAN passing probes.
	HealthStateHealthy = "healthy"
	// HealthStateUnhealthy marks a WAN failing probes.
	HealthStateUnhealthy = "unhealthy"
	// HealthStateUnknown marks an unprobed WAN.
	HealthStateUnknown = "unknown"
)

// HealthStates maps connection IDs to health verdict
// strings.
type HealthStates map[string]string

// State returns the recorded verdict for wanName or
// HealthStateUnknown when absent.
//
// Callstack: wanroutes/steering > [netstate]
//
// Called by:
//
//	ActiveTier (policy_types.go)
//	wanroutes and steering policy evaluators.
//
// What it does:
//  1. Looks up wanName without mutating the map and
//     defaults missing entries to HealthStateUnknown.
//
// Example:
//
//	State("wan-backup") returns "unknown" when no
//	probe has recorded a verdict yet.
func (s HealthStates) State(wanName string) string {
	state, ok := s[wanName]
	if !ok {
		return HealthStateUnknown
	}

	return state
}

// HealthIsHealthy reports whether a health state
// permits routing over a WAN interface.
//
// Callstack: wanroutes/steering > [netstate]
//
// Called by:
//
//	ActiveTier (policy_types.go)
//	wanroutes and steering policy evaluators.
//
// What it does:
//  1. Returns true for healthy and unknown verdicts
//     and false only for HealthStateUnhealthy.
//
// Example:
//
//	HealthIsHealthy("unhealthy") returns false.
func HealthIsHealthy(state string) bool {
	return state != HealthStateUnhealthy
}

// TierMember pairs a WAN key with its steering tier.
type TierMember struct {
	Name string
	Tier uint8
}

// ActiveTier picks the lowest-numbered tier with at
// least one usable WAN member.
//
// Callstack: wanroutes/steering > [netstate]
//
// Called by:
//
//	wanroutes and steering policy evaluators.
//
// Calls:
//   - HealthStates.State (policy_types.go)
//   - HealthIsHealthy (policy_types.go)
//
// What it does:
//  1. Scans members for non-unhealthy WANs and
//     returns the smallest tier number found.
//  2. Returns (0, false) when every member is
//     unhealthy.
//
// Example:
//
//	When tier 1 is unhealthy and tier 2 is healthy,
//	ActiveTier returns (2, true).
func ActiveTier(
	members []TierMember,
	health HealthStates,
) (uint8, bool) {
	active := uint8(0)
	found := false

	for _, member := range members {
		if !HealthIsHealthy(health.State(member.Name)) {
			continue
		}

		if !found || member.Tier < active {
			active = member.Tier
			found = true
		}
	}

	return active, found
}

// DesiredRule defines one Linux ip rule entry.
type DesiredRule struct {
	Family   string
	Priority int
	From     string
	Mark     uint32
	IifName  string
	UIDRange string
	Table    string
	TableID  int
	Protocol uint8
}

// RuleEvent records one kernel policy rule change
// notification from netlink.
type RuleEvent struct {
	Resync   bool
	Family   string
	TableID  int
	Priority int
	From     string
	Mark     uint32
	IifName  string
	UIDRange string
	Protocol uint8
}

// OwnedRoute is one main-table route assigned to an
// owned connection.
type OwnedRoute struct {
	Destination netip.Prefix
	Gateway     netip.Addr
	Metric      uint32
}

// OwnedRoutesFromIntent converts interfaceintent
// routes into main-table OwnedRoute entries.
//
// Callstack: addresses > [netstate]
//
// Called by:
//
//	core/kernel/addresses family reconciliation.
//
// What it does:
//  1. Copies Destination, Gateway, and Metric from
//     each RouteIntent into an OwnedRoute slice.
//
// Example:
//
//	A static RouteIntent for 198.51.100.0/24 via
//	192.0.2.1 converts to a matching OwnedRoute.
func OwnedRoutesFromIntent(
	routes []interfaceintent.RouteIntent,
) []OwnedRoute {
	owned := make([]OwnedRoute, 0, len(routes)+1)
	for _, route := range routes {
		owned = append(
			owned,
			OwnedRoute{
				Destination: route.Destination,
				Gateway:     route.Gateway,
				Metric:      route.Metric,
			},
		)
	}

	return owned
}

// OwnedAddressLifetime supplies preferred and valid
// deadlines for one acquired address.
type OwnedAddressLifetime struct {
	PreferredUntil time.Time
	ValidUntil     time.Time
}

// RecordedRetention selects journaled objects kept
// during lease validation.
type RecordedRetention struct {
	All      bool
	Prefixes map[netip.Prefix]bool
}

// OwnedStaticPruneError reports a failure pruning a
// stale owned address or route.
type OwnedStaticPruneError struct {
	ConnectionID string
	LinkName     string
	Family       string
	Err          error
}

// Error returns the underlying prune error text.
//
// Callstack: addresses > [netstate] > error
//
// Called by:
//
//	Standard error formatting and logging.
//
// What it does:
//  1. Delegates to Err.Error().
//
// Example:
//
//	Logging an OwnedStaticPruneError prints the
//	wrapped netlink or journal error string.
func (err *OwnedStaticPruneError) Error() string {
	return err.Err.Error()
}

// Unwrap exposes the underlying prune error.
//
// Callstack: addresses > [netstate] > [errors.Is]
//
// Called by:
//
//	[errors.Is] and [errors.As] error inspection.
//
// What it does:
//  1. Returns Err.
//
// Example:
//
//	[errors.Is] checks unwrap through this error to
//	inspect the underlying syscall failure.
func (err *OwnedStaticPruneError) Unwrap() error {
	return err.Err
}

// LeaseProtocol identifies DHCPv4 or DHCPv6 recovery
// lease files.
type LeaseProtocol string

const (
	// LeaseProtocolDHCPv4 identifies a DHCPv4 lease.
	LeaseProtocolDHCPv4 LeaseProtocol = "dhcpv4"
	// LeaseProtocolDHCPv6 identifies a DHCPv6 lease.
	LeaseProtocolDHCPv6 LeaseProtocol = "dhcpv6"
)

// LeaseState classifies DHCPv4 client state machine
// transitions.
type LeaseState int

const (
	// LeaseInit indicates the DHCPv4 client has not started discovery yet.
	LeaseInit LeaseState = iota
	// LeaseSelecting indicates the DHCPv4 client is collecting offers.
	LeaseSelecting
	// LeaseRequesting indicates the DHCPv4 client requested an offered lease.
	LeaseRequesting
	// LeaseBound indicates the DHCPv4 client holds an active lease.
	LeaseBound
	// LeaseRenewing indicates the DHCPv4 client is renewing before T2.
	LeaseRenewing
	// LeaseRebinding indicates the DHCPv4 client is broadcasting to rebind.
	LeaseRebinding
	// LeaseExpired indicates the DHCPv4 lease expired without renewal.
	LeaseExpired
)

// String formats LeaseState as an uppercase RFC 2131
// state token.
//
// Callstack: addresses > [netstate] > log
//
// Called by:
//
//	DHCPv4 logging and status reporting.
//
// What it does:
//  1. Maps each LeaseState constant to its RFC 2131
//     name or "UNKNOWN".
//
// Example:
//
//	LeaseBound.String() returns "BOUND".
func (s LeaseState) String() string {
	switch s {
	case LeaseInit:
		return "INIT"
	case LeaseSelecting:
		return "SELECTING"
	case LeaseRequesting:
		return "REQUESTING"
	case LeaseBound:
		return "BOUND"
	case LeaseRenewing:
		return "RENEWING"
	case LeaseRebinding:
		return "REBINDING"
	case LeaseExpired:
		return "EXPIRED"
	default:
		return "UNKNOWN"
	}
}

// LeaseRoute stores one route from a DHCPv4 ACK.
type LeaseRoute struct {
	Destination *net.IPNet
	Gateway     net.IP
}

// LeaseInfo stores one snapshot of DHCPv4 state.
type LeaseInfo struct {
	State             LeaseState
	LinkIndex         int
	LinkHardwareAddr  net.HardwareAddr
	InvalidationEpoch uint64
	IP                net.IP
	PrefixLen         int
	Gateway           net.IP
	Routes            []LeaseRoute
	DNS               []netip.Addr
	Server            net.IP
	LeaseTime         time.Duration
	AcquiredAt        time.Time
	RenewAt           time.Time
	RebindAt          time.Time
	ExpiresAt         time.Time
	Err               error
}

// DHCPConfig configures a DHCPv4 client session.
type DHCPConfig struct {
	Iface              string
	InitialBackoff     time.Duration
	MaxBackoff         time.Duration
	DiscoverTimeout    time.Duration
	RetransmitTimeout  time.Duration
	RequestTimeout     time.Duration
	RenewTimeout       time.Duration
	MinimumRenewalWait time.Duration
	ClientID           []byte
	CachedLease        *LeaseInfo
	RestartWindow      time.Duration
}

// DHCPv6PDConfig configures a DHCPv6 client session.
type DHCPv6PDConfig struct {
	Iface          string
	DUID           []byte
	IAID           uint32
	IANAIAID       uint32
	RequestAddress bool
	RequestPrefix  bool
	Hint           netip.Prefix
	WaitForRA      bool
	UseDNS         bool
	CachedLease    *DHCPv6PDLease
}

// AddrUpdate delivers one kernel address change
// notification for DAD failure monitoring.
type AddrUpdate struct {
	LinkIndex int
	NewAddr   bool
	Addr      netip.Addr
	Prefix    netip.Prefix
	Flags     int
}
