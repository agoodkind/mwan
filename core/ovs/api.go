package ovs

import (
	"context"
	"net"
	"net/netip"
	"time"

	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

// NAT direction constants used in OpenFlow conntrack rules.
const (
	NATDirectionSrc = natDirectionSrc
	NATDirectionDst = natDirectionDst
)

// ResolvedLease summarizes the state and prefix of one resolved DHCP or
// delegated-prefix lease.
type ResolvedLease = resolvedLease

// ResolvedMAC summarizes the state and hardware address of one resolved
// next-hop or local MAC placeholder.
type ResolvedMAC = resolvedMAC

// State returns the live-value resolution state for the MAC placeholder.
//
// What it does:
//  1. Returns the recorded LiveValueState for the
//     resolved MAC entry.
//
// Example:
//
//	resolved reachable next-hop -> LiveValueKnown
func (m ResolvedMAC) State() LiveValueState { return m.state }

// Ambiguous reports whether multiple valid entries prevented selection.
//
// What it does:
//  1. Returns true when more than one valid neighbor or
//     address matched the placeholder lookup.
//
// Example:
//
//	two default IPv6 gateways with same metric -> true
func (m ResolvedMAC) Ambiguous() bool { return m.ambiguous }

// MAC returns the selected hardware address string when known.
//
// What it does:
//  1. Returns the resolved hardware address text, or an
//     empty string when unresolved.
//
// Example:
//
//	reachable gateway -> "00:00:5e:00:53:01"
func (m ResolvedMAC) MAC() string { return m.mac }

// State returns the live-value resolution state for the lease.
//
// What it does:
//  1. Returns the recorded LiveValueState for the lease.
//
// Example:
//
//	active DHCPv4 lease -> LiveValueKnown
func (l ResolvedLease) State() LiveValueState { return l.state }

// Ambiguous reports whether multiple valid leases prevented selection.
//
// What it does:
//  1. Returns true when more than one valid lease matched.
//
// Example:
//
//	two valid DHCPv4 leases -> true
func (l ResolvedLease) Ambiguous() bool { return l.ambiguous }

// Prefix returns the selected lease prefix when known.
//
// What it does:
//  1. Returns the resolved IP prefix, or a zero value
//     when unresolved.
//
// Example:
//
//	bound lease -> 192.0.2.9/24
func (l ResolvedLease) Prefix() netip.Prefix { return l.prefix }

// IPv4 returns the resolved IPv4 DHCP lease summary.
//
// What it does:
//  1. Returns the IPv4 ResolvedLease for this connection.
//
// Example:
//
//	bound IPv4 connection -> ResolvedLease (known)
func (r ResolvedConnectionLeases) IPv4() ResolvedLease { return r.ipv4 }

// IPv6PD returns the resolved IPv6 prefix-delegation lease summary.
//
// What it does:
//  1. Returns the IPv6-PD ResolvedLease for this
//     connection.
//
// Example:
//
//	delegated /56 prefix -> ResolvedLease (known)
func (r ResolvedConnectionLeases) IPv6PD() ResolvedLease { return r.ipv6PD }

// RouteConflict records expanded route-template flows that share the same
// table, priority, and match key.
type RouteConflict = routeConflict

// ResolvedConnectionLeases summarizes the resolved live values for one WAN
// connection.
type ResolvedConnectionLeases = resolvedConnectionLeases

// NextHopWant records which address families need next-hop MAC probes for a
// connection.
type NextHopWant = nextHopWant

// LeaseValues resolves dynamic lease and neighbor placeholders for one
// snapshot.
type LeaseValues = leaseValues

// NewLeaseValues constructs a LeaseValues snapshot helper for tests.
//
// What it does:
//  1. Stores connections and now in a LeaseValues value
//     with no local MAC lookup callback.
//
// Example:
//
//	empty map at t=2000 -> LeaseValues
func NewLeaseValues(
	connections map[string]wanstate.ConnectionState,
	now time.Time,
) LeaseValues {
	return leaseValues{
		connections:    connections,
		now:            now,
		lookupLocalMAC: nil,
	}
}

// Value resolves one placeholder reference string against the snapshot.
//
// What it does:
//  1. Parses the placeholder kind and connection ID from
//     reference.
//  2. Looks up the active lease, prefix, or MAC value
//     from the snapshot.
//
// Example:
//
//	"ipv4-next-hop-mac:isp" -> "00:00:5e:00:53:01"
func (v LeaseValues) Value(reference string) (string, error) {
	return v.value(reference)
}

// ResolveMACState resolves a next-hop or local MAC placeholder state against
// the snapshot.
//
// What it does:
//  1. Evaluates the neighbor table or local interface
//     address for connectionID.
//  2. Returns the resolved state, ambiguity flag, and
//     hardware address.
//
// Example:
//
//	two equal-metric IPv6 gateways -> ambiguous, withdrawn
func (v LeaseValues) ResolveMACState(kind leaseKind, connectionID string) ResolvedMAC {
	return v.resolveMACState(kind, connectionID)
}

// BindOpenFlow substitutes live DHCP, delegated-prefix, next-hop MAC, and
// local MAC values into cfg and returns omitted rules for unresolved values.
//
// Example:
//
//	Input:  cfg referencing ${dhcpv4:isp} with active lease 192.0.2.9/24
//	Output: bound OpenFlowConfig with 192.0.2.9 substituted and empty omitted slice
func BindOpenFlow(
	ctx context.Context,
	cfg ovsconfig.OpenFlowConfig,
	connections map[string]wanstate.ConnectionState,
	now time.Time,
	lookupLocalMAC func(ifaceName string) (net.HardwareAddr, error),
) (ovsconfig.OpenFlowConfig, []OmittedRule, error) {
	values := leaseValues{
		connections:    connections,
		now:            now,
		lookupLocalMAC: lookupLocalMAC,
	}

	return values.openFlow(ctx, cfg)
}

// ResolveLeaseSnapshot resolves live DHCP, delegated-prefix, next-hop MAC, and
// local MAC states for startup deferral and change detection.
//
// Example:
//
//	Input:  connections map with acquiring lease for isp
//	Output: snapshot map recording LiveValuePending for isp
func ResolveLeaseSnapshot(
	connections map[string]wanstate.ConnectionState,
	now time.Time,
	localMACConns map[string]struct{},
	lookupLocalMAC func(ifaceName string) (net.HardwareAddr, error),
) map[string]ResolvedConnectionLeases {
	return resolveLeaseSnapshotWithLookup(connections, now, localMACConns, lookupLocalMAC)
}

// ExpandForEachRouteFlows materializes for-each-route template rules from
// learned internal BGP routes in snapshot.
//
// Example:
//
//	Input:  for-each-route template with learned route 10.10.0.5/32
//	Output: expanded OpenFlowConfig containing rule for 10.10.0.5/32
func ExpandForEachRouteFlows(
	ctx context.Context,
	openFlow *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
) (*ovsconfig.OpenFlowConfig, []RouteConflict) {
	return expandForEachRouteFlows(ctx, openFlow, snapshot)
}

// FormatRouteConflicts formats expanded route-template conflicts for alerts
// and logs.
//
// Example:
//
//	Input:  conflict on table 0 priority 100 for flows a and b
//	Output: "table=0 priority=100 flows=a,b"
func FormatRouteConflicts(conflicts []RouteConflict) string {
	return formatRouteConflicts(conflicts)
}

// CloneRouteConflicts returns a deep copy of conflicts.
//
// Example:
//
//	Input:  conflicts slice with one RouteConflict
//	Output: independent copy of conflicts slice
func CloneRouteConflicts(conflicts []RouteConflict) []RouteConflict {
	return cloneRouteConflicts(conflicts)
}

// EqualLearnedRoutes reports whether two learned route slices match.
//
// Example:
//
//	Input:  two snapshots with identical LearnedRoutes slices
//	Output: true
func EqualLearnedRoutes(left, right wanstate.Snapshot) bool {
	return equalLearnedRoutes(left.LearnedRoutes, right.LearnedRoutes)
}

// CloneLearnedRoutes returns a deep copy of snapshot.LearnedRoutes.
//
// Example:
//
//	Input:  snapshot with LearnedRoutes [10.10.0.0/24 via 10.0.0.1]
//	Output: copied snapshot with independent LearnedRoutes slice
func CloneLearnedRoutes(snapshot wanstate.Snapshot) wanstate.Snapshot {
	copied := snapshot
	copied.LearnedRoutes = cloneLearnedRoutes(snapshot.LearnedRoutes)

	return copied
}

// HasPendingStartupPlaceholders reports whether any rule or mapping still
// waits for a dynamic placeholder value during startup.
//
// Example:
//
//	Input:  flow using ${dhcpv4:isp} with acquiring lease
//	Output: true
func HasPendingStartupPlaceholders(
	rules *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
	leases map[string]ResolvedConnectionLeases,
	now time.Time,
) bool {
	return hasPendingStartupPlaceholders(rules, snapshot, leases, now)
}

// ReferencedNextHopPlaceholders returns connections requiring next-hop MAC
// probes for rules.
//
// Example:
//
//	Input:  flow using ${ipv4-next-hop-mac:isp}
//	Output: map containing "isp" with IPv4 probe requested
func ReferencedNextHopPlaceholders(rules *ovsconfig.OpenFlowConfig) map[string]NextHopWant {
	return referencedNextHopPlaceholders(rules)
}

// NeighborProbeBounds computes the initial and maximum retry delays for
// missing next-hop neighbor probes.
//
// Example:
//
//	Input:  StatusPollMillis 1000, reconcileInterval 30s
//	Output: initial 1s, maxWait 30s
func NeighborProbeBounds(
	settings ovsconfig.Config,
	reconcileInterval time.Duration,
) (time.Duration, time.Duration) {
	return neighborProbeBounds(settings, reconcileInterval)
}

// NextNeighborProbeWait computes the next exponential backoff duration for a
// missing next-hop neighbor probe.
//
// Example:
//
//	Input:  current 1s, initial 1s, maxWait 30s
//	Output: 2s
func NextNeighborProbeWait(current, initial, maxWait time.Duration) time.Duration {
	return nextNeighborProbeWait(current, initial, maxWait)
}
