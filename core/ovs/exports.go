package ovs

import (
	"net/netip"
	"strings"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

// NeighborProbeKey uniquely identifies a scheduled next-hop neighbor probe.
type NeighborProbeKey = neighborProbeKey

// NeighborProbeState tracks backoff state for a scheduled next-hop probe.
type NeighborProbeState = neighborProbeState

// StartupDeferDecision reports whether startup should wait, proceed, or retry
// after checking preserved switch flows.
type StartupDeferDecision = startupDeferDecision

// Startup deferral decisions returned by startup checks.
const (
	StartupDeferProceed    = startupDeferProceed
	StartupDeferWait       = startupDeferWait
	StartupDeferReadFailed = startupDeferReadFailed
)

// ErrStartupPreservationRead is returned when preserved switch state cannot be
// read during startup deferral evaluation.
var ErrStartupPreservationRead = errStartupPreservationRead

// ErrIndirectLeaseBucket is returned when a group bucket references a lease
// placeholder indirectly.
var ErrIndirectLeaseBucket = errIndirectLeaseBucket

// Address-family labels used in omitted-rule alerts.
const (
	FamilyIPv4Name = familyIPv4Name
	FamilyIPv6Name = familyIPv6Name
)

// LeaseKind identifies a dynamic lease or next-hop MAC placeholder category.
type LeaseKind = leaseKind

// Placeholder kinds for next-hop MAC substitution and neighbor probing.
const (
	IPv4NextHopMAC = ipv4NextHopMAC
	IPv6NextHopMAC = ipv6NextHopMAC
)

// RouteNextHopProbeKind returns the lease-kind key used for learned route
// next-hop neighbor probes.
//
// What it does:
//  1. Returns the route-next-hop-mac probe kind key.
//
// Example:
//
//	neighbor probe map key -> "route-next-hop-mac"
func RouteNextHopProbeKind() leaseKind {
	return leaseKind(routeNextHopProbeKind)
}

// IPv4 reports whether IPv4 next-hop probing is required.
//
// What it does:
//  1. Returns the ipv4 flag from w.
//
// Example:
//
//	flow using ipv4-next-hop-mac -> true
func (w NextHopWant) IPv4() bool { return w.ipv4 }

// IPv6 reports whether IPv6 next-hop probing is required.
//
// What it does:
//  1. Returns the ipv6 flag from w.
//
// Example:
//
//	flow using ipv6-next-hop-mac -> true
func (w NextHopWant) IPv6() bool { return w.ipv6 }

// IPv4NHMAC returns the resolved IPv4 next-hop MAC state for r.
//
// What it does:
//  1. Returns the IPv4 next-hop ResolvedMAC entry on r.
//
// Example:
//
//	reachable IPv4 gateway -> ResolvedMAC (known)
func (r ResolvedConnectionLeases) IPv4NHMAC() ResolvedMAC { return r.ipv4NHMAC }

// IPv6NHMAC returns the resolved IPv6 next-hop MAC state for r.
//
// What it does:
//  1. Returns the IPv6 next-hop ResolvedMAC entry on r.
//
// Example:
//
//	reachable IPv6 gateway -> ResolvedMAC (known)
func (r ResolvedConnectionLeases) IPv6NHMAC() ResolvedMAC { return r.ipv6NHMAC }

// NextHopGateway resolves the active gateway IP for kind and connectionID.
//
// What it does:
//  1. Evaluates routes and assignments for connectionID
//     to pick the next-hop gateway address.
//
// Example:
//
//	default route via fe80::1 -> fe80::1
func (v LeaseValues) NextHopGateway(kind leaseKind, connectionID string) (netip.Addr, error) {
	return v.nextHopGateway(kind, connectionID)
}

// RouteMatchesForEach reports whether route matches a for-each-route template.
//
// What it does:
//  1. Evaluates prefix family, prefix length, and route
//     filters in template against route.
//
// Example:
//
//	host route 10.10.0.5/32 matching template -> true
func RouteMatchesForEach(
	route bgpsession.LearnedRoute,
	template *ovsconfig.ForEachRoute,
) bool {
	return routeMatchesForEach(route, template)
}

// FlowUsesRoutePlaceholder reports whether flow references token.
//
// What it does:
//  1. Checks flow match and action strings for token.
//
// Example:
//
//	action using route-next-hop-mac -> true
func FlowUsesRoutePlaceholder(flow ovsconfig.Flow, token string) bool {
	return flowUsesRoutePlaceholder(flow, token)
}

// IsUnhealthyGated reports whether a rule condition is gated on unhealthy state
// for the given connection health snapshot.
//
// What it does:
//  1. Evaluates condition against the connection health
//     states in health.
//
// Example:
//
//	unhealthy-only rule on healthy link -> true
func IsUnhealthyGated(
	condition *ovsconfig.Condition,
	health map[string]wanstate.MemberHealth,
) bool {
	return isUnhealthyGated(condition, health)
}

// IPv4Lease returns the resolved IPv4 lease state for connection r.
//
// What it does:
//  1. Unpacks the IPv4 lease state, prefix, and
//     ambiguity flag.
//
// Example:
//
//	bound lease -> LiveValueKnown, 192.0.2.9/24, false
func (r ResolvedConnectionLeases) IPv4Lease() (LiveValueState, netip.Prefix, bool) {
	return r.ipv4.state, r.ipv4.prefix, r.ipv4.ambiguous
}

// IPv6PDLease returns the resolved IPv6 delegated-prefix state for r.
//
// What it does:
//  1. Unpacks the IPv6-PD lease state, prefix, and
//     ambiguity flag.
//
// Example:
//
//	delegated prefix -> LiveValueKnown, 2001:db8::/56, false
func (r ResolvedConnectionLeases) IPv6PDLease() (LiveValueState, netip.Prefix, bool) {
	return r.ipv6PD.state, r.ipv6PD.prefix, r.ipv6PD.ambiguous
}

// CloneOVSConfig returns a deep copy of cfg.
//
// What it does:
//  1. Duplicates nested slices and maps in cfg so callers
//     can mutate the copy safely.
//
// Example:
//
//	config with 2 ports -> independent Config copy
func CloneOVSConfig(cfg ovsconfig.Config) ovsconfig.Config {
	return cloneOVSConfig(cfg)
}

// CloneOVSPorts returns a deep copy of ports.
//
// What it does:
//  1. Duplicates each Port entry and its pointer fields.
//
// Example:
//
//	slice of 2 ports -> independent []ovsconfig.Port
func CloneOVSPorts(ports []ovsconfig.Port) []ovsconfig.Port {
	return cloneOVSPorts(ports)
}

// HasForEachRouteFlows reports whether rules contains any for-each-route
// template flow.
//
// What it does:
//  1. Scans rules.Flows for a template using
//     for-each-route expansion.
//
// Example:
//
//	rules with for-each-route flow -> true
func HasForEachRouteFlows(rules *ovsconfig.OpenFlowConfig) bool {
	return hasForEachRouteFlows(rules)
}

// ResolveRouteNextHopMACs resolves next-hop MAC addresses for all learned
// routes matched by for-each-route templates.
//
// What it does:
//  1. Collects next-hop addresses from matching learned
//     routes and reads their MACs from snapshot neighbors.
//
// Example:
//
//	route via 192.0.2.1 reachable -> {192.0.2.1: mac}
func ResolveRouteNextHopMACs(
	openFlow *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
) map[netip.Addr]string {
	return resolveRouteNextHopMACs(openFlow, snapshot)
}

// FindRouteNextHopProbeInterface returns the interface name used to probe
// nextHop for the given snapshot.
//
// What it does:
//  1. Finds the connection with a subnet or route for
//     nextHop and returns its ID, name, index, and ok flag.
//
// Example:
//
//	nextHop on isp eth0 -> "isp", "eth0", 2, true
func FindRouteNextHopProbeInterface(
	connections map[string]wanstate.ConnectionState,
	nextHop netip.Addr,
) (string, string, int, bool) {
	return findRouteNextHopProbeInterface(connections, nextHop)
}

// ForEachMatchString visits every placeholder-eligible string pointer in match.
//
// What it does:
//  1. Walks every placeholder-eligible string field in
//     match and invokes visit on it.
//
// Example:
//
//	match with "${dhcpv4:isp}" -> visits field pointer
func ForEachMatchString(match *ovsconfig.Match, visit func(*string)) {
	_ = visitMatchPlaceholderStrings(
		match,
		func(target *string) error {
			visit(target)

			return nil
		},
	)
}

// ForEachActionString visits each placeholder-eligible string pointer in
// actions.
//
// What it does:
//  1. Walks every action in actions and invokes visit on
//     each placeholder-eligible string field.
//
// Example:
//
//	set_field action with "${dhcpv4:isp}" -> visits field
func ForEachActionString(actions []ovsconfig.Action, visit func(*string)) {
	_ = visitActionPlaceholderStrings(
		actions,
		func(target *string) error {
			visit(target)

			return nil
		},
	)
}

// FlowHasAnyPlaceholder reports whether flow contains any ${...} placeholder.
//
// What it does:
//  1. Scans match and action string fields in flow for
//     a "${" placeholder prefix.
//
// Example:
//
//	action referencing "${dhcpv4:isp}" -> true
func FlowHasAnyPlaceholder(flow ovsconfig.Flow) bool {
	found := false
	check := func(text *string) {
		if text != nil && strings.Contains(*text, "${") {
			found = true
		}
	}

	ForEachMatchString(flow.Match, check)
	if found {
		return true
	}

	ForEachActionString(flow.Actions, check)

	return found
}

// ReferencedLocalMACPlaceholders returns connection IDs referenced by
// ${local-mac:<id>} placeholders in rules.
//
// What it does:
//  1. Scans flow matches, flow actions, and group bucket
//     actions for ${local-mac:<id>} placeholders.
//  2. Collects every referenced connection ID into a set.
//
// Example:
//
//	action "${local-mac:isp}" -> {"isp": {}}
func ReferencedLocalMACPlaceholders(rules *ovsconfig.OpenFlowConfig) map[string]struct{} {
	if rules == nil {
		return nil
	}

	found := make(map[string]struct{})
	visit := func(value *string) {
		if value == nil {
			return
		}

		trimmed, matched := strings.CutPrefix(*value, "${")
		if !matched {
			return
		}

		trimmed, matched = strings.CutSuffix(trimmed, "}")
		if !matched {
			return
		}

		kind, connID, matched := strings.Cut(trimmed, ":")
		if !matched || connID == "" || leaseKind(kind) != localMAC {
			return
		}

		found[connID] = struct{}{}
	}

	for _, flow := range rules.Flows {
		ForEachMatchString(flow.Match, visit)
		ForEachActionString(flow.Actions, visit)
	}

	for _, group := range rules.Groups {
		for _, bucket := range group.Buckets {
			ForEachActionString(bucket.Actions, visit)
		}
	}

	return found
}

// ReferencedMappings returns connection IDs with NPTv6 mappings referenced by
// rules.
//
// What it does:
//  1. Scans flows and group buckets for connection IDs
//     present in rules.Mappings.
//  2. Returns a map recording each referenced connection.
//
// Example:
//
//	flow for mapped connection "isp" -> {"isp": true}
func ReferencedMappings(rules *ovsconfig.OpenFlowConfig) map[string]bool {
	referenced := make(map[string]bool)
	if rules == nil {
		return referenced
	}

	for _, rule := range rules.Flows {
		if _, exists := rules.Mappings[rule.Connection]; exists {
			referenced[rule.Connection] = true
		}
	}

	for _, group := range rules.Groups {
		for _, bucket := range group.Buckets {
			if _, exists := rules.Mappings[bucket.Connection]; exists {
				referenced[bucket.Connection] = true
			}
		}
	}

	return referenced
}
