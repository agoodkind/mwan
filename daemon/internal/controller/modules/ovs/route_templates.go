package ovs

// Route template expansion materializes OpenFlow for-each-route rules from
// learned internal BGP best paths before DHCP lease binding runs. Matching
// routes substitute ${route-prefix}, ${route-addr}, and ${route-next-hop-mac}
// while omitting unresolved next hops and duplicate-claim match collisions.
//
// Example:
//
//	template "inbound-dnat" (family ipv4, community 65000:101) with learned
//	host route 10.10.0.5/32 via 10.0.0.2 (MAC 02:00:00:00:00:02) expands to
//	flow "inbound-dnat:10.10.0.5/32" with ${route-addr} -> "10.10.0.5" and
//	${route-next-hop-mac} -> "02:00:00:00:00:02"

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	routeNextHopProbeKind     = "route-next-hop-mac"
	ovsRouteConflictAlertKind = "ovs_route_conflict"
	minConflictingFlows       = 2
)

type routeConflict struct {
	table    uint8
	priority uint16
	flows    []string
}

type expandedFlowEntry struct {
	flow     ovsconfig.Flow
	expanded bool
}

func hasForEachRouteFlows(rules *ovsconfig.OpenFlowConfig) bool {
	if rules == nil {
		return false
	}

	for _, flow := range rules.Flows {
		if flow.ForEachRoute != nil {
			return true
		}
	}

	return false
}

func cloneLearnedRoutes(routes []bgp.LearnedRoute) []bgp.LearnedRoute {
	if len(routes) == 0 {
		return nil
	}

	copied := make([]bgp.LearnedRoute, len(routes))
	for index, route := range routes {
		copied[index] = bgp.LearnedRoute{
			Family:           route.Family,
			Prefix:           route.Prefix.Masked(),
			NextHop:          route.NextHop,
			Peer:             route.Peer,
			Communities:      slices.Clone(route.Communities),
			LargeCommunities: slices.Clone(route.LargeCommunities),
		}
	}

	return copied
}

func equalLearnedRoutes(left, right []bgp.LearnedRoute) bool {
	if len(left) != len(right) {
		return false
	}

	for index := range left {
		if left[index].Family != right[index].Family ||
			left[index].Prefix != right[index].Prefix ||
			left[index].NextHop != right[index].NextHop ||
			left[index].Peer != right[index].Peer ||
			!slices.Equal(left[index].Communities, right[index].Communities) ||
			!slices.Equal(left[index].LargeCommunities, right[index].LargeCommunities) {
			return false
		}
	}

	return true
}

func cloneRouteConflicts(conflicts []routeConflict) []routeConflict {
	if len(conflicts) == 0 {
		return nil
	}

	copied := make([]routeConflict, len(conflicts))
	for index, conflict := range conflicts {
		copied[index] = routeConflict{
			table:    conflict.table,
			priority: conflict.priority,
			flows:    slices.Clone(conflict.flows),
		}
	}

	return copied
}

func formatRouteConflicts(conflicts []routeConflict) string {
	parts := make([]string, 0, len(conflicts))
	for _, conflict := range conflicts {
		parts = append(
			parts,
			fmt.Sprintf(
				"table=%d priority=%d flows=%s",
				conflict.table,
				conflict.priority,
				strings.Join(conflict.flows, ","),
			),
		)
	}

	return strings.Join(parts, "; ")
}

func routeMatchesForEach(route bgp.LearnedRoute, template *ovsconfig.ForEachRoute) bool {
	if template == nil || route.Family != template.Family {
		return false
	}

	if template.Community != "" {
		want, ok := bgpsession.ParseCommunity(template.Community)
		if !ok || !slices.Contains(route.Communities, want) {
			return false
		}
	}

	if template.LargeCommunity != "" {
		want, ok := bgpsession.ParseLargeCommunity(template.LargeCommunity)
		if !ok || !slices.Contains(route.LargeCommunities, want) {
			return false
		}
	}

	return true
}

func flowUsesRoutePlaceholder(flow ovsconfig.Flow, token string) bool {
	found := false
	check := func(value string) {
		if value == token {
			found = true
		}
	}
	forEachMatchString(flow.Match, check)
	forEachActionString(flow.Actions, check)

	return found
}

func resolveRouteNextHopMAC(
	connections map[string]wanstate.ConnectionState,
	nextHop netip.Addr,
) (string, bool) {
	if !nextHop.IsValid() {
		return "", false
	}

	cleaned := nextHop.Unmap().WithZone("")
	isIPv4 := cleaned.Is4()
	isIPv6 := cleaned.Is6() && !cleaned.Is4In6()
	if !isIPv4 && !isIPv6 {
		return "", false
	}

	targetIP := cleaned.String()

	for _, connID := range slices.Sorted(maps.Keys(connections)) {
		conn := connections[connID]
		neighbors := conn.IPv4.Neighbors
		if isIPv6 {
			neighbors = conn.IPv6.Neighbors
		}

		for _, entry := range neighbors {
			if entry.IP == targetIP && entry.HardwareAddr != "" &&
				netif.IsResolvedNeighborState(entry.State) {
				return entry.HardwareAddr, true
			}
		}
	}

	return "", false
}

func resolveRouteNextHopMACs(
	rules *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
) map[netip.Addr]string {
	if !hasForEachRouteFlows(rules) || len(snapshot.LearnedRoutes) == 0 {
		return nil
	}

	resolved := make(map[netip.Addr]string)

	for _, flow := range rules.Flows {
		if flow.ForEachRoute == nil ||
			!flowUsesRoutePlaceholder(flow, ovsconfig.PlaceholderRouteNextHopMAC) {
			continue
		}

		for _, route := range snapshot.LearnedRoutes {
			if !routeMatchesForEach(route, flow.ForEachRoute) || !route.NextHop.IsValid() {
				continue
			}

			cleaned := route.NextHop.Unmap().WithZone("")
			if _, checked := resolved[cleaned]; checked {
				continue
			}

			if mac, ok := resolveRouteNextHopMAC(snapshot.Connections, cleaned); ok {
				resolved[cleaned] = mac
			}
		}
	}

	if len(resolved) == 0 {
		return nil
	}

	return resolved
}

func findRouteNextHopProbeInterface(
	connections map[string]wanstate.ConnectionState,
	nextHop netip.Addr,
) (string, string, int, bool) {
	if !nextHop.IsValid() {
		return "", "", 0, false
	}

	cleaned := nextHop.Unmap().WithZone("")
	isIPv4 := cleaned.Is4()
	isIPv6 := cleaned.Is6() && !cleaned.Is4In6()
	if !isIPv4 && !isIPv6 {
		return "", "", 0, false
	}

	var (
		bestConnID string
		bestIface  string
		bestIndex  int
		bestBits   = -1
	)

	for _, connID := range slices.Sorted(maps.Keys(connections)) {
		conn := connections[connID]
		if conn.LinkState != "up" || conn.IfIndex <= 0 || conn.ActualName == "" {
			continue
		}

		familyState := conn.IPv4
		if isIPv6 {
			familyState = conn.IPv6
		}

		bits := bestMatchingPrefixBits(familyState, cleaned)
		if bits > bestBits {
			bestBits = bits
			bestConnID = connID
			bestIface = conn.ActualName
			bestIndex = conn.IfIndex
		}
	}

	if bestBits < 0 {
		return "", "", 0, false
	}

	return bestConnID, bestIface, bestIndex, true
}

func bestMatchingPrefixBits(familyState wanstate.FamilyState, target netip.Addr) int {
	bestBits := -1

	for _, addr := range familyState.Addresses {
		prefix, err := netip.ParsePrefix(addr.CIDR)
		if err != nil || !prefix.Contains(target) {
			continue
		}

		if prefix.Bits() > bestBits {
			bestBits = prefix.Bits()
		}
	}

	for _, assignment := range familyState.Assignments {
		if !assignment.Valid || !assignment.Value.IsValid() || !assignment.Value.Contains(target) {
			continue
		}

		if assignment.Value.Bits() > bestBits {
			bestBits = assignment.Value.Bits()
		}
	}

	return bestBits
}

func (m *module) triggerMissingRouteNeighborProbes(
	ctx context.Context,
	settings ovsconfig.Config,
	snapshot wanstate.Snapshot,
	resolvedMACs map[netip.Addr]string,
	now time.Time,
) {
	if !hasForEachRouteFlows(settings.OpenFlow) || len(snapshot.LearnedRoutes) == 0 {
		return
	}

	unresolved := make(map[netip.Addr]struct{})

	for _, flow := range settings.OpenFlow.Flows {
		if flow.ForEachRoute == nil ||
			!flowUsesRoutePlaceholder(flow, ovsconfig.PlaceholderRouteNextHopMAC) {
			continue
		}

		for _, route := range snapshot.LearnedRoutes {
			if !routeMatchesForEach(route, flow.ForEachRoute) || !route.NextHop.IsValid() {
				continue
			}

			cleaned := route.NextHop.Unmap().WithZone("")
			if _, ok := resolvedMACs[cleaned]; !ok {
				unresolved[cleaned] = struct{}{}
			}
		}
	}

	if len(unresolved) == 0 {
		return
	}

	var targets []neighborProbeTarget

	m.Lock()
	probe := m.probeNeighbor
	interval := time.Duration(0)
	if m.Env != nil {
		interval = m.Env.ReconcileInterval
	}

	if m.neighborProbes == nil {
		m.neighborProbes = make(map[neighborProbeKey]*neighborProbeState)
	}

	for nextHop := range unresolved {
		connID, ifaceName, ifIndex, ok := findRouteNextHopProbeInterface(
			snapshot.Connections,
			nextHop,
		)
		if !ok {
			continue
		}

		key := neighborProbeKey{
			connectionID: connID,
			kind:         leaseKind(routeNextHopProbeKind),
			ifIndex:      ifIndex,
			target:       nextHop,
		}
		if state, exists := m.neighborProbes[key]; exists && interval > 0 &&
			now.Sub(state.lastProbe) < interval {
			continue
		}

		m.neighborProbes[key] = &neighborProbeState{
			lastProbe: now,
			wait:      interval,
			retryStop: nil,
			retrySeq:  0,
		}
		targets = append(targets, neighborProbeTarget{key: key, ifaceName: ifaceName})
	}

	m.Unlock()

	if probe == nil {
		return
	}

	for _, target := range targets {
		if err := probe(ctx, target.ifaceName, target.key.ifIndex, target.key.target); err != nil {
			slog.DebugContext(
				ctx,
				"OVS route next-hop neighbor probe failed",
				"connection",
				target.key.connectionID,
				"iface",
				target.ifaceName,
				"target",
				target.key.target.String(),
				"err",
				err,
			)
		}
	}
}

func expandForEachRouteFlows(
	ctx context.Context,
	openFlow *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
) (*ovsconfig.OpenFlowConfig, []routeConflict) {
	if openFlow == nil || !hasForEachRouteFlows(openFlow) {
		return openFlow, nil
	}

	entries := make([]expandedFlowEntry, 0, len(openFlow.Flows))
	for _, flow := range openFlow.Flows {
		if flow.ForEachRoute == nil {
			entries = append(entries, expandedFlowEntry{flow: flow, expanded: false})

			continue
		}

		needsAddr := flowUsesRoutePlaceholder(flow, ovsconfig.PlaceholderRouteAddr)
		needsMAC := flowUsesRoutePlaceholder(flow, ovsconfig.PlaceholderRouteNextHopMAC)

		for _, route := range snapshot.LearnedRoutes {
			if !routeMatchesForEach(route, flow.ForEachRoute) {
				continue
			}

			expanded, ok := expandSingleRouteFlow(ctx, flow, route, snapshot, needsAddr, needsMAC)
			if !ok {
				continue
			}

			entries = append(entries, expandedFlowEntry{flow: expanded, expanded: true})
		}
	}

	filtered, conflicts := omitConflictingExpandedFlows(ctx, entries)
	result := *openFlow
	result.Flows = filtered

	return &result, conflicts
}

func expandSingleRouteFlow(
	ctx context.Context,
	template ovsconfig.Flow,
	route bgp.LearnedRoute,
	snapshot wanstate.Snapshot,
	needsAddr bool,
	needsMAC bool,
) (ovsconfig.Flow, bool) {
	var zero ovsconfig.Flow

	if !route.Prefix.IsValid() {
		return zero, false
	}

	prefix := route.Prefix.Masked()
	routeAddr := ""
	if needsAddr {
		if prefix.Bits() != prefix.Addr().BitLen() {
			slog.WarnContext(
				ctx,
				"Skipping non-host route for ${route-addr} template",
				"flow",
				template.Name,
				"prefix",
				prefix.String(),
			)

			return zero, false
		}

		routeAddr = prefix.Addr().String()
	}

	nextHopMAC := ""
	if needsMAC {
		mac, ok := resolveRouteNextHopMAC(snapshot.Connections, route.NextHop)
		if !ok {
			slog.WarnContext(
				ctx,
				"Omitting expanded OpenFlow route rule with unresolved next-hop MAC",
				"flow",
				template.Name,
				"prefix",
				prefix.String(),
				"next_hop",
				route.NextHop.String(),
			)

			return zero, false
		}

		nextHopMAC = mac
	}

	expanded := template
	expanded.Name = template.Name + ":" + prefix.String()
	expanded.ForEachRoute = nil
	expanded.Match = template.Match.Copy()
	expanded.Actions = ovsconfig.CloneActions(template.Actions)
	expanded.Condition = cloneCondition(template.Condition)

	replace := func(target *string) error {
		switch *target {
		case ovsconfig.PlaceholderRoutePrefix:
			*target = prefix.String()
		case ovsconfig.PlaceholderRouteAddr:
			*target = routeAddr
		case ovsconfig.PlaceholderRouteNextHopMAC:
			*target = nextHopMAC
		}

		return nil
	}

	_ = visitMatchPlaceholderStrings(expanded.Match, replace)
	_ = visitActionPlaceholderStrings(expanded.Actions, replace)

	return expanded, true
}

func canonicalExpandedFlowKey(flow ovsconfig.Flow) string {
	var matchJSON []byte
	if !flow.Match.IsEmpty() {
		copied := flow.Match.Copy()
		slices.SortFunc(
			copied.Registers,
			func(left ovsconfig.RegisterMatch, right ovsconfig.RegisterMatch) int {
				return cmp.Compare(left.Index, right.Index)
			},
		)

		encoded, err := json.Marshal(copied)
		if err == nil {
			matchJSON = encoded
		}
	}

	return strconv.FormatUint(uint64(flow.Table), decimalBase) + ":" +
		strconv.FormatUint(uint64(flow.Priority), decimalBase) + ":" + string(matchJSON)
}

func omitConflictingExpandedFlows(
	ctx context.Context,
	entries []expandedFlowEntry,
) ([]ovsconfig.Flow, []routeConflict) {
	groups := make(map[string][]int)
	keyOrder := make([]string, 0)

	for index, entry := range entries {
		if !entry.expanded {
			continue
		}

		key := canonicalExpandedFlowKey(entry.flow)
		if _, exists := groups[key]; !exists {
			keyOrder = append(keyOrder, key)
		}

		groups[key] = append(groups[key], index)
	}

	omitted := make(map[int]bool)
	var conflicts []routeConflict

	for _, key := range keyOrder {
		indices := groups[key]
		if len(indices) < minConflictingFlows {
			continue
		}

		colliding := findCollidingIndices(entries, indices)
		if len(colliding) == 0 {
			continue
		}

		names := make([]string, 0, len(colliding))
		for _, idx := range colliding {
			omitted[idx] = true
			names = append(names, entries[idx].flow.Name)
		}

		slices.Sort(names)
		first := entries[colliding[0]].flow
		conflicts = append(
			conflicts,
			routeConflict{
				table:    first.Table,
				priority: first.Priority,
				flows:    names,
			},
		)
		slog.WarnContext(
			ctx,
			"Omitting conflicting expanded OpenFlow rules",
			"table",
			first.Table,
			"priority",
			first.Priority,
			"flows",
			names,
		)
	}

	flows := make([]ovsconfig.Flow, 0, len(entries)-len(omitted))
	for index, entry := range entries {
		if omitted[index] {
			continue
		}

		flows = append(flows, entry.flow)
	}

	return flows, conflicts
}

func findCollidingIndices(entries []expandedFlowEntry, indices []int) []int {
	collidingSet := make(map[int]bool)

	for leftPos := range indices {
		leftIdx := indices[leftPos]
		for rightPos := leftPos + 1; rightPos < len(indices); rightPos++ {
			rightIdx := indices[rightPos]
			if mutuallyExclusiveConditions(
				entries[leftIdx].flow.Condition,
				entries[rightIdx].flow.Condition,
			) {
				continue
			}

			collidingSet[leftIdx] = true
			collidingSet[rightIdx] = true
		}
	}

	if len(collidingSet) == 0 {
		return nil
	}

	colliding := make([]int, 0, len(collidingSet))

	for _, idx := range indices {
		if collidingSet[idx] {
			colliding = append(colliding, idx)
		}
	}

	return colliding
}
