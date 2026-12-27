package ovs

// Next-hop hardware address resolution maps a WAN connection's active default
// gateway IP to its resolved kernel neighbor MAC on the connection's Linux
// interface. When a link is up with a known gateway IP and lacks a resolved
// kernel neighbor entry (including NUD_FAILED), the module retains the last
// resolved MAC for that gateway IP if one is cached, reports pending otherwise,
// and triggers an immediate kernel probe with bounded backoff. The cache clears
// when the link goes down, the gateway IP changes, or the module resets.
//
// Example:
//
//	connection "isp" default route via fe80::1 + REACHABLE 00:00:5e:00:53:01
//	-> ${ipv6-next-hop-mac:isp} binds to 00:00:5e:00:53:01

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	ipv4NextHopMAC leaseKind = "ipv4-next-hop-mac"
	ipv6NextHopMAC leaseKind = "ipv6-next-hop-mac"
)

var (
	errNextHopMissing   = errors.New("connection lacks a resolved next-hop hardware address")
	errNextHopAmbiguous = errors.New("connection has multiple distinct next-hop gateways")
)

type resolvedMAC struct {
	state     LiveValueState
	ambiguous bool
	mac       string
}

type nextHopMACKey struct {
	connectionID string
	kind         leaseKind
}

type cachedNextHopMAC struct {
	gateway netip.Addr
	mac     string
}

type neighborProbeKey struct {
	connectionID string
	kind         leaseKind
	ifIndex      int
	target       netip.Addr
}

type neighborProbeState struct {
	lastProbe time.Time
	wait      time.Duration
	retryStop func()
	retrySeq  uint64
}

type neighborProbeTarget struct {
	key       neighborProbeKey
	ifaceName string
}

type nextHopWant struct {
	ipv4 bool
	ipv6 bool
}

type gatewayResolution uint8

const (
	gatewayMissing gatewayResolution = iota
	gatewayValid
	gatewayAmbiguous
)

func (v leaseValues) classifyMissingNextHop(
	kind leaseKind,
	connectionID string,
	hasGateway bool,
) LiveValueState {
	conn, exists := v.connections[connectionID]
	if !exists {
		return LiveValuePending
	}

	if conn.LinkState == "absent" {
		return LiveValueWithdrawn
	}

	if hasGateway {
		return LiveValuePending
	}

	familyState := conn.IPv4
	if kind == ipv6NextHopMAC {
		familyState = conn.IPv6
	}

	if isPendingObservation(conn.Observation) || isPendingAcquisition(familyState.Acquisition) {
		return LiveValuePending
	}

	return LiveValueWithdrawn
}

func (v leaseValues) resolveMACState(kind leaseKind, connectionID string) resolvedMAC {
	mac, err := v.nextHopMAC(kind, connectionID)
	if err == nil {
		return resolvedMAC{state: LiveValueKnown, ambiguous: false, mac: mac}
	}

	if unavailable, ok := errors.AsType[unavailableLeaseError](err); ok {
		return resolvedMAC{
			state:     unavailable.state,
			ambiguous: errors.Is(unavailable.reason, errNextHopAmbiguous),
			mac:       "",
		}
	}

	return resolvedMAC{
		state:     v.classifyMissingNextHop(kind, connectionID, false),
		ambiguous: false,
		mac:       "",
	}
}

func (v leaseValues) nextHopMAC(kind leaseKind, connectionID string) (string, error) {
	reference := string(kind) + ":" + connectionID
	gateway, err := v.nextHopGateway(kind, connectionID)
	if err != nil {
		return "", err
	}

	connection := v.connections[connectionID]
	familyState := connection.IPv4
	if kind == ipv6NextHopMAC {
		familyState = connection.IPv6
	}

	targetIP := gateway.Unmap().WithZone("").String()

	for _, entry := range familyState.Neighbors {
		if entry.IP != targetIP {
			continue
		}

		if entry.HardwareAddr != "" && netif.IsResolvedNeighborState(entry.State) {
			return entry.HardwareAddr, nil
		}
	}

	if connection.LinkState == "up" && len(v.fallbackNextHopMACs) > 0 {
		key := nextHopMACKey{connectionID: connectionID, kind: kind}
		if cached, ok := v.fallbackNextHopMACs[key]; ok &&
			cached.gateway == gateway &&
			cached.mac != "" {
			return cached.mac, nil
		}
	}

	return "", unavailableLeaseError{
		reference:  reference,
		connection: connectionID,
		family:     kind.family(),
		state:      v.classifyMissingNextHop(kind, connectionID, true),
		omitReason: OmitReasonNoNextHop,
		reason:     errNextHopMissing,
	}
}

func (v leaseValues) nextHopGateway(kind leaseKind, connectionID string) (netip.Addr, error) {
	reference := string(kind) + ":" + connectionID
	connection := v.connections[connectionID]

	var (
		familyState wanstate.FamilyState
		wantIPv4    bool
	)

	switch kind {
	case ipv4NextHopMAC:
		familyState = connection.IPv4
		wantIPv4 = true
	case ipv6NextHopMAC:
		familyState = connection.IPv6
		wantIPv4 = false
	case ipv4Lease, ipv6Delegation, localMAC:
		return netip.Addr{}, errLeaseOperand
	default:
		return netip.Addr{}, errLeaseOperand
	}

	gateway, status := defaultGatewayFromAssignments(familyState.Assignments, wantIPv4, v.now)
	if status != gatewayMissing {
		if status == gatewayAmbiguous {
			return netip.Addr{}, unavailableLeaseError{
				reference:  reference,
				connection: connectionID,
				family:     kind.family(),
				state:      LiveValueWithdrawn,
				omitReason: OmitReasonAmbiguous,
				reason:     errNextHopAmbiguous,
			}
		}

		return gateway, nil
	}

	gateway, status = defaultGatewayFromRoutes(familyState.Routes, wantIPv4)
	if status != gatewayMissing {
		if status == gatewayAmbiguous {
			return netip.Addr{}, unavailableLeaseError{
				reference:  reference,
				connection: connectionID,
				family:     kind.family(),
				state:      LiveValueWithdrawn,
				omitReason: OmitReasonAmbiguous,
				reason:     errNextHopAmbiguous,
			}
		}

		return gateway, nil
	}

	if gateway, ok := validNextHopAddr(familyState.ConfiguredGateway, wantIPv4); ok {
		return gateway, nil
	}

	return netip.Addr{}, unavailableLeaseError{
		reference:  reference,
		connection: connectionID,
		family:     kind.family(),
		state:      v.classifyMissingNextHop(kind, connectionID, false),
		omitReason: OmitReasonNoNextHop,
		reason:     errNextHopMissing,
	}
}

func defaultGatewayFromAssignments(
	assignments []interfaceintent.Assignment,
	wantIPv4 bool,
	now time.Time,
) (netip.Addr, gatewayResolution) {
	var (
		bestMetric uint32
		hasBest    bool
		bestAddr   netip.Addr
		ambiguous  bool
	)

	for _, assignment := range assignments {
		if !isDefaultGatewayAssignment(assignment, now) {
			continue
		}

		addr, ok := validNextHopAddr(assignment.Route.Gateway, wantIPv4)
		if !ok {
			continue
		}

		metric := assignment.Route.Metric
		if !hasBest || metric < bestMetric {
			hasBest = true
			bestMetric = metric
			bestAddr = addr
			ambiguous = false

			continue
		}

		if metric == bestMetric && addr != bestAddr {
			ambiguous = true
		}
	}

	if !hasBest {
		return netip.Addr{}, gatewayMissing
	}

	if ambiguous {
		return netip.Addr{}, gatewayAmbiguous
	}

	return bestAddr, gatewayValid
}

func isDefaultGatewayAssignment(assignment interfaceintent.Assignment, now time.Time) bool {
	if !assignment.Valid || assignment.Route == nil {
		return false
	}

	switch assignment.Kind {
	case interfaceintent.AssignmentDHCPv4,
		interfaceintent.AssignmentRARoute,
		interfaceintent.AssignmentStaticRoute:
	case interfaceintent.AssignmentStatic,
		interfaceintent.AssignmentDHCPv6IANA,
		interfaceintent.AssignmentDHCPv6IAPD,
		interfaceintent.AssignmentSLAAC,
		interfaceintent.AssignmentMapped,
		interfaceintent.AssignmentNPTExternal:
		return false
	default:
		return false
	}

	if deadline := assignment.ValidUntil; deadline != nil && !deadline.IsZero() &&
		!now.Before(*deadline) {
		return false
	}

	return assignment.Route.Destination.IsValid() && assignment.Route.Destination.Bits() == 0
}

func defaultGatewayFromRoutes(
	routes []netif.CurrentRoute,
	wantIPv4 bool,
) (netip.Addr, gatewayResolution) {
	var (
		bestMetric int
		hasBest    bool
		bestAddr   netip.Addr
		ambiguous  bool
	)

	for _, route := range routes {
		if !isDefaultObservedRoute(route) {
			continue
		}

		gateways := observedRouteGateways(route, wantIPv4)
		for _, addr := range gateways {
			if !hasBest || route.Metric < bestMetric {
				hasBest = true
				bestMetric = route.Metric
				bestAddr = addr
				ambiguous = false

				continue
			}

			if route.Metric == bestMetric && addr != bestAddr {
				ambiguous = true
			}
		}
	}

	if !hasBest {
		return netip.Addr{}, gatewayMissing
	}

	if ambiguous {
		return netip.Addr{}, gatewayAmbiguous
	}

	return bestAddr, gatewayValid
}

func isDefaultObservedRoute(route netif.CurrentRoute) bool {
	if route.Type != 0 && route.Type != unix.RTN_UNICAST {
		return false
	}

	return route.Dest == "default" || route.Dest == "0.0.0.0/0" || route.Dest == "::/0"
}

func observedRouteGateways(route netif.CurrentRoute, wantIPv4 bool) []netip.Addr {
	var gateways []netip.Addr

	if len(route.NextHops) > 0 {
		for _, hop := range route.NextHops {
			if addr, ok := parseValidNextHopString(hop.Via, wantIPv4); ok {
				gateways = append(gateways, addr)
			}
		}

		return gateways
	}

	if addr, ok := parseValidNextHopString(route.Via, wantIPv4); ok {
		gateways = append(gateways, addr)
	}

	return gateways
}

func parseValidNextHopString(raw string, wantIPv4 bool) (netip.Addr, bool) {
	if raw == "" {
		return netip.Addr{}, false
	}

	parsed, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}

	return validNextHopAddr(parsed, wantIPv4)
}

func validNextHopAddr(addr netip.Addr, wantIPv4 bool) (netip.Addr, bool) {
	if !addr.IsValid() {
		return netip.Addr{}, false
	}

	cleaned := addr.Unmap().WithZone("")
	if cleaned.IsUnspecified() || cleaned.IsMulticast() {
		return netip.Addr{}, false
	}

	if wantIPv4 {
		return cleaned, cleaned.Is4()
	}

	return cleaned, cleaned.Is6() && !cleaned.Is4In6()
}

func referencedNextHopPlaceholders(rules *ovsconfig.OpenFlowConfig) map[string]nextHopWant {
	if rules == nil {
		return nil
	}

	needed := make(map[string]nextHopWant)
	collectText := func(text string) {
		for {
			_, rest, found := strings.Cut(text, "${")
			if !found {
				return
			}

			ref, after, closed := strings.Cut(rest, "}")
			if !closed {
				return
			}

			kind, connectionID, ok := strings.Cut(ref, ":")
			if ok && connectionID != "" {
				entry := needed[connectionID]
				switch leaseKind(kind) {
				case ipv4NextHopMAC:
					entry.ipv4 = true
					needed[connectionID] = entry
				case ipv6NextHopMAC:
					entry.ipv6 = true
					needed[connectionID] = entry
				case ipv4Lease, ipv6Delegation, localMAC:
				}
			}

			text = after
		}
	}

	for index := range rules.Flows {
		forEachMatchString(rules.Flows[index].Match, collectText)
		forEachActionString(rules.Flows[index].Actions, collectText)
	}

	for groupIndex := range rules.Groups {
		for bucketIndex := range rules.Groups[groupIndex].Buckets {
			forEachActionString(rules.Groups[groupIndex].Buckets[bucketIndex].Actions, collectText)
		}
	}

	return needed
}

func neighborProbeBounds(
	settings ovsconfig.Config,
	reconcileInterval time.Duration,
) (time.Duration, time.Duration) {
	initial := time.Duration(settings.StatusPollMillis) * time.Millisecond
	if initial <= 0 && settings.OpenFlow != nil {
		initial = time.Duration(settings.OpenFlow.ReconnectMaxMillis) * time.Millisecond
	}

	maxWait := reconcileInterval
	if maxWait <= 0 {
		maxWait = time.Duration(settings.TimeoutMillis) * time.Millisecond
	}

	if initial <= 0 {
		initial = maxWait
	}

	if maxWait <= 0 {
		maxWait = initial
	}

	if initial > maxWait {
		initial = maxWait
	}

	return initial, maxWait
}

func nextNeighborProbeWait(current, initial, maxWait time.Duration) time.Duration {
	if initial <= 0 || maxWait <= 0 {
		return 0
	}

	if current <= 0 {
		return initial
	}

	if current >= maxWait || current > maxWait/portBackoffMultiplier {
		return maxWait
	}

	return current * portBackoffMultiplier
}

func (m *module) triggerMissingNeighborProbes(
	ctx context.Context,
	settings ovsconfig.Config,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	now time.Time,
) {
	needed := referencedNextHopPlaceholders(settings.OpenFlow)
	if len(needed) == 0 {
		return
	}

	values := leaseValues{
		connections:    snapshot.Connections,
		now:            now,
		lookupLocalMAC: nil,
	}
	var targets []neighborProbeTarget

	m.Lock()
	probe := m.probeNeighbor
	interval := time.Duration(0)
	if m.Env != nil {
		interval = m.Env.ReconcileInterval
	}

	initial, maxWait := neighborProbeBounds(settings, interval)

	for connectionID, want := range needed {
		if want.ipv4 {
			if target, needsProbe := m.planNeighborProbeLocked(
				ctx,
				values,
				snapshot,
				leases,
				connectionID,
				ipv4NextHopMAC,
				now,
				initial,
				maxWait,
			); needsProbe {
				targets = append(targets, target)
			}
		}

		if want.ipv6 {
			if target, needsProbe := m.planNeighborProbeLocked(
				ctx,
				values,
				snapshot,
				leases,
				connectionID,
				ipv6NextHopMAC,
				now,
				initial,
				maxWait,
			); needsProbe {
				targets = append(targets, target)
			}
		}
	}

	m.Unlock()

	if probe == nil {
		return
	}

	for _, target := range targets {
		if err := probe(ctx, target.ifaceName, target.key.ifIndex, target.key.target); err != nil {
			slog.DebugContext(
				ctx,
				"OVS next-hop neighbor probe failed",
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

func (m *module) planNeighborProbeLocked(
	ctx context.Context,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	connectionID string,
	kind leaseKind,
	now time.Time,
	initial time.Duration,
	maxWait time.Duration,
) (neighborProbeTarget, bool) {
	var zero neighborProbeTarget

	resolved := leases[connectionID].ipv4NHMAC
	if kind == ipv6NextHopMAC {
		resolved = leases[connectionID].ipv6NHMAC
	}

	if resolved.ambiguous {
		return zero, false
	}

	if _, liveErr := values.nextHopMAC(kind, connectionID); liveErr == nil {
		m.clearNeighborProbeLocked(connectionID, kind)

		return zero, false
	}

	conn, ok := snapshot.Connections[connectionID]
	if !ok || conn.LinkState != "up" || conn.IfIndex <= 0 || conn.ActualName == "" {
		return zero, false
	}

	gateway, err := values.nextHopGateway(kind, connectionID)
	if err != nil || !gateway.IsValid() {
		return zero, false
	}

	key := neighborProbeKey{
		connectionID: connectionID,
		kind:         kind,
		ifIndex:      conn.IfIndex,
		target:       gateway,
	}
	if m.neighborProbes == nil {
		m.neighborProbes = make(map[neighborProbeKey]*neighborProbeState)
	}

	state, exists := m.neighborProbes[key]
	if exists && state.wait > 0 && now.Sub(state.lastProbe) < state.wait {
		return zero, false
	}

	var prevWait time.Duration
	if exists {
		prevWait = state.wait
	}

	m.clearNeighborProbeLocked(connectionID, kind)

	nextWait := nextNeighborProbeWait(prevWait, initial, maxWait)
	nextState := &neighborProbeState{
		lastProbe: now,
		wait:      nextWait,
		retryStop: nil,
		retrySeq:  1,
	}
	if exists {
		nextState.retrySeq = state.retrySeq + 1
	}

	m.neighborProbes[key] = nextState
	m.scheduleNeighborProbeRetryLocked(ctx, key, nextState)

	return neighborProbeTarget{key: key, ifaceName: conn.ActualName}, true
}

func (m *module) scheduleNeighborProbeRetryLocked(
	ctx context.Context,
	key neighborProbeKey,
	state *neighborProbeState,
) {
	if state.wait <= 0 || m.Env == nil || m.Env.RequestReconcile == nil || ctx.Err() != nil {
		return
	}

	seq := state.retrySeq
	state.retryStop = m.scheduleRetryTimerLocked(
		ctx,
		state.wait,
		"OVS next-hop neighbor probe timer panicked",
		func() { m.onNeighborProbeRetryTimer(key, seq) },
	)
}

func (m *module) onNeighborProbeRetryTimer(key neighborProbeKey, seq uint64) {
	m.Lock()
	state, exists := m.neighborProbes[key]
	active := exists && state.retrySeq == seq
	if active {
		state.retryStop = nil
	}

	m.Unlock()

	if active && m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile("retry next-hop neighbor probe")
	}
}

func (m *module) clearNeighborProbeLocked(connectionID string, kind leaseKind) {
	for existing, state := range m.neighborProbes {
		if existing.connectionID == connectionID && existing.kind == kind {
			if state != nil && state.retryStop != nil {
				state.retryStop()
				state.retryStop = nil
			}

			delete(m.neighborProbes, existing)
		}
	}
}

func (m *module) clearAllNeighborProbesLocked() {
	for existing, state := range m.neighborProbes {
		if state != nil && state.retryStop != nil {
			state.retryStop()
			state.retryStop = nil
		}

		delete(m.neighborProbes, existing)
	}

	clear(m.lastKnownNextHopMACs)
}

func (m *module) updateLastKnownNextHopMACs(
	connections map[string]wanstate.ConnectionState,
	now time.Time,
) map[nextHopMACKey]cachedNextHopMAC {
	rawValues := leaseValues{
		connections:         connections,
		now:                 now,
		lookupLocalMAC:      nil,
		fallbackNextHopMACs: nil,
	}
	kinds := [2]leaseKind{ipv4NextHopMAC, ipv6NextHopMAC}

	m.Lock()
	defer m.Unlock()

	if m.lastKnownNextHopMACs == nil {
		m.lastKnownNextHopMACs = make(map[nextHopMACKey]cachedNextHopMAC)
	}

	for key := range m.lastKnownNextHopMACs {
		if _, exists := connections[key.connectionID]; !exists {
			delete(m.lastKnownNextHopMACs, key)
		}
	}

	for connectionID, conn := range connections {
		for _, kind := range kinds {
			key := nextHopMACKey{connectionID: connectionID, kind: kind}
			if conn.LinkState != "up" {
				delete(m.lastKnownNextHopMACs, key)

				continue
			}

			gateway, gwErr := rawValues.nextHopGateway(kind, connectionID)
			if gwErr != nil || !gateway.IsValid() {
				delete(m.lastKnownNextHopMACs, key)

				continue
			}

			if mac, macErr := rawValues.nextHopMAC(kind, connectionID); macErr == nil && mac != "" {
				m.lastKnownNextHopMACs[key] = cachedNextHopMAC{
					gateway: gateway,
					mac:     mac,
				}

				continue
			}

			if cached, exists := m.lastKnownNextHopMACs[key]; exists && cached.gateway != gateway {
				delete(m.lastKnownNextHopMACs, key)
			}
		}
	}

	return maps.Clone(m.lastKnownNextHopMACs)
}
