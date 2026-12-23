package ovs

// Next-hop hardware address resolution maps a WAN connection's active default
// gateway IP to its resolved kernel neighbor MAC on the connection's Linux
// interface. When a link is up with a known gateway IP and lacks a resolved
// kernel neighbor entry, the module triggers one rate-limited kernel probe.
//
// Example:
//
//	connection "isp" default route via fe80::1 + REACHABLE 00:00:5e:00:53:01
//	-> ${ipv6-next-hop-mac:isp} binds to 00:00:5e:00:53:01

import (
	"context"
	"errors"
	"log/slog"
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
	status leaseResolution
	mac    string
}

type neighborProbeKey struct {
	connectionID string
	kind         leaseKind
	ifIndex      int
	target       netip.Addr
}

type neighborProbeTarget struct {
	key       neighborProbeKey
	ifaceName string
}

type nextHopWant struct {
	ipv4 bool
	ipv6 bool
}

func (v leaseValues) resolveMACState(kind leaseKind, connectionID string) resolvedMAC {
	mac, err := v.nextHopMAC(kind, connectionID)
	if err == nil {
		return resolvedMAC{status: leaseResolutionValid, mac: mac}
	}

	if unavailable, ok := errors.AsType[unavailableLeaseError](err); ok &&
		errors.Is(unavailable.reason, errNextHopAmbiguous) {
		return resolvedMAC{status: leaseResolutionAmbiguous, mac: ""}
	}

	return resolvedMAC{status: leaseResolutionMissing, mac: ""}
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

	return "", unavailableLeaseError{reference: reference, reason: errNextHopMissing}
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
	case ipv4Lease, ipv6Delegation:
		return netip.Addr{}, errLeaseOperand
	default:
		return netip.Addr{}, errLeaseOperand
	}

	gateway, status := defaultGatewayFromAssignments(familyState.Assignments, wantIPv4, v.now)
	if status != leaseResolutionMissing {
		if status == leaseResolutionAmbiguous {
			return netip.Addr{}, unavailableLeaseError{
				reference: reference,
				reason:    errNextHopAmbiguous,
			}
		}

		return gateway, nil
	}

	gateway, status = defaultGatewayFromRoutes(familyState.Routes, wantIPv4)
	if status != leaseResolutionMissing {
		if status == leaseResolutionAmbiguous {
			return netip.Addr{}, unavailableLeaseError{
				reference: reference,
				reason:    errNextHopAmbiguous,
			}
		}

		return gateway, nil
	}

	if gateway, ok := validNextHopAddr(familyState.ConfiguredGateway, wantIPv4); ok {
		return gateway, nil
	}

	return netip.Addr{}, unavailableLeaseError{reference: reference, reason: errNextHopMissing}
}

func defaultGatewayFromAssignments(
	assignments []interfaceintent.Assignment,
	wantIPv4 bool,
	now time.Time,
) (netip.Addr, leaseResolution) {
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
		return netip.Addr{}, leaseResolutionMissing
	}

	if ambiguous {
		return netip.Addr{}, leaseResolutionAmbiguous
	}

	return bestAddr, leaseResolutionValid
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
) (netip.Addr, leaseResolution) {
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
		return netip.Addr{}, leaseResolutionMissing
	}

	if ambiguous {
		return netip.Addr{}, leaseResolutionAmbiguous
	}

	return bestAddr, leaseResolutionValid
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
				case ipv4Lease, ipv6Delegation:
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

	values := leaseValues{connections: snapshot.Connections, now: now}
	var targets []neighborProbeTarget

	m.Lock()
	probe := m.probeNeighbor
	interval := time.Duration(0)
	if m.Env != nil {
		interval = m.Env.ReconcileInterval
	}

	for connectionID, want := range needed {
		if want.ipv4 {
			if target, needsProbe := m.planNeighborProbeLocked(
				values,
				snapshot,
				leases,
				connectionID,
				ipv4NextHopMAC,
				now,
				interval,
			); needsProbe {
				targets = append(targets, target)
			}
		}

		if want.ipv6 {
			if target, needsProbe := m.planNeighborProbeLocked(
				values,
				snapshot,
				leases,
				connectionID,
				ipv6NextHopMAC,
				now,
				interval,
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
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	connectionID string,
	kind leaseKind,
	now time.Time,
	interval time.Duration,
) (neighborProbeTarget, bool) {
	var zero neighborProbeTarget

	resolved := leases[connectionID].ipv4NHMAC
	if kind == ipv6NextHopMAC {
		resolved = leases[connectionID].ipv6NHMAC
	}

	if resolved.status == leaseResolutionValid {
		m.clearNeighborProbeLocked(connectionID, kind)

		return zero, false
	}

	if resolved.status == leaseResolutionAmbiguous {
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
		m.neighborProbes = make(map[neighborProbeKey]time.Time)
	}

	if last, exists := m.neighborProbes[key]; exists && interval > 0 && now.Sub(last) < interval {
		return zero, false
	}

	m.clearNeighborProbeLocked(connectionID, kind)
	m.neighborProbes[key] = now

	return neighborProbeTarget{key: key, ifaceName: conn.ActualName}, true
}

func (m *module) clearNeighborProbeLocked(connectionID string, kind leaseKind) {
	for existing := range m.neighborProbes {
		if existing.connectionID == connectionID && existing.kind == kind {
			delete(m.neighborProbes, existing)
		}
	}
}
