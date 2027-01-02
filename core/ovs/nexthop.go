package ovs

// Next-hop hardware address resolution maps a WAN connection's active default
// gateway IP to its resolved kernel neighbor MAC on the connection's Linux
// interface. When a link is up with a known gateway IP and lacks a resolved
// kernel neighbor entry (including NUD_FAILED), the value is pending and the
// module triggers an immediate kernel probe with bounded backoff.
//
// Example:
//
//	connection "isp" default route via fe80::1 + REACHABLE 00:00:5e:00:53:01
//	-> ${ipv6-next-hop-mac:isp} binds to 00:00:5e:00:53:01

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

const (
	ipv4NextHopMAC leaseKind = "ipv4-next-hop-mac"
	ipv6NextHopMAC leaseKind = "ipv6-next-hop-mac"
	rtnUnicast               = 1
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

type neighborProbeKey struct {
	ConnectionID string
	Kind         leaseKind
	IfIndex      int
	Target       netip.Addr
}

type neighborProbeState struct {
	LastProbe time.Time
	Wait      time.Duration
	RetryStop func()
	RetrySeq  uint64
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

		if entry.HardwareAddr != "" && netstate.IsResolvedNeighborState(entry.State) {
			return entry.HardwareAddr, nil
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
	routes []netstate.CurrentRoute,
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

func isDefaultObservedRoute(route netstate.CurrentRoute) bool {
	if route.Type != 0 && route.Type != rtnUnicast {
		return false
	}

	return route.Dest == "default" || route.Dest == "0.0.0.0/0" || route.Dest == "::/0"
}

func observedRouteGateways(route netstate.CurrentRoute, wantIPv4 bool) []netip.Addr {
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
