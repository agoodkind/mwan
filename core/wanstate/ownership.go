package wanstate

// Connection ownership state combines configured intent, protocol assignments,
// and observed kernel link, address, route, and neighbor entries per connection.
//
// Example:
//
//	connection "isp" stores static gateway, DHCPv4 lease, and live neighbor MACs

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

// RecentTransitionLimit bounds operational history per connection.
const RecentTransitionLimit = 32

type addressFamily string

const (
	familyIPv4        addressFamily = "ipv4"
	familyIPv6        addressFamily = "ipv6"
	netlinkFamilyIPv6               = "inet6"
)

// FamilyState keeps protocol decisions separate from observed kernel state.
type FamilyState struct {
	Acquisition            string
	AssignmentValid        string
	LeasePersistence       string
	leasePersistenceReason string
	Firewall               string
	Routing                string
	routingReason          string
	Readiness              string
	Path                   PathReadiness
	Assignments            []interfaceintent.Assignment
	LastApply              ApplyResult
	Addresses              []netstate.CurrentAddr
	Routes                 []netstate.CurrentRoute
	Neighbors              []netstate.CurrentNeighbor
	ConfiguredGateway      netip.Addr
}

// ApplyResult records the last operation reported by the component owner.
type ApplyResult struct {
	Operation  string
	Dependency string
	Result     string
	Reason     string
	At         time.Time
}

// PendingRemoval reports failed cleanup for a removed connection.
type PendingRemoval struct {
	ConnectionID string
	Name         string
	Family       string
	Apply        ApplyResult
}

// ReplacePendingRemovals publishes cleanup failures from one completed pass.
//
// It sets Apply.At to the store clock when Apply.At is zero and replaces
// the stored map under lock so callers read a consistent snapshot.
//
// Example:
//
//	After address reconciliation finishes deleting stale routes, callers
//	replace pending removals with any interfaces that failed cleanup.
func (s *Store) ReplacePendingRemovals(pending []PendingRemoval) {
	next := make(map[string]PendingRemoval, len(pending))
	for _, value := range pending {
		if value.Apply.At.IsZero() {
			value.Apply.At = time.Now()
		}

		next[value.ConnectionID+"/"+value.Family] = value
	}

	s.mu.Lock()
	s.pendingRemovals = next
	s.mu.Unlock()
}

// Transition identifies a state change within one daemon run.
type Transition struct {
	ID         string
	At         time.Time
	Family     string
	Previous   string
	Current    string
	Operation  string
	Dependency string
	Reason     string
}

// ConnectionState is the current ownership and observation for one stable ID.
type ConnectionState struct {
	ID                string
	ConfiguredName    string
	Owner             interfaceintent.Owner
	ActualName        string
	IfIndex           int
	LinkState         string
	Observation       string
	ObservationAt     time.Time
	ObservationReason string
	ObservedAt        time.Time
	LastApply         ApplyResult
	IPv4              FamilyState
	IPv6              FamilyState
	Recent            []Transition
}

func cloneAssignment(value interfaceintent.Assignment) interfaceintent.Assignment {
	value.DNS = slices.Clone(value.DNS)
	cloneTime := func(source *time.Time) *time.Time {
		if source == nil {
			return nil
		}

		copied := *source

		return &copied
	}
	value.RenewAt = cloneTime(value.RenewAt)
	value.RebindAt = cloneTime(value.RebindAt)
	value.PreferredUntil = cloneTime(value.PreferredUntil)
	value.ValidUntil = cloneTime(value.ValidUntil)
	if value.IAID != nil {
		id := *value.IAID
		value.IAID = &id
	}

	if value.Route != nil {
		route := *value.Route
		value.Route = &route
	}

	return value
}

func cloneFamily(value FamilyState) FamilyState {
	value.Addresses = slices.Clone(value.Addresses)
	value.Routes = slices.Clone(value.Routes)
	value.Neighbors = slices.Clone(value.Neighbors)

	value.Path.History = slices.Clone(value.Path.History)
	for i := range value.Routes {
		value.Routes[i].NextHops = slices.Clone(value.Routes[i].NextHops)
	}

	value.Assignments = slices.Clone(value.Assignments)
	for i := range value.Assignments {
		value.Assignments[i] = cloneAssignment(value.Assignments[i])
	}

	return value
}

func cloneConnection(value ConnectionState) ConnectionState {
	value.IPv4 = cloneFamily(value.IPv4)
	value.IPv6 = cloneFamily(value.IPv6)
	value.Recent = slices.Clone(value.Recent)

	return value
}

func newFamilyState() FamilyState {
	return FamilyState{
		Acquisition:            string(HealthUnknown),
		AssignmentValid:        string(HealthUnknown),
		LeasePersistence:       string(HealthUnknown),
		leasePersistenceReason: "",
		Firewall:               string(HealthUnknown),
		Routing:                string(HealthUnknown),
		routingReason:          "",
		Readiness:              string(HealthUnknown),
		Path:                   noPath(),
		Assignments:            nil,
		LastApply: ApplyResult{
			Operation:  "",
			Dependency: "",
			Result:     "",
			Reason:     "",
			At:         time.Time{},
		},
		Addresses:         nil,
		Routes:            nil,
		Neighbors:         nil,
		ConfiguredGateway: netip.Addr{},
	}
}

// SetLeasePersistence records lease storage outcome for a connection family
// separately from forwarding readiness.
//
// DHCP lease persistence writers invoke SetLeasePersistence after saving or
// failing to save a lease file. It appends a transition when the result or
// reason changes from the stored value and logs outside the store lock.
//
// Example:
//
//	When saving the DHCPv6-PD lease file for enwan0 fails on a read-only
//	filesystem, SetLeasePersistence logs the failure transition.
func (s *Store) SetLeasePersistence(connID, family, result, reason string) {
	s.mu.Lock()
	current, ok := s.connections[connID]
	if !ok {
		s.mu.Unlock()

		return
	}

	var state *FamilyState
	switch addressFamily(family) {
	case familyIPv4:
		state = &current.IPv4
	case familyIPv6:
		state = &current.IPv6
	default:
		s.mu.Unlock()

		return
	}

	previous := state.LeasePersistence
	state.LeasePersistence = result
	var transition *Transition
	if result != previous || reason != state.leasePersistenceReason {
		value := s.addTransitionLocked(
			&current,
			family,
			previous,
			result,
			"persist-lease",
			"storage",
			reason,
			time.Now(),
		)
		transition = &value
	}

	state.leasePersistenceReason = reason
	s.connections[connID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logOwnershipTransition(logger, connID, transition)
}

// SetFamilyApplyResult records a kernel operation for one address family.
//
// It keeps kernel apply status separate from protocol assignment validity
// and timestamps empty results using the store clock.
//
// Example:
//
//	When adding an IPv6 default route on wan0 fails with permission denied,
//	SetFamilyApplyResult stores the failure without clearing its DHCP lease.
func (s *Store) SetFamilyApplyResult(connID, family string, result ApplyResult) {
	if result.At.IsZero() {
		result.At = time.Now()
	}

	s.mu.Lock()
	current, ok := s.connections[connID]
	if !ok {
		s.mu.Unlock()

		return
	}

	var state *FamilyState
	switch addressFamily(family) {
	case familyIPv4:
		state = &current.IPv4
	case familyIPv6:
		state = &current.IPv6
	default:
		s.mu.Unlock()

		return
	}

	previous := state.LastApply.Result
	previousReason := state.LastApply.Reason
	if previous == "" {
		previous = string(HealthUnknown)
	}

	state.LastApply = result
	state.Routing = result.Result
	var transition *Transition
	if result.Result != previous || result.Reason != previousReason {
		value := s.addTransitionLocked(
			&current,
			family,
			previous,
			result.Result,
			result.Operation,
			result.Dependency,
			result.Reason,
			result.At,
		)
		transition = &value
	}

	s.connections[connID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logOwnershipTransition(logger, connID, transition)
}

// SetConnections replaces configured identities and preserves state by ID.
//
// Existing connections retain observed kernel fields and transition history
// while updating ConfiguredName and Owner. Removed connections are dropped.
//
// Example:
//
//	Reloading network.json with a renamed WAN interface updates its
//	ConfiguredName while preserving the live link state and lease history.
func (s *Store) SetConnections(connections []interfaceintent.Connection) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := make(map[string]ConnectionState, len(connections))
	for _, connection := range connections {
		connID := connection.ID.String()
		var configuredV4, configuredV6 netip.Addr
		if connection.IPv4 != nil {
			configuredV4 = connection.IPv4.Gateway
		}

		if connection.IPv6 != nil {
			configuredV6 = connection.IPv6.Gateway
		}

		if current, exists := s.connections[connID]; exists {
			current.ConfiguredName = connection.Name
			current.Owner = connection.Owner
			current.IPv4.ConfiguredGateway = configuredV4
			current.IPv6.ConfiguredGateway = configuredV6
			next[connID] = current

			continue
		}

		ipv4State := newFamilyState()
		ipv4State.ConfiguredGateway = configuredV4
		ipv6State := newFamilyState()
		ipv6State.ConfiguredGateway = configuredV6

		next[connID] = ConnectionState{
			ID:                connID,
			ConfiguredName:    connection.Name,
			Owner:             connection.Owner,
			ActualName:        "",
			IfIndex:           0,
			LinkState:         string(HealthUnknown),
			Observation:       string(HealthUnknown),
			ObservationAt:     time.Time{},
			ObservationReason: "",
			ObservedAt:        time.Time{},
			LastApply: ApplyResult{
				Operation:  "",
				Dependency: "",
				Result:     "",
				Reason:     "",
				At:         time.Time{},
			},
			Recent: nil,
			IPv4:   ipv4State,
			IPv6:   ipv6State,
		}
	}

	s.connections = next
}

// SetAssignment records protocol evidence separately from kernel lifetimes.
//
// It updates acquisition mode, validity status, and assignment metadata for
// connectionID and family under the store lock.
//
// Example:
//
//	After DHCPv4 renews a lease on wan0, SetAssignment records the acquired
//	address and validity state separately from netlink observations.
func (s *Store) SetAssignment(
	connectionID string,
	family string,
	acquisition string,
	validity string,
	assignments []interfaceintent.Assignment,
) {
	s.mu.Lock()
	current, ok := s.connections[connectionID]
	if !ok {
		s.mu.Unlock()

		return
	}

	var state *FamilyState
	switch addressFamily(family) {
	case familyIPv4:
		state = &current.IPv4
	case familyIPv6:
		state = &current.IPv6
	default:
		s.mu.Unlock()

		return
	}

	previous := state.Acquisition + "/" + state.AssignmentValid
	state.Acquisition = acquisition
	state.AssignmentValid = validity
	state.Assignments = cloneFamily(FamilyState{
		Acquisition:            "",
		AssignmentValid:        "",
		LeasePersistence:       "",
		leasePersistenceReason: "",
		Firewall:               "",
		Routing:                "",
		routingReason:          "",
		Readiness:              "",
		Path:                   noPath(),
		Assignments:            assignments,
		LastApply: ApplyResult{
			Operation:  "",
			Dependency: "",
			Result:     "",
			Reason:     "",
			At:         time.Time{},
		},
		Addresses:         nil,
		Routes:            nil,
		Neighbors:         nil,
		ConfiguredGateway: netip.Addr{},
	}).Assignments
	var transition *Transition
	if next := acquisition + "/" + validity; next != previous {
		value := s.addTransitionLocked(
			&current,
			family,
			previous,
			next,
			"acquire",
			"protocol",
			"assignment state changed",
			time.Now(),
		)
		transition = &value
	}

	s.connections[connectionID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logOwnershipTransition(logger, connectionID, transition)
}

// SetReadiness records a forwarding result supplied by the family owner.
//
// It looks up connectionID under the store lock, updates the matching
// family state, and logs a transition when readiness changes.
//
// Example:
//
//	When IPv4 forwarding finishes applying routes on wan0, SetReadiness
//	marks the IPv4 family ready and emits a transition record.
func (s *Store) SetReadiness(connectionID, family, readiness string) {
	s.mu.Lock()
	current, ok := s.connections[connectionID]
	if !ok {
		s.mu.Unlock()

		return
	}

	var state *FamilyState
	switch addressFamily(family) {
	case familyIPv4:
		state = &current.IPv4
	case familyIPv6:
		state = &current.IPv6
	default:
		s.mu.Unlock()

		return
	}

	transition := s.applyReadinessLocked(&current, state, family, readiness)
	s.connections[connectionID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logOwnershipTransition(logger, connectionID, transition)
}

// SetApplyResult records the last owner operation without querying kernel.
//
// It sets empty timestamps from the store clock and logs a link transition
// when result.Result differs from the previous apply outcome.
//
// Example:
//
//	After link reconciliation finishes configuring wan0, SetApplyResult
//	stores the operation status and reason for diagnostics.
func (s *Store) SetApplyResult(connectionID string, result ApplyResult) {
	if result.At.IsZero() {
		result.At = time.Now()
	}

	s.mu.Lock()
	current, ok := s.connections[connectionID]
	if !ok {
		s.mu.Unlock()

		return
	}

	previous := current.LastApply.Result
	if previous == "" {
		previous = "unknown"
	}

	current.LastApply = result
	var transition *Transition
	if result.Result != previous {
		value := s.addTransitionLocked(
			&current,
			"link",
			previous,
			result.Result,
			result.Operation,
			result.Dependency,
			result.Reason,
			result.At,
		)
		transition = &value
	}

	s.connections[connectionID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logOwnershipTransition(logger, connectionID, transition)
}

// SetFirewallProtection records the firewall module verdict for a family.
//
// It updates firewall protection status under the store lock and ignores
// unknown connection identifiers or unsupported address families.
//
// Example:
//
//	When nftables rules finish applying for wan0 IPv4, SetFirewallProtection
//	marks that family protected so readiness evaluators can proceed.
func (s *Store) SetFirewallProtection(connectionID, family, verdict string) {
	s.mu.Lock()
	current, ok := s.connections[connectionID]
	if !ok {
		s.mu.Unlock()

		return
	}

	var previous string
	switch addressFamily(family) {
	case familyIPv4:
		previous = current.IPv4.Firewall
		current.IPv4.Firewall = verdict
	case familyIPv6:
		previous = current.IPv6.Firewall
		current.IPv6.Firewall = verdict
	default:
		s.mu.Unlock()

		return
	}

	var transition *Transition
	if previous != verdict {
		value := s.addTransitionLocked(
			&current,
			family,
			previous,
			verdict,
			"evaluate-firewall",
			"firewall",
			"firewall protection changed",
			time.Now(),
		)
		transition = &value
	}

	s.connections[connectionID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logOwnershipTransition(logger, connectionID, transition)
}

// RecordObservation applies monitor snapshots and ordered netlink deltas.
//
// An initial snapshot sets the baseline without logging a transition.
// Subsequent deltas update link state and append transition records.
//
// Example:
//
//	When netlink reports carrier loss on wan0, RecordObservation updates
//	LinkState and records the down transition for subscribers.
func (s *Store) RecordObservation(event netstate.Event) {
	connID := event.ConnectionID
	if connID == "" {
		return
	}

	s.mu.Lock()
	current, ok := s.connections[connID]
	if !ok {
		s.mu.Unlock()

		return
	}

	if event.Kind == netstate.EvObservationStale || event.Kind == netstate.EvObservationFailed {
		transition := s.recordObservationHealthLocked(&current, event)
		s.connections[connID] = current
		logger := s.transitionLog
		s.mu.Unlock()
		logOwnershipTransition(logger, connID, transition)

		return
	}

	if current.Observation != "fresh" && event.Kind != netstate.EvResync {
		s.mu.Unlock()

		return
	}

	previous := cloneConnection(current)
	if event.Kind == netstate.EvResync && event.Snapshot != nil {
		applyObservedSnapshot(&current, event.Snapshot)
	} else {
		if event.SnapshotReplay {
			s.mu.Unlock()

			return
		}

		applyObservedDelta(&current, event)
	}

	transitions := s.collectObservationTransitionsLocked(&current, previous)
	observationChanged := connectionObservationChanged(previous, current)
	s.connections[connID] = current
	log := s.transitionLog
	obsListener := s.observationListener
	s.mu.Unlock()

	for i := range transitions {
		logOwnershipTransition(log, connID, &transitions[i])
	}

	if observationChanged && obsListener != nil {
		obsListener()
	}
}

func (s *Store) recordObservationHealthLocked(
	current *ConnectionState,
	event netstate.Event,
) *Transition {
	previous := current.Observation
	current.Observation = "stale"
	if event.Kind == netstate.EvObservationFailed {
		current.Observation = "failed"
	}

	current.ObservationAt = event.ObservedAt
	current.ObservationReason = event.Reason
	if previous == current.Observation {
		return nil
	}

	value := s.addTransitionLocked(
		current,
		"link",
		previous,
		current.Observation,
		"observe",
		"netlink",
		event.Reason,
		event.ObservedAt,
	)

	return &value
}

func (s *Store) collectObservationTransitionsLocked(
	current *ConnectionState,
	previous ConnectionState,
) []Transition {
	if previous.Observation == string(HealthUnknown) {
		return nil
	}

	var transitions []Transition
	if previous.LinkState != current.LinkState {
		transitions = append(
			transitions,
			s.addTransitionLocked(
				current,
				"link",
				previous.LinkState,
				current.LinkState,
				"observe-link",
				"kernel",
				"kernel link state changed",
				current.ObservedAt,
			),
		)
	}

	s.appendFamilyObservationTransitionsLocked(
		current,
		"ipv4",
		previous.IPv4,
		current.IPv4,
		&transitions,
	)
	s.appendFamilyObservationTransitionsLocked(
		current,
		"ipv6",
		previous.IPv6,
		current.IPv6,
		&transitions,
	)

	return transitions
}

func (s *Store) appendFamilyObservationTransitionsLocked(
	current *ConnectionState,
	family string,
	previous FamilyState,
	next FamilyState,
	transitions *[]Transition,
) {
	s.appendAddressTransitionsLocked(
		current,
		family,
		previous.Addresses,
		next.Addresses,
		transitions,
	)
	s.appendRouteTransitionsLocked(current, family, previous.Routes, next.Routes, transitions)
}

func (s *Store) appendAddressTransitionsLocked(
	current *ConnectionState,
	family string,
	previous []netstate.CurrentAddr,
	next []netstate.CurrentAddr,
	transitions *[]Transition,
) {
	for _, address := range previous {
		if !slices.ContainsFunc(
			next,
			func(candidate netstate.CurrentAddr) bool { return candidate.CIDR == address.CIDR },
		) {
			*transitions = append(
				*transitions,
				s.addTransitionLocked(
					current,
					family,
					"present",
					"absent",
					"observe-address",
					"kernel",
					"kernel address "+address.CIDR+" removed",
					current.ObservedAt,
				),
			)
		}
	}

	for _, address := range next {
		oldIndex := slices.IndexFunc(
			previous,
			func(candidate netstate.CurrentAddr) bool { return candidate.CIDR == address.CIDR },
		)
		if oldIndex < 0 {
			*transitions = append(
				*transitions,
				s.addTransitionLocked(
					current,
					family,
					"absent",
					"present",
					"observe-address",
					"kernel",
					"kernel address "+address.CIDR+" added",
					current.ObservedAt,
				),
			)
		} else if before, after := addressObservationState(
			previous[oldIndex],
		), addressObservationState(address); before != after {
			*transitions = append(
				*transitions,
				s.addTransitionLocked(
					current,
					family,
					before,
					after,
					"observe-address",
					"kernel",
					"kernel address "+address.CIDR+" flags or validity changed",
					current.ObservedAt,
				),
			)
		}
	}
}

func (s *Store) appendRouteTransitionsLocked(
	current *ConnectionState,
	family string,
	previous []netstate.CurrentRoute,
	next []netstate.CurrentRoute,
	transitions *[]Transition,
) {
	for _, route := range previous {
		if !slices.ContainsFunc(
			next,
			func(candidate netstate.CurrentRoute) bool { return sameRoute(candidate, route) },
		) {
			*transitions = append(
				*transitions,
				s.addTransitionLocked(
					current,
					family,
					"present",
					"absent",
					"observe-route",
					"kernel",
					routeTransitionReason(route, "removed"),
					current.ObservedAt,
				),
			)
		}
	}

	for _, route := range next {
		if !slices.ContainsFunc(
			previous,
			func(candidate netstate.CurrentRoute) bool { return sameRoute(candidate, route) },
		) {
			*transitions = append(
				*transitions,
				s.addTransitionLocked(
					current,
					family,
					"absent",
					"present",
					"observe-route",
					"kernel",
					routeTransitionReason(route, "added"),
					current.ObservedAt,
				),
			)
		}
	}
}

func addressObservationState(address netstate.CurrentAddr) string {
	return fmt.Sprintf(
		"flags=%d preferred=%t valid=%t",
		address.Flags,
		address.PreferredLifetime > 0,
		address.ValidLifetime > 0,
	)
}

func routeTransitionReason(route netstate.CurrentRoute, action string) string {
	return fmt.Sprintf(
		"kernel route %s via %s on %s in table %d, protocol %d, metric %d %s",
		route.Dest,
		route.Via,
		route.Dev,
		route.TableID,
		route.Protocol,
		route.Metric,
		action,
	)
}

func logOwnershipTransition(logger *slog.Logger, id string, transition *Transition) {
	if logger == nil || transition == nil {
		return
	}

	logger.Info("controller: interface transition", "connection_id", id, "transition", *transition)
}

func applyObservedSnapshot(current *ConnectionState, snapshot *netstate.Snapshot) {
	current.ActualName, current.IfIndex = snapshot.ActualIface, snapshot.IfIndex
	current.Observation, current.ObservedAt = "fresh", snapshot.ObservedAt
	current.ObservationAt, current.ObservationReason = snapshot.ObservedAt, ""
	current.LinkState = "absent"
	if snapshot.IfIndex > 0 {
		current.LinkState = "down"
		if snapshot.LinkUp {
			current.LinkState = "up"
		}
	}

	current.IPv4.Addresses, current.IPv6.Addresses = nil, nil
	current.IPv4.Routes, current.IPv6.Routes = nil, nil
	current.IPv4.Neighbors, current.IPv6.Neighbors = nil, nil

	for _, address := range snapshot.Addresses {
		if address.Family == netlinkFamilyIPv6 {
			current.IPv6.Addresses = append(current.IPv6.Addresses, address)
		} else {
			current.IPv4.Addresses = append(current.IPv4.Addresses, address)
		}
	}

	for _, route := range snapshot.Routes {
		route.NextHops = slices.Clone(route.NextHops)
		if route.Family == netlinkFamilyIPv6 {
			current.IPv6.Routes = append(current.IPv6.Routes, route)
		} else {
			current.IPv4.Routes = append(current.IPv4.Routes, route)
		}
	}

	for _, neighbor := range snapshot.Neighbors {
		if neighbor.Family == netlinkFamilyIPv6 {
			current.IPv6.Neighbors = append(current.IPv6.Neighbors, neighbor)
		} else {
			current.IPv4.Neighbors = append(current.IPv4.Neighbors, neighbor)
		}
	}
}

func applyObservedDelta(current *ConnectionState, event netstate.Event) {
	current.ObservedAt = event.ObservedAt
	current.ActualName, current.IfIndex = event.ActualIface, event.IfIndex
	state := &current.IPv4
	if event.Family == netlinkFamilyIPv6 {
		state = &current.IPv6
	}

	switch event.Kind {
	case netstate.EvLinkUp:
		current.LinkState = "up"
	case netstate.EvLinkDown:
		current.LinkState = "down"
	case netstate.EvAddrAdded:
		state.Addresses = appendOrReplaceAddress(
			state.Addresses,
			netstate.CurrentAddr{
				CIDR:              event.CIDR,
				Family:            event.Family,
				Flags:             event.Flags,
				Scope:             event.Scope,
				PreferredLifetime: event.PreferredLifetime,
				ValidLifetime:     event.ValidLifetime,
				Origin:            event.Origin,
				ObservedAt:        event.ObservedAt,
			},
		)
	case netstate.EvAddrDeleted:
		state.Addresses = removeAddress(state.Addresses, event.CIDR)
	case netstate.EvRouteAdded:
		state.Routes = appendOrReplaceRoute(state.Routes, routeFromEvent(event))
	case netstate.EvRouteDeleted:
		state.Routes = removeRoute(state.Routes, routeFromEvent(event))
	case netstate.EvNeighUpdated:
		state.Neighbors = appendOrReplaceNeighbor(
			state.Neighbors,
			netstate.CurrentNeighbor{
				Family:       event.Family,
				IP:           event.NeighborIP,
				HardwareAddr: event.NeighborHardwareAddr,
				State:        event.NeighborState,
			},
		)
	case netstate.EvNeighDeleted:
		state.Neighbors = removeNeighbor(state.Neighbors, event.NeighborIP)
	case netstate.EvUnknown,
		netstate.EvResync,
		netstate.EvObservationStale,
		netstate.EvObservationFailed,
		netstate.EvUplinkReturned:
	}
}

func (s *Store) addTransitionLocked(
	current *ConnectionState,
	family string,
	previous string,
	next string,
	operation string,
	dependency string,
	reason string,
	at time.Time,
) Transition {
	s.transitionSequence++
	value := Transition{
		ID:         fmt.Sprintf("%s:%d", s.runID, s.transitionSequence),
		At:         at.UTC(),
		Family:     family,
		Previous:   previous,
		Current:    next,
		Operation:  operation,
		Dependency: dependency,
		Reason:     reason,
	}
	current.Recent = append(current.Recent, value)
	if len(current.Recent) > RecentTransitionLimit {
		current.Recent = slices.Clone(current.Recent[len(current.Recent)-RecentTransitionLimit:])
	}

	return value
}

// SetTransitionLogger attaches the persistent JSON transition logger.
//
// It stores runID and logger under the store mutex so subsequent state
// transitions write structured records tagged with the daemon run ID.
//
// Example:
//
//	Daemon startup calls SetTransitionLogger with the current run ID before
//	starting link monitors so every transition links back to that run.
func (s *Store) SetTransitionLogger(runID string, logger *slog.Logger) {
	s.mu.Lock()
	s.runID, s.transitionLog = runID, logger
	s.mu.Unlock()
}

func appendOrReplaceAddress(
	addresses []netstate.CurrentAddr,
	value netstate.CurrentAddr,
) []netstate.CurrentAddr {
	for i := range addresses {
		if addresses[i].CIDR == value.CIDR {
			addresses[i] = value

			return addresses
		}
	}

	return append(addresses, value)
}

func removeAddress(addresses []netstate.CurrentAddr, cidr string) []netstate.CurrentAddr {
	return slices.DeleteFunc(
		addresses,
		func(address netstate.CurrentAddr) bool { return address.CIDR == cidr },
	)
}

func routeFromEvent(event netstate.Event) netstate.CurrentRoute {
	return netstate.CurrentRoute{
		Family:   event.Family,
		Dest:     event.Dest,
		Via:      event.Via,
		Dev:      event.Dev,
		TableID:  event.TableID,
		Protocol: event.Protocol,
		Metric:   event.Metric,
		Scope:    event.Scope,
		Type:     event.Type,
		NextHops: slices.Clone(event.NextHops),
	}
}

func sameRoute(left, right netstate.CurrentRoute) bool {
	return left.Family == right.Family && left.Dest == right.Dest &&
		left.TableID == right.TableID &&
		left.Protocol == right.Protocol &&
		left.Metric == right.Metric &&
		left.Scope == right.Scope &&
		left.Type == right.Type &&
		left.Via == right.Via &&
		left.Dev == right.Dev &&
		slices.Equal(left.NextHops, right.NextHops)
}

func appendOrReplaceRoute(
	routes []netstate.CurrentRoute,
	value netstate.CurrentRoute,
) []netstate.CurrentRoute {
	for i := range routes {
		if sameRoute(routes[i], value) {
			routes[i] = value

			return routes
		}
	}

	return append(routes, value)
}

func removeRoute(
	routes []netstate.CurrentRoute,
	value netstate.CurrentRoute,
) []netstate.CurrentRoute {
	return slices.DeleteFunc(
		routes,
		func(route netstate.CurrentRoute) bool { return sameRoute(route, value) },
	)
}
