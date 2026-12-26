// Package wanstate stores the live steering state the management surface
// serves. Modules write a snapshot of what they just reconciled; the
// operational-datastore provider reads it at request time.
//
// Example:
//
//	RTM_NEWNEIGH on wan0 for fe80::1 -> live snapshot records MAC 00:00:5e:00:53:01
package wanstate

import (
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
	"goodkind.io/mwan/daemon/internal/observation/contract"
)

// Health is a member's combined verdict, mirroring the health module's
// states.
type Health string

const (
	// HealthUnknown means no verdict has been recorded.
	HealthUnknown Health = "unknown"
	// HealthHealthy means the member passed its probes.
	HealthHealthy Health = "healthy"
	// HealthUnhealthy means the member failed its probes.
	HealthUnhealthy Health = "unhealthy"
)

// ProbeResult is one family's most recent probe outcome.
type ProbeResult string

const (
	// ProbeNone means no probe has completed yet.
	ProbeNone ProbeResult = "none"
	// ProbePass means the most recent probe succeeded.
	ProbePass ProbeResult = "pass"
	// ProbeFail means the most recent probe failed.
	ProbeFail ProbeResult = "fail"
)

// MemberHealth is what the health module knows about one member.
type MemberHealth struct {
	Verdict             Health
	ConsecutiveFailures uint32
	LastTransition      time.Time
	V4                  ProbeResult
	V6                  ProbeResult
	V4Verdict           Health
	V6Verdict           Health
}

// MemberRouting is what the routing module decided for one member on
// its last pass.
type MemberRouting struct {
	Carrying bool
	// SelectionEnabled prevents excluded providers from making a family appear ready.
	SelectionEnabled bool
	V4Ready          bool
	V6Ready          bool
	V4Reason         string
	V6Reason         string
	V4Dependencies   []DependencyResult
	V6Dependencies   []DependencyResult
	// OwnedAddresses are the mapped addresses the routing module holds on the
	// member's link as host addresses, in configuration order.
	OwnedAddresses []netip.Addr
}

// FamilyTranslation records the last realized translation result for one
// address family. Native mode is ready without a kernel translation rule.
type FamilyTranslation struct {
	Mode           string
	Ready          bool
	Reason         string
	InternalPrefix netip.Prefix
	ExternalPrefix netip.Prefix
}

// MemberTranslation records IPv4 and IPv6 results independently.
type MemberTranslation struct {
	V4 FamilyTranslation
	V6 FamilyTranslation
}

// BGPPeer is one routing session as last read from the agent.
type BGPPeer struct {
	Address     string
	Established bool
}

// BGP is the routing-session snapshot with its freshness.
type BGP struct {
	Peers         []BGPPeer
	ReadAt        time.Time
	PollSucceeded bool
}

// OwnedRuleset is one writer's last intended rules and reconciliation error.
type OwnedRuleset struct {
	Rules string
	Error string
}

// HealthTransition records one committed health verdict change for a WAN
// interface and address family ("ipv4" or "ipv6").
type HealthTransition struct {
	Iface    string
	Family   string
	Previous Health
	Current  Health
}

// Observer is told, after a write commits, that the write changed a
// member's verdict or the active tier. The store calls it outside its
// lock, on the writer's goroutine, so an observer must hand the event
// off quickly rather than doing the delivery work inline.
type Observer interface {
	// HealthTransition reports one committed verdict change.
	HealthTransition(member string, from Health, to Health)
	// TierChange reports that a routing pass installed a different
	// active tier than the previous pass.
	TierChange(from uint8, to uint8)
}

// Store is the concurrent snapshot store. The zero value is unusable;
// construct with New.
type Store struct {
	mu                        sync.RWMutex
	connections               map[string]ConnectionState
	pendingRemovals           map[string]PendingRemoval
	runID                     string
	transitionSequence        uint64
	transitionLog             *slog.Logger
	health                    map[string]MemberHealth
	checks                    map[string]CheckState
	routing                   map[string]MemberRouting
	translation               map[string]MemberTranslation
	nptPolicies               map[string]nptpolicy.PrefixPair
	nptPolicyGeneration       uint64
	routingGeneration         uint64
	activeTier                uint8
	tierValid                 bool
	bgp                       BGP
	bgpSessions               map[string][]bgp.SessionState
	learnedRoutes             []bgp.LearnedRoute
	learnedRoutesListener     func()
	cardMetrics               *cardmetrics.Snapshot
	intendedRulesets          map[string]OwnedRuleset
	observer                  Observer
	observerGeneration        uint64
	failedProbeEpoch          uint64
	failedProbeListener       func()
	observationListener       func()
	healthTransitionListeners []func(HealthTransition)
	eventSubscribers          map[uint64]chan Event
	nextEventSubscriberID     uint64
}

// New returns an empty concurrent wanstate Store.
//
// Callstack: start > daemon > [wanstate]
//
// Called by:
//
//	prepareController (daemon_start.go)
//
// Calls:
//   - none (allocates Store maps)
//
// What it does:
//  1. Initializes all internal state maps so the
//     store is safe for concurrent writes.
//
// Example:
//
//	Startup creates one Store shared by modules,
//	the gRPC API, and the RESTCONF publisher.
func New() *Store {
	return &Store{
		mu:                        sync.RWMutex{},
		connections:               map[string]ConnectionState{},
		pendingRemovals:           map[string]PendingRemoval{},
		runID:                     "",
		transitionSequence:        0,
		transitionLog:             nil,
		health:                    map[string]MemberHealth{},
		checks:                    map[string]CheckState{},
		routing:                   map[string]MemberRouting{},
		translation:               map[string]MemberTranslation{},
		nptPolicies:               map[string]nptpolicy.PrefixPair{},
		nptPolicyGeneration:       0,
		routingGeneration:         0,
		activeTier:                0,
		tierValid:                 false,
		bgp:                       BGP{Peers: nil, ReadAt: time.Time{}, PollSucceeded: false},
		bgpSessions:               map[string][]bgp.SessionState{},
		learnedRoutes:             nil,
		learnedRoutesListener:     nil,
		cardMetrics:               nil,
		intendedRulesets:          map[string]OwnedRuleset{},
		observer:                  nil,
		observerGeneration:        0,
		failedProbeEpoch:          0,
		failedProbeListener:       nil,
		observationListener:       nil,
		healthTransitionListeners: nil,
		eventSubscribers:          map[uint64]chan Event{},
		nextEventSubscriberID:     0,
	}
}

// Observe registers the store change observer
// and returns a generation-safe unregister hook.
//
// Callstack: start > restconf > [wanstate]
//
// Called by:
//
//	restconf.StartSurface (service.go)
//
// Calls:
//   - none (stores observer under mutex)
//
// What it does:
//  1. Bumps observerGeneration and sets observer
//     without replaying past writes.
//  2. Returns a cleanup closure that clears the
//     observer only if still current.
//
// Example:
//
//	RESTCONF calls Observe at startup and calls
//	the cleanup closure during shutdown.
func (s *Store) Observe(observer Observer) func() {
	s.mu.Lock()
	s.observerGeneration++
	generation := s.observerGeneration
	s.observer = observer
	s.mu.Unlock()

	return func() {
		s.mu.Lock()
		if s.observerGeneration == generation {
			s.observer = nil
		}

		s.mu.Unlock()
	}
}

// NotifyHealthTransition reports a committed
// member health verdict change to the observer.
//
// Callstack: health > [wanstate] > restconf
//
// Called by:
//
//	health module after hysteresis commits
//
// Calls:
//   - observer.HealthTransition (in restconf)
//
// What it does:
//  1. Reads observer under RLock and invokes
//     HealthTransition outside the store lock.
//
// Example:
//
//	When wan0 moves from healthy to unhealthy,
//	health calls NotifyHealthTransition.
func (s *Store) NotifyHealthTransition(member string, from Health, current Health) {
	s.mu.RLock()
	observer := s.observer
	s.mu.RUnlock()
	if observer != nil {
		observer.HealthTransition(member, from, current)
	}

	s.broadcastEvent(Event{
		Timestamp: time.Now(),
		Kind:      EventHealthTransition,
		HealthTransition: &HealthTransition{
			Iface:    member,
			Family:   "",
			Previous: from,
			Current:  current,
		},
		ConfigChange: nil,
	})
}

// SetHealth replaces the health snapshot for
// every member in one atomic write.
//
// Callstack: health > [wanstate]
//
// Called by:
//
//	health module after probe sweeps
//
// Calls:
//   - none (clones map and writes under mutex)
//
// What it does:
//  1. Clones members before taking the lock so
//     caller map edits stay isolated.
//
// Example:
//
//	After a probe sweep finishes, health calls
//	SetHealth with verdicts for each WAN link.
func (s *Store) SetHealth(members map[string]MemberHealth) {
	copied := make(map[string]MemberHealth, len(members))
	maps.Copy(copied, members)
	s.mu.Lock()
	s.health = copied
	s.mu.Unlock()
}

// SetFailedProbeListener registers a callback
// invoked when a ready provider fails a probe.
//
// Callstack: start > OVS setup > [wanstate]
//
// Called by:
//
//	ovs module.Init, module.Shutdown (module.go)
//
// Calls:
//   - none (stores callback under mutex)
//
// What it does:
//  1. Stores listener (or nil to clear) so
//     RecordFailedProbeCycle can wake OVS.
//
// Example:
//
//	Registering a wakeup hook triggers reconcile
//	when health calls RecordFailedProbeCycle.
func (s *Store) SetFailedProbeListener(listener func()) {
	s.mu.Lock()
	s.failedProbeListener = listener
	s.mu.Unlock()
}

// SetObservationListener registers a callback
// invoked when link, route, or neighbor state
// changes on any connection.
//
// Callstack: start > OVS setup > [wanstate]
//
// Called by:
//
//	ovs module.Init, module.Shutdown (module.go)
//
// Calls:
//   - none (stores callback under mutex)
//
// What it does:
//  1. Stores listener (or nil to clear) so
//     netlink observations wake reconciliation.
//
// Example:
//
//	When neighbor fe80::1 on wan0 updates its
//	MAC, the listener wakes OVS reconciliation.
func (s *Store) SetObservationListener(listener func()) {
	s.mu.Lock()
	s.observationListener = listener
	s.mu.Unlock()
}

// AddHealthTransitionListener appends a callback invoked whenever a WAN
// member's per-family health verdict changes.
//
// Callstack: start > addresses > [wanstate]
//
// Called by:
//
//	addresses module.Init (addresses.go)
//
// Calls:
//   - none (appends callback under mutex)
//
// What it does:
//  1. Ignores a nil listener.
//  2. Appends listener so PublishHealthTransition can fan out generic health
//     transitions without coupling health or wanstate to protocol logic.
//
// Example:
//
//	Input:  addresses subscribes during Init and filters for ipv4 unhealthy
//	Output: ipv4 unhealthy transition on enwan0 triggers DHCPv4 verification
func (s *Store) AddHealthTransitionListener(listener func(HealthTransition)) {
	if listener == nil {
		return
	}

	s.mu.Lock()
	s.healthTransitionListeners = append(s.healthTransitionListeners, listener)
	s.mu.Unlock()
}

// PublishHealthTransition reports a committed per-family health verdict change
// to every registered listener outside the store lock.
//
// Callstack: health > [wanstate] > listeners
//
// Called by:
//
//	health module.advanceFamilies (family.go)
//
// Calls:
//   - healthTransitionListeners (registered by subscribers)
//
// What it does:
//  1. Clones healthTransitionListeners under RLock.
//  2. Invokes each listener outside the store lock.
//
// Example:
//
//	Input:  IPv4 probes fail past threshold on enwan0
//	Output: registered listeners receive HealthTransition for enwan0 ipv4
func (s *Store) PublishHealthTransition(transition HealthTransition) {
	s.mu.RLock()
	listeners := slices.Clone(s.healthTransitionListeners)
	s.mu.RUnlock()

	for _, listener := range listeners {
		listener(transition)
	}

	copied := transition
	s.broadcastEvent(Event{
		Timestamp:        time.Now(),
		Kind:             EventHealthTransition,
		HealthTransition: &copied,
		ConfigChange:     nil,
	})
}

// RecordFailedProbeCycle bumps FailedProbeEpoch
// and runs the registered wakeup listener.
//
// Callstack: health > [wanstate] > OVS wakeup
//
// Called by:
//
//	health module when a ready provider fails
//
// Calls:
//   - failedProbeListener (registered by ovs)
//
// What it does:
//  1. Increments failedProbeEpoch under mutex.
//  2. Runs failedProbeListener outside the lock
//     when registered.
//
// Example:
//
//	When a ready WAN fails a probe sweep, this
//	bumps FailedProbeEpoch and wakes OVS.
func (s *Store) RecordFailedProbeCycle() {
	s.mu.Lock()
	s.failedProbeEpoch++
	listener := s.failedProbeListener
	s.mu.Unlock()
	if listener != nil {
		listener()
	}
}

// SetRouting replaces the routing snapshot,
// logs readiness changes, and notifies tier swaps.
//
// Callstack: wanroutes > [wanstate] > restconf
//
// Called by:
//
//	wanroutes module after routing passes
//
// Calls:
//   - addTransitionLocked (ownership.go)
//   - logOwnershipTransition (ownership.go)
//   - observer.TierChange (in restconf)
//
// What it does:
//  1. Clones member routing state and updates
//     per-connection IPv4/IPv6 routing readiness.
//  2. Bumps routingGeneration and logs any
//     readiness transitions outside the lock.
//  3. Calls observer.TierChange when activeTier
//     changes after the first valid write.
//
// Example:
//
//	Switching from tier 1 to tier 2 updates live
//	routing state and emits a tier change event.
func (s *Store) SetRouting(activeTier uint8, members map[string]MemberRouting) {
	type routingTransition struct {
		id    string
		value Transition
	}
	var transitions []routingTransition

	copied := make(map[string]MemberRouting, len(members))
	for id, member := range members {
		member.OwnedAddresses = slices.Clone(member.OwnedAddresses)
		member.V4Dependencies = slices.Clone(member.V4Dependencies)
		member.V6Dependencies = slices.Clone(member.V6Dependencies)
		copied[id] = member
	}

	s.mu.Lock()
	previousTier := s.activeTier
	previousValid := s.tierValid
	s.activeTier = activeTier
	s.tierValid = true
	s.routing = copied

	for connID, member := range members {
		connection, present := s.connections[connID]
		if !present {
			continue
		}

		oldV4, oldV6 := connection.IPv4.Routing, connection.IPv6.Routing
		connection.IPv4.Routing = "not-ready"
		connection.IPv6.Routing = "not-ready"
		if member.V4Ready {
			connection.IPv4.Routing = "ready"
		}

		if member.V6Ready {
			connection.IPv6.Routing = "ready"
		}

		oldReasonV4, oldReasonV6 := connection.IPv4.routingReason, connection.IPv6.routingReason

		connection.IPv4.routingReason, connection.IPv6.routingReason = member.V4Reason, member.V6Reason
		for _, change := range []struct{ family, previous, current, previousReason, reason string }{
			{"ipv4", oldV4, connection.IPv4.Routing, oldReasonV4, member.V4Reason},
			{"ipv6", oldV6, connection.IPv6.Routing, oldReasonV6, member.V6Reason},
		} {
			unchanged := change.previous == change.current && change.previousReason == change.reason
			if change.previous == string(HealthUnknown) || unchanged {
				continue
			}

			reason := change.reason
			if reason == "" {
				reason = "routing readiness changed"
			}

			value := s.addTransitionLocked(
				&connection,
				change.family,
				change.previous,
				change.current,
				"evaluate-routing",
				"wan-routes",
				reason,
				time.Now(),
			)
			transitions = append(transitions, routingTransition{id: connID, value: value})
		}

		s.connections[connID] = connection
	}

	s.routingGeneration++
	observer := s.observer
	transitionLog := s.transitionLog
	s.mu.Unlock()

	for _, change := range transitions {
		logOwnershipTransition(transitionLog, change.id, &change.value)
	}

	if observer != nil && previousValid && previousTier != activeTier {
		observer.TierChange(previousTier, activeTier)
	}
}

// SetTranslation replaces the translation snapshot and reports changes.
//
// It clones members before acquiring the store lock and compares the new
// map against stored state using [maps.Equal].
//
// Example:
//
//	Publishing updated NPTv6 statuses returns true when a member flips
//	between active and pending translation.
func (s *Store) SetTranslation(members map[string]MemberTranslation) bool {
	copied := make(map[string]MemberTranslation, len(members))
	maps.Copy(copied, members)
	s.mu.Lock()
	changed := !maps.Equal(s.translation, copied)
	s.translation = copied
	s.mu.Unlock()

	return changed
}

// SetIntendedRuleset writes the NPT module ruleset with a nil apply error.
//
// It delegates to SetOwnedIntendedRuleset under the npt owner key so all
// ruleset writers share one stored map.
//
// Example:
//
//	Rendering updated NPTv6 rules stores the generated nftables text for
//	operational inspection under owner npt.
func (s *Store) SetIntendedRuleset(text string) {
	s.SetOwnedIntendedRuleset("npt", text, nil)
}

// SetOwnedIntendedRuleset replaces one writer ruleset and last error.
//
// It records reconcileError text when non-nil and updates intendedRulesets
// under the store mutex.
//
// Example:
//
//	When firewall reconciliation fails to apply a rendered table, it calls
//	SetOwnedIntendedRuleset with the rendered text and apply error message.
func (s *Store) SetOwnedIntendedRuleset(owner string, text string, reconcileError error) {
	state := OwnedRuleset{Rules: text, Error: ""}
	if reconcileError != nil {
		state.Error = reconcileError.Error()
	}

	s.mu.Lock()
	s.intendedRulesets[owner] = state
	s.mu.Unlock()
}

// SetBGP replaces the routing-session snapshot under the store lock.
//
// It copies the peer slice before storing so callers cannot mutate stored
// peer entries after SetBGP returns.
//
// Example:
//
//	After polling the local GoBGP speaker, SetBGP publishes the latest peer
//	states and poll timestamp for operational datastore reads.
func (s *Store) SetBGP(bgp BGP) {
	peers := make([]BGPPeer, len(bgp.Peers))
	copy(peers, bgp.Peers)
	bgp.Peers = peers
	s.mu.Lock()
	s.bgp = bgp
	s.mu.Unlock()
}

// Snapshot is a complete, consistent copy of the store for one read.
type Snapshot struct {
	Connections         map[string]ConnectionState
	PendingRemovals     map[string]PendingRemoval
	Health              map[string]MemberHealth
	Checks              map[string]CheckState
	ObservationError    error `json:"-"`
	Routing             map[string]MemberRouting
	RoutingGeneration   uint64
	Translation         map[string]MemberTranslation
	NPTPolicies         map[string]nptpolicy.PrefixPair
	NPTPolicyGeneration uint64
	ActiveTier          uint8
	TierValid           bool
	BGP                 BGP
	BGPSessions         map[string][]bgp.SessionState
	LearnedRoutes       []bgp.LearnedRoute
	CardMetrics         *cardmetrics.Snapshot
	IntendedRuleset     string
	IntendedByOwner     map[string]OwnedRuleset
	FailedProbeEpoch    uint64
}

// Snapshot returns a deep copy of live state
// that callers can read without locking.
//
// Callstack: controller / api / OVS > [wanstate]
//
// Called by:
//
//	Controller.reconcileAll (loop.go)
//	api.Server.GetHealth, GetStatus
//	(daemon_rpc.go)
//	ovs module.buildReconcileRequest (module.go)
//
// Calls:
//   - cloneNPTPolicies, cloneCheckState
//   - cloneConnection, cloneBGPSessions
//   - renderIntendedRulesets (wanstate.go)
//   - contract.FreshResult (in contract)
//
// What it does:
//  1. Acquires RLock and deep-copies every map
//     and slice field in Store.
//  2. Evaluates check freshness against now and
//     releases the lock before returning.
//
// Example:
//
//	GetStatus calls Snapshot once per RPC to read
//	consistent health, routing, and BGP state.
func (s *Store) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := Snapshot{
		Connections:         make(map[string]ConnectionState, len(s.connections)),
		PendingRemovals:     make(map[string]PendingRemoval, len(s.pendingRemovals)),
		Health:              make(map[string]MemberHealth, len(s.health)),
		Checks:              make(map[string]CheckState, len(s.checks)),
		ObservationError:    nil,
		Routing:             make(map[string]MemberRouting, len(s.routing)),
		RoutingGeneration:   s.routingGeneration,
		Translation:         make(map[string]MemberTranslation, len(s.translation)),
		NPTPolicies:         cloneNPTPolicies(s.nptPolicies),
		NPTPolicyGeneration: s.nptPolicyGeneration,
		ActiveTier:          s.activeTier,
		TierValid:           s.tierValid,
		BGP:                 s.bgp,
		BGPSessions:         make(map[string][]bgp.SessionState, len(s.bgpSessions)),
		LearnedRoutes:       cloneLearnedRoutes(s.learnedRoutes),
		CardMetrics:         cloneCardMetrics(s.cardMetrics),
		IntendedRuleset:     renderIntendedRulesets(s.intendedRulesets),
		IntendedByOwner:     make(map[string]OwnedRuleset, len(s.intendedRulesets)),
		FailedProbeEpoch:    s.failedProbeEpoch,
	}
	maps.Copy(snap.Health, s.health)

	for checkID, check := range s.checks {
		copied, err := cloneCheckState(check)
		if err != nil {
			snap.ObservationError = err

			continue
		}

		copied.Result = contract.FreshResult(copied.Check, copied.Result, time.Now())
		snap.Checks[checkID] = copied
	}

	maps.Copy(snap.PendingRemovals, s.pendingRemovals)

	for id, connection := range s.connections {
		snap.Connections[id] = cloneConnection(connection)
	}

	maps.Copy(snap.Routing, s.routing)

	for id, member := range snap.Routing {
		member.OwnedAddresses = slices.Clone(member.OwnedAddresses)
		snap.Routing[id] = member
	}

	maps.Copy(snap.Translation, s.translation)

	for id, sessions := range s.bgpSessions {
		snap.BGPSessions[id] = cloneBGPSessions(sessions)
	}

	maps.Copy(snap.IntendedByOwner, s.intendedRulesets)
	peers := make([]BGPPeer, len(s.bgp.Peers))
	copy(peers, s.bgp.Peers)
	snap.BGP.Peers = peers

	return snap
}

// ForwardingGenerations returns current routing and NPT generation counts.
//
// Callers use ForwardingGenerations to detect policy changes without
// cloning full Snapshot maps and slices.
//
// Example:
//
//	An observation pass checks ForwardingGenerations before and after a
//	probe to confirm routing policy did not change mid-measurement.
func (s *Store) ForwardingGenerations() (routing, npt uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.routingGeneration, s.nptPolicyGeneration
}

func renderIntendedRulesets(owners map[string]OwnedRuleset) string {
	if len(owners) == 0 {
		return ""
	}

	keys := make([]string, 0, len(owners))
	for owner := range owners {
		keys = append(keys, owner)
	}

	sort.Strings(keys)
	var output strings.Builder

	for _, owner := range keys {
		state := owners[owner]
		output.WriteString(owner + ":\n")
		output.WriteString(state.Rules)
		if !strings.HasSuffix(state.Rules, "\n") {
			output.WriteByte('\n')
		}

		if state.Error != "" {
			output.WriteString("error: " + state.Error + "\n")
		}
	}

	return output.String()
}
