package wanstate

import (
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// PathHistoryLimit bounds served readiness history per provider family.
const PathHistoryLimit = 16

// PathState is the readiness a provider address family reports.
type PathState string

const (
	// PathStarting means no evaluation completed in this daemon run.
	PathStarting PathState = "starting"
	// PathReady means every dependency is met and the family forwards traffic.
	PathReady PathState = "ready"
	// PathUnavailable means an evaluated dependency is not met.
	PathUnavailable PathState = "unavailable"
)

// DependencyState is the evaluation result of one family dependency.
type DependencyState string

const (
	// DependencyMet means the evaluation found the dependency satisfied.
	DependencyMet DependencyState = "met"
	// DependencyPending means the first evaluation has not completed.
	DependencyPending DependencyState = "pending"
	// DependencyUnmet means the evaluation found the dependency not satisfied.
	DependencyUnmet DependencyState = "unmet"
	// DependencyNotEvaluated means an earlier dependency is not met.
	DependencyNotEvaluated DependencyState = "not-evaluated"
)

// DependencyResult is the state of one named dependency and its reason.
type DependencyResult struct {
	Name   string
	State  DependencyState
	Reason string
}

// PathVerdict is one evaluation with the first unmet dependency and reason.
type PathVerdict struct {
	State      PathState
	Dependency string
	Reason     string
}

// PathTransition records a change of state, dependency, or reason.
type PathTransition struct {
	ID       string
	At       time.Time
	Previous PathState
	Current  PathVerdict
}

// PathReadiness is the current verdict for a provider address family.
type PathReadiness struct {
	PathVerdict

	Since   time.Time
	History []PathTransition
}

func noPath() PathReadiness {
	var emptyVerdict PathVerdict

	return PathReadiness{
		PathVerdict: emptyVerdict,
		Since:       time.Time{},
		History:     nil,
	}
}

func familyState(current *ConnectionState, family string) *FamilyState {
	switch addressFamily(family) {
	case familyIPv4:
		return &current.IPv4
	case familyIPv6:
		return &current.IPv6
	}

	return nil
}

func (s *Store) applyPathLocked(state *FamilyState, verdict PathVerdict) *PathTransition {
	if state.Path.PathVerdict == verdict {
		return nil
	}

	s.transitionSequence++
	now := s.clock.Now().UTC()
	transition := PathTransition{
		ID:       fmt.Sprintf("%s:%d", s.runID, s.transitionSequence),
		At:       now,
		Previous: state.Path.State,
		Current:  verdict,
	}
	history := append(slices.Clone(state.Path.History), transition)
	if len(history) > PathHistoryLimit {
		history = history[len(history)-PathHistoryLimit:]
	}

	since := state.Path.Since
	if state.Path.State != verdict.State {
		since = now
	}

	state.Path = PathReadiness{PathVerdict: verdict, Since: since, History: history}

	return &transition
}

func logPathTransition(logger *slog.Logger, id, family string, transition *PathTransition) {
	if logger != nil && transition != nil {
		logger.Info(
			"controller: path readiness transition",
			"connection_id",
			id,
			"family",
			family,
			"transition",
			*transition,
		)
	}
}

// SetPathReadiness records a verdict for one connection family and appends
// a transition when the verdict differs from the stored value.
//
// Readiness evaluators call SetPathReadiness after checking dependencies for
// connID and family. Unknown connections and unsupported families are
// ignored.
//
// Example:
//
//	When provider enatt0 IPv6 loses its delegated prefix, SetPathReadiness
//	records PathUnavailable and logs a transition event.
func (s *Store) SetPathReadiness(connID, family string, verdict PathVerdict) {
	s.mu.Lock()
	current, ok := s.connections[connID]
	state := familyState(&current, family)
	if !ok || state == nil {
		s.mu.Unlock()

		return
	}

	transition := s.applyPathLocked(state, verdict)
	s.connections[connID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logPathTransition(logger, connID, family, transition)
}

// SetFamilyReadiness records forwarding readiness and path verdict together.
//
// It acquires the store lock once so observers do not see a forwarding
// update without its matching path verdict for connID and family.
//
// Example:
//
//	When IPv4 forwarding becomes ready on wan0 with a passing probe,
//	SetFamilyReadiness updates both fields atomically and logs transitions.
func (s *Store) SetFamilyReadiness(connID, family, readiness string, verdict PathVerdict) {
	s.mu.Lock()
	current, ok := s.connections[connID]
	state := familyState(&current, family)
	if !ok || state == nil {
		s.mu.Unlock()

		return
	}

	forwarding := s.applyReadinessLocked(&current, state, family, readiness)
	path := s.applyPathLocked(state, verdict)
	s.connections[connID] = current
	logger := s.transitionLog
	s.mu.Unlock()
	logOwnershipTransition(logger, connID, forwarding)
	logPathTransition(logger, connID, family, path)
}

func (s *Store) applyReadinessLocked(
	current *ConnectionState,
	state *FamilyState,
	family string,
	readiness string,
) *Transition {
	previous := state.Readiness
	state.Readiness = readiness
	if previous == readiness {
		return nil
	}

	value := s.addTransitionLocked(
		current,
		family,
		previous,
		readiness,
		"evaluate-forwarding",
		"routing",
		"forwarding readiness changed",
		s.clock.Now(),
	)

	return &value
}
