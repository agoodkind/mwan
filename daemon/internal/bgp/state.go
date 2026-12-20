package bgp

import (
	"net/netip"
	"slices"
	"time"
)

// MaxSessionRejections limits the number of rejected prefixes a
// SessionState reports.
const MaxSessionRejections = 32

// Rejection records one learned prefix with the reason the session did not
// install that prefix.
type Rejection struct {
	Prefix netip.Prefix
	Reason string
}

// SessionState is a snapshot of one external BGP session. FSMState stores the
// GoBGP finite state machine state name. UpSince is the zero time while the
// session is not established. Accepted, Advertised, and Retained are sorted.
// Retained lists the prefixes of kernel routes that the previous process
// installed. After KeepRoutes, the session does not delete those routes until
// the peer sends the prefixes again, sends its End-of-RIB marker, or the
// restart time ends. Rejected lists the most recent rejection last.
type SessionState struct {
	Name        string
	FSMState    string
	Established bool
	UpSince     time.Time
	Accepted    []netip.Prefix
	Advertised  []netip.Prefix
	Retained    []netip.Prefix
	Rejected    []Rejection
}

// OnChange registers a listener invoked when the external BGP session
// transitions state, accepts or withdraws prefixes, or records a rejection.
//
// Listeners run sequentially in state-change order outside Session.mu and
// must not block. Callers typically register before Start to observe the
// initial transition.
//
// Example:
//
//	Input:  BGP peer 2001:db8::1 transitions from Idle to Established
//	Output: registered listener receives SessionState with Established true.
func (s *Session) OnChange(listener func(SessionState)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, listener)
}

// State captures a thread-safe snapshot of the external BGP session for
// status reporting and controller reconciliation.
//
// Accepted, Advertised, and Retained slices are freshly copied and sorted so
// subsequent session events cannot mutate the returned SessionState.
//
// Example:
//
//	Input:  mwan-cli status queries external session on enatt0
//	Output: sorted copy of Accepted, Advertised, and Retained prefixes.
func (s *Session) State() SessionState {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.snapshotLocked()
}

func (s *Session) snapshotLocked() SessionState {
	accepted := make([]netip.Prefix, 0, len(s.accepted))
	for prefix := range s.accepted {
		accepted = append(accepted, prefix)
	}

	slices.SortFunc(accepted, netip.Prefix.Compare)

	return SessionState{
		Name:        s.cfg.Name,
		FSMState:    s.fsmState.String(),
		Established: s.established,
		UpSince:     s.upSince,
		Accepted:    accepted,
		Advertised:  sortedPrefixes(s.advertised),
		Retained:    sortedPrefixes(s.retained),
		Rejected:    slices.Clone(s.rejected),
	}
}

func sortedPrefixes(set map[netip.Prefix]struct{}) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(set))
	for prefix := range set {
		prefixes = append(prefixes, prefix)
	}

	slices.SortFunc(prefixes, netip.Prefix.Compare)

	return prefixes
}

func (s *Session) enqueueChangeLocked() {
	s.pending = append(s.pending, s.snapshotLocked())
}

// deliverChanges calls the listeners with the queued states in queue order. One
// goroutine delivers at a time. A caller returns if delivery is already in
// progress. The active delivery goroutine delivers that caller's queued states.
func (s *Session) deliverChanges() {
	s.mu.Lock()
	if s.delivering {
		s.mu.Unlock()

		return
	}

	s.delivering = true
	for len(s.pending) > 0 {
		state := s.pending[0]
		s.pending = s.pending[1:]
		listeners := slices.Clone(s.listeners)
		s.mu.Unlock()

		for _, listener := range listeners {
			listener(state)
		}

		s.mu.Lock()
	}

	s.delivering = false
	s.mu.Unlock()
}
