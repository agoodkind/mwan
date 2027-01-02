package wanstate

import (
	"slices"

	"goodkind.io/mwan/core/bgpsession"
)

func cloneBGPSessions(sessions []bgpsession.SessionState) []bgpsession.SessionState {
	copied := slices.Clone(sessions)
	for i := range copied {
		copied[i].Accepted = slices.Clone(copied[i].Accepted)
		copied[i].Advertised = slices.Clone(copied[i].Advertised)
		copied[i].Rejected = slices.Clone(copied[i].Rejected)
	}

	return copied
}

// SetBGPSessions replaces the external BGP session states for connectionID
// with a cloned copy of sessions.
//
// The BGP polling loop calls SetBGPSessions after reading neighbor state so
// operational datastore providers serve consistent snapshots without holding
// the session lock.
//
// Example:
//
//	After BGP establishes peer 2001:db8::1 on connection "isp1",
//	SetBGPSessions publishes the accepted and advertised prefix lists.
func (s *Store) SetBGPSessions(connectionID string, sessions []bgpsession.SessionState) {
	copied := cloneBGPSessions(sessions)
	s.mu.Lock()
	s.bgpSessions[connectionID] = copied
	s.mu.Unlock()
}

// BGPSessions returns cloned external BGP session states for connectionID.
//
// Cloning isolates callers from subsequent SetBGPSessions updates written
// under the store lock.
//
// Example:
//
//	Reading operational BGP status calls BGPSessions with a provider ID
//	to serialize peer state without holding the store mutex.
func (s *Store) BGPSessions(connectionID string) []bgpsession.SessionState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return cloneBGPSessions(s.bgpSessions[connectionID])
}
