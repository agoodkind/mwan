package bgpsessions

// OnFamilyReadiness reads the LiveState snapshot and calls SetAdvertisement
// on each running BGP session. A session is eligible when its connection
// reports IPv6 readiness "ready". A backup prefix is active when every
// primary connection listed in BackupFor reports IPv6 readiness other than
// "ready".

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const readinessReady = "ready"

// A session calls its listeners one at a time. The listener reads and writes
// previous without a lock.
func (m *Module) listener(cfg Session) func(bgp.SessionState) {
	var previous bgp.SessionState

	return func(state bgp.SessionState) {
		m.publish(cfg.Key())
		changed := state.Established != previous.Established ||
			!slices.Equal(state.Accepted, previous.Accepted) ||
			!slices.Equal(state.Retained, previous.Retained)
		previous = state
		if changed && m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile("bgp session " + cfg.Config.Name + " changed")
		}
	}
}

func (m *Module) publish(connectionID string) {
	if m.Env.LiveState == nil {
		return
	}

	m.publishMu.Lock()
	defer m.publishMu.Unlock()

	var states []bgp.SessionState

	for _, entry := range m.published {
		if entry.cfg.Key() == connectionID {
			states = append(states, entry.session.State())
		}
	}

	m.Env.LiveState.SetBGPSessions(connectionID, states)
}

func ipv6Ready(snapshot wanstate.Snapshot, connectionID string) bool {
	return snapshot.Connections[connectionID].IPv6.Readiness == readinessReady
}

// OnFamilyReadiness updates BGP prefix advertisements for each running
// session after Controller publishes IPv6 readiness into Env.LiveState.
//
// For each running session, it computes export eligibility from the
// provider's IPv6 readiness and backup eligibility from primary connection
// verdicts, then updates the GoBGP speaker and connects retained
// graceful-restart sessions once path evaluation settles. It does nothing
// when Env.LiveState is nil.
//
// For example, when primary provider att loses IPv6 readiness:
//
//   - The att session withdraws its conditional IPv6 export prefix.
//   - A backup session guarding att begins advertising the backup prefix.
func (m *Module) OnFamilyReadiness(ctx context.Context, log *slog.Logger) {
	m.Lock()
	defer m.Unlock()
	if m.Env.LiveState == nil {
		return
	}

	snapshot := m.Env.LiveState.Snapshot()
	for _, entry := range m.sessions {
		if !entry.running {
			continue
		}

		eligible := ipv6Ready(snapshot, entry.cfg.Key())

		backupActive := make(map[netip.Prefix]bool, len(entry.cfg.BackupFor))
		for prefix, connections := range entry.cfg.BackupFor {
			backupActive[prefix] = !slices.ContainsFunc(
				connections,
				func(id connectionid.ID) bool {
					return ipv6Ready(snapshot, id.String())
				},
			)
		}

		advertiseErr := entry.session.SetAdvertisement(eligible, backupActive)
		if advertiseErr != nil {
			log.WarnContext(
				ctx,
				"bgp_sessions: advertisement change failed",
				"session",
				entry.cfg.Config.Name,
				"err",
				advertiseErr,
			)
		}

		// The previous process calls StopRetaining before it exits.
		// The kernel keeps its routes. A nonzero connectBy marks a
		// session starting without its peer because those routes remain.
		// For that session, connectLocked in restart.go adds the peer only after
		// SetAdvertisement succeeds and the IPv6 path has a ready or unavailable
		// verdict.
		// connectLocked logs a failed connection. The next Reconcile pass calls
		// connectLocked again and returns its error. The FamilyReadinessObserver
		// interface does not return an error. OnFamilyReadiness only logs the
		// failure.
		if advertiseErr == nil && !entry.connectBy.IsZero() &&
			(m.cfg.OVSDataplane || ipv6PathEvaluated(snapshot, entry.cfg.Key())) {
			if err := m.connectLocked(ctx, log, entry, "BGP export rules are ready"); err != nil {
				log.DebugContext(
					ctx,
					"bgp_sessions: the next reconcile pass retries the peer connection",
					"session",
					entry.cfg.Config.Name,
				)
			}
		}

		m.publish(entry.cfg.Key())
	}
}
