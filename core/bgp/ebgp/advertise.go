// Package ebgp reconciles external BGP sessions and route advertisements.
package ebgp

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/wanstate"
)

const readinessReady = "ready"

// A session calls its listeners one at a time. The listener reads and writes
// previous without a lock.
func (m *Module) listener(cfg Session) func(bgpsession.SessionState) {
	var previous bgpsession.SessionState

	return func(state bgpsession.SessionState) {
		m.publish(cfg.Key())
		if len(previous.Retained) > 0 && len(state.Retained) == 0 {
			m.sweepPending.Store(true)
		}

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

	var states []bgpsession.SessionState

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

// OnFamilyReadiness updates BGP prefix exports for
// each running session after IPv6 readiness changes.
//
// Callstack: readiness > controller > [ebgp]
//
// Called by:
//
//	Controller readiness hook (loop.go)
//
// Calls:
//   - ipv6Ready (advertise.go)
//   - connectLocked (module.go)
//   - publish (advertise.go)
//
// What it does:
//  1. Computes export eligibility from IPv6 readiness
//     and backup eligibility from primary verdicts.
//  2. Updates session advertisements and connects
//     retained sessions once path verdicts settle.
//  3. Does nothing when Env.LiveState is nil.
//
// Example:
//
//	When primary provider isp1 loses IPv6 readiness,
//	isp1 withdraws its conditional prefix and the
//	backup session starts advertising its prefix.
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

		if advertiseErr == nil && entry.pendingConnect &&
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
