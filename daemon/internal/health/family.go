package health

import "goodkind.io/mwan/daemon/internal/wanstate"

type familyStatuses struct {
	v4 wanStatus
	v6 wanStatus
}

func advanceFamily(wan WAN, cfg Config, current wanStatus, probed, passed bool) (wanStatus, bool) {
	if !probed {
		return current, false
	}

	if !current.State.Valid() {
		current.State = StateUnknown
	}

	return advanceHealth(current, passed, wan.failureThreshold(cfg), wan.recoveryThreshold(cfg))
}

func (m *Module) advanceFamilies(cfg Config, wan WAN, result probeResult) bool {
	if m.families == nil {
		m.families = make(map[string]familyStatuses, len(cfg.WANs))
	}

	current := m.families[wan.Key()]
	ipv4Status, v4Changed := advanceFamily(wan, cfg, current.v4, result.V4Probed, result.V4Passed)
	ipv6Status, v6Changed := advanceFamily(wan, cfg, current.v6, result.V6Probed, result.V6Passed)
	// Publish generic per-family health transitions through LiveState so
	// downstream subscribers react without coupling health to DHCP logic.
	if store := m.liveState(); store != nil {
		if v4Changed {
			v4Event := wanstate.HealthTransition{
				Iface:    wan.Iface,
				Family:   "ipv4",
				Previous: verdictOf(current.v4.State),
				Current:  verdictOf(ipv4Status.State),
			}
			store.PublishHealthTransition(v4Event)
		}

		if v6Changed {
			v6Event := wanstate.HealthTransition{
				Iface:    wan.Iface,
				Family:   "ipv6",
				Previous: verdictOf(current.v6.State),
				Current:  verdictOf(ipv6Status.State),
			}
			store.PublishHealthTransition(v6Event)
		}
	}

	m.families[wan.Key()] = familyStatuses{v4: ipv4Status, v6: ipv6Status}

	return v4Changed || v6Changed
}
