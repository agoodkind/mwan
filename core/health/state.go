package health

// initStatuses keeps every restart probing each link from scratch, so a verdict
// rests on this run's probes alone. It sets every configured WAN to the unknown
// warmup state and restores no verdict a previous run recorded.
func (m *Module) initStatuses(cfg Config) {
	statuses := make(map[string]wanStatus, len(cfg.WANs))
	for _, wan := range cfg.WANs {
		statuses[wan.Key()] = wanStatus{
			State:     StateUnknown,
			OKCount:   0,
			FailCount: 0,
		}
	}

	m.Lock()
	m.statuses = statuses
	m.Unlock()
	m.publishLiveState(cfg, statuses, nil)
}

// Valid checks whether an in-memory State value is recognized by the health
// hysteresis state machine during status updates and readiness checks.
//
// Only StateUnknown, StateHealthy, and StateUnhealthy return true;
// unrecognized strings cause callers to fall back to StateUnknown.
//
// Example:
//
//	"healthy"    Valid returns true and keeps the healthy verdict
//	"corrupted"  Valid returns false and resets the member to unknown
func (s State) Valid() bool {
	return s == StateUnknown || s == StateHealthy || s == StateUnhealthy
}
