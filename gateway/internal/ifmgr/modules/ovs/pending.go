package ovs

// OVS applies bridge, port, and OpenFlow changes on a background worker so the
// ifmgr main loop stays responsive. Until that worker finishes its first apply
// attempt, forwarding readiness remains undetermined instead of failing early.
//
// Example:
//
//	initial reconcile returns errApplyPending -> InitialApplyPending reports true
//	worker finishes first apply -> InitialApplyPending reports false

// InitialApplyPending reports whether the OVS worker is still completing its
// first configuration apply without a recorded failure or disconnect.
//
// The interface manager queries this status during startup reconciliation so
// pending OpenFlow installation keeps address families undetermined instead of
// marking them not ready.
//
//	if ovsModule.InitialApplyPending() {
//		return forwardingready.StatusNotDetermined
//	}
func (m *module) InitialApplyPending() bool {
	m.Lock()
	defer m.Unlock()

	if m.hasApplied || m.lastResult != nil || m.rolledBackErr != nil || m.lastError != nil {
		return false
	}

	if m.monitor != nil {
		_, _, monitorLost, _, _ := m.monitor.status()
		if monitorLost {
			return false
		}
	}

	return true
}
