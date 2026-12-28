package ovs

// OVS applies bridge, port, and OpenFlow changes on a background worker so the
// controller main loop stays responsive. Until that worker finishes its first apply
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
// Example:
//
//	first apply in progress -> true
//	first apply finished    -> false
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

// ApplyPending reports whether the OVS worker is currently executing or has a
// queued configuration apply without a recorded OpenFlow disconnect.
//
// The controller queries this status during startup reconciliation so an
// in-flight OVS apply keeps an address family undetermined instead of
// publishing down before the worker commits new health verdicts.
//
// Example:
//
//	worker running or request queued -> true
//	worker idle or monitor lost      -> false
func (m *module) ApplyPending() bool {
	m.Lock()
	defer m.Unlock()

	if m.monitor != nil {
		_, _, monitorLost, _, _ := m.monitor.status()
		if monitorLost {
			return false
		}
	}

	return m.workerRunning || m.workerPending != nil
}
