package ovs

// Background worker execution isolates OVSDB and OpenFlow calls from the
// controller main loop. While the worker applies an MTU change on br-mwan,
// SIGHUP reloads enqueue a newer network document and return immediately.
//
// Example:
//
//	worker applies MTU 1600 -> SIGHUP queues next config without blocking

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"time"

	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

var errWorkerPanic = errors.New("OVS worker panicked")

type reconcileRequest struct {
	settings         ovsconfig.Config
	snapshot         wanstate.Snapshot
	leaseEvaluatedAt time.Time
	leases           map[string]resolvedConnectionLeases
	startupPending   bool
	startupDeadline  time.Time
	failedProbeEpoch uint64
	monitor          *switchMonitor
	monitorGen       uint64
	watchRev         uint64
	hasMonitor       bool
	monitorConnected bool
	monitorLost      bool
	skipPorts        bool
	restoredPorts    []ovsconfig.Port
	fallbackOpenFlow *ovsconfig.OpenFlowConfig
	fallbackReason   error
}

type workerResult struct {
	request  reconcileRequest
	err      error
	consumed bool
}

func (req reconcileRequest) matches(other reconcileRequest) bool {
	if req.hasMonitor != other.hasMonitor ||
		req.monitor != other.monitor ||
		req.monitorConnected != other.monitorConnected ||
		req.monitorLost != other.monitorLost ||
		req.monitorGen != other.monitorGen ||
		req.watchRev != other.watchRev ||
		req.failedProbeEpoch != other.failedProbeEpoch ||
		req.startupPending != other.startupPending ||
		(req.startupPending && !req.startupDeadline.Equal(other.startupDeadline)) ||
		req.skipPorts != other.skipPorts {
		return false
	}

	if req.skipPorts && !reflect.DeepEqual(req.restoredPorts, other.restoredPorts) {
		return false
	}

	if !reflect.DeepEqual(req.settings, other.settings) {
		return false
	}

	if !equalHealthMaps(req.snapshot.Health, other.snapshot.Health) {
		return false
	}

	if hasLeaseValues(req.settings.OpenFlow) && !maps.Equal(req.leases, other.leases) {
		return false
	}

	return true
}

func (req reconcileRequest) matchesOpenFlowInputs(applied *reconcileRequest) bool {
	if applied == nil {
		return false
	}

	if req.hasMonitor != applied.hasMonitor ||
		req.monitor != applied.monitor ||
		req.monitorConnected != applied.monitorConnected ||
		req.monitorLost != applied.monitorLost ||
		req.monitorGen != applied.monitorGen ||
		req.watchRev != applied.watchRev ||
		req.failedProbeEpoch != applied.failedProbeEpoch {
		return false
	}

	if !equalHealthMaps(req.snapshot.Health, applied.snapshot.Health) {
		return false
	}

	if hasLeaseValues(req.settings.OpenFlow) && !maps.Equal(req.leases, applied.leases) {
		return false
	}

	return true
}

func (m *module) buildBackoffRuleRequestLocked(req reconcileRequest) reconcileRequest {
	ruleReq := req
	ruleReq.skipPorts = true
	ruleReq.restoredPorts = cloneOVSPorts(m.rolledBackPorts)
	ruleReq.fallbackReason = m.rolledBackErr
	if m.lastAppliedConfig != nil && m.lastAppliedConfig.OpenFlow != nil {
		ruleReq.fallbackOpenFlow = cloneOpenFlowConfig(m.lastAppliedConfig.OpenFlow)
	}

	return ruleReq
}

func (m *module) loadPendingSnapshot(bridge string) *portSnapshot {
	m.Lock()
	defer m.Unlock()

	if m.pendingSnapshot == nil || m.pendingSnapshot.bridge.Name != bridge {
		return nil
	}

	return clonePortSnapshot(m.pendingSnapshot)
}

func (m *module) savePendingSnapshot(bridge string, snapshot *portSnapshot) {
	if snapshot == nil {
		return
	}

	m.Lock()
	defer m.Unlock()

	if m.pendingSnapshot != nil && m.pendingSnapshot.bridge.Name == bridge {
		return
	}

	m.pendingSnapshot = clonePortSnapshot(snapshot)
}

func (m *module) clearPendingSnapshot(bridge string) {
	m.Lock()
	defer m.Unlock()

	if m.pendingSnapshot != nil && m.pendingSnapshot.bridge.Name == bridge {
		m.pendingSnapshot = nil
	}
}

func (m *module) stopPortRetryTimerLocked() {
	if m.portRetryStop != nil {
		m.portRetryStop()
		m.portRetryStop = nil
	}

	m.portRetrySeq++
}

func (m *module) clearPortBackoffLocked() {
	m.stopPortRetryTimerLocked()
	m.rolledBack = nil
	m.rolledBackConfig = nil
	m.rolledBackErr = nil
	m.rolledBackPorts = nil
	m.rolledBackCreatedBridge = false
	m.rolledBackWait = 0
	m.rolledBackUntil = time.Time{}
}

func (m *module) expirePortBackoffLocked() {
	m.stopPortRetryTimerLocked()
	m.rolledBack = nil
	m.rolledBackUntil = time.Time{}
	m.lastResult = nil
}

func (m *module) recordPortRollbackLocked(
	ctx context.Context,
	raw ovsconfig.Config,
	rollback *portRollbackError,
	err error,
	now time.Time,
) {
	maxWait := time.Duration(raw.PortRetryMaxMillis) * time.Millisecond
	var initial time.Duration
	if m.Env != nil {
		initial = m.Env.ReconcileInterval
	}

	continued := m.rolledBackConfig != nil && reflect.DeepEqual(*m.rolledBackConfig, raw)

	var wait time.Duration
	switch {
	case maxWait <= 0:
		wait = initial
	case !continued || m.rolledBackWait <= 0:
		if initial > 0 {
			wait = min(initial, maxWait)
		} else {
			wait = maxWait
		}
	case m.rolledBackWait >= maxWait || m.rolledBackWait > maxWait/portBackoffMultiplier:
		wait = maxWait
	default:
		wait = m.rolledBackWait * portBackoffMultiplier
	}

	configCopy := cloneOVSConfig(raw)
	m.rolledBack = &raw
	m.rolledBackConfig = &configCopy
	m.rolledBackErr = err
	m.rolledBackPorts = cloneOVSPorts(rollback.restoredPorts)
	m.rolledBackCreatedBridge = rollback.createdBridge
	m.rolledBackWait = wait
	m.rolledBackUntil = now.Add(wait)
	m.schedulePortRetryLocked(ctx, wait)
}

func (m *module) schedulePortRetryLocked(ctx context.Context, wait time.Duration) {
	m.stopPortRetryTimerLocked()
	if wait <= 0 || ctx.Err() != nil {
		return
	}

	retryTimer := m.retryAfter
	if retryTimer == nil {
		retryTimer = defaultRetryTimer
	}

	seq := m.portRetrySeq
	retryCh, stopTimer := retryTimer(wait)
	stopCh := make(chan struct{})
	stopped := false
	m.portRetryStop = func() {
		if !stopped {
			stopped = true
			close(stopCh)
		}

		if stopTimer != nil {
			stopTimer()
		}
	}

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "OVS port retry timer panicked", "err", recovered)
			}
		}()

		select {
		case <-ctx.Done():
			if stopTimer != nil {
				stopTimer()
			}
		case <-stopCh:
		case <-retryCh:
			m.onPortRetryTimer(seq)
		}
	}()
}

func (m *module) onPortRetryTimer(seq uint64) {
	m.Lock()
	active := m.portRetrySeq == seq && m.rolledBack != nil
	m.Unlock()

	if active && m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile("retry rolled-back OVS port change")
	}
}

func equalHealthMaps(
	left map[string]wanstate.MemberHealth,
	right map[string]wanstate.MemberHealth,
) bool {
	if len(left) != len(right) {
		return false
	}

	for key, leftVal := range left {
		rightVal, exists := right[key]
		if !exists {
			return false
		}

		if leftVal.Verdict != rightVal.Verdict ||
			leftVal.ConsecutiveFailures != rightVal.ConsecutiveFailures ||
			leftVal.V4 != rightVal.V4 ||
			leftVal.V6 != rightVal.V6 ||
			leftVal.V4Verdict != rightVal.V4Verdict ||
			leftVal.V6Verdict != rightVal.V6Verdict {
			return false
		}
	}

	return true
}

func (m *module) startWorker(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	wake := make(chan struct{}, 1)

	m.Lock()
	m.workerCancel = cancel
	m.workerWake = wake
	m.workerDone = done
	m.Unlock()

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil && m.Log != nil {
				m.Log.ErrorContext(ctx, "OVS worker loop panicked", "err", recovered)
			}
		}()

		m.runWorker(ctx, wake)
	}()
}

func (m *module) stopWorker() {
	m.Lock()
	m.stopPortRetryTimerLocked()
	m.stopStartupRetryTimerLocked()
	cancel := m.workerCancel
	done := m.workerDone
	m.workerCancel = nil
	m.workerWake = nil
	m.workerDone = nil
	m.workerPending = nil
	m.Unlock()

	if cancel != nil {
		cancel()
	}

	if done != nil {
		<-done
	}
}

func (m *module) wakeWorkerLocked() {
	if m.workerWake == nil {
		return
	}

	select {
	case m.workerWake <- struct{}{}:
	default:
	}
}

func (m *module) runWorker(ctx context.Context, wake <-chan struct{}) {
	for {
		req, ok := m.takeNextRequest()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				continue
			}
		}

		if ctx.Err() != nil {
			m.clearActiveRequest()

			return
		}

		m.executeWorkerRequestGuarded(ctx, req)
	}
}

func (m *module) takeNextRequest() (reconcileRequest, bool) {
	m.Lock()
	defer m.Unlock()

	if m.workerPending == nil {
		m.workerRunning = false
		m.workerActive = nil

		var zero reconcileRequest

		return zero, false
	}

	next := *m.workerPending
	m.workerPending = nil
	m.workerRunning = true
	m.workerActive = &next

	return next, true
}

func (m *module) clearActiveRequest() {
	m.Lock()
	m.workerRunning = false
	m.workerActive = nil
	m.Unlock()
}

func (m *module) executeWorkerRequestGuarded(ctx context.Context, req reconcileRequest) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err := fmt.Errorf("%w: %v", errWorkerPanic, recovered)
			if m.Log != nil {
				m.Log.ErrorContext(ctx, "OVS worker panicked", "err", recovered)
			}

			m.finishWorkerRequest(ctx, req, failedApplyOutcome(err, false))
		}
	}()

	outcome := m.applyRequest(ctx, req)
	m.finishWorkerRequest(ctx, req, outcome)
}

func (m *module) recordAppliedTunnelStateLocked(req reconcileRequest, outcome applyOutcome) {
	if allHealthHealthy(req.snapshot.Health) {
		m.hadAllHealthy = true
	}

	if outcome.checkedTunnelState {
		m.tunnelState = outcome.nextTunnelState
	}

	if outcome.advanceFailedEpoch && req.failedProbeEpoch > m.lastFailedProbeEpoch {
		m.lastFailedProbeEpoch = req.failedProbeEpoch
	}
}

func (m *module) finishSkipPortsRequestLocked(
	req reconcileRequest,
	outcome applyOutcome,
	applied bool,
) {
	switch {
	case outcome.err == nil:
		if applied {
			m.hasApplied = true
			m.completeStartupRebindLocked()
			copied := req
			m.lastAppliedOpenFlow = &copied
			m.recordAppliedTunnelStateLocked(req, outcome)
		} else {
			m.resetTunnelRefreshStateLocked()
		}

		m.slowWait = false
		m.slowWaitTimeout = 0
	case isTimeoutOrSocketClose(outcome.err):
		if !outcome.slowFired {
			m.slowWait = true
		}
	default:
		m.hasApplied = false
		m.lastAppliedOpenFlow = nil
		m.resetTunnelRefreshStateLocked()
		if !outcome.slowFired {
			m.slowWait = false
			m.slowWaitTimeout = 0
		}
	}
}

func (m *module) finishWorkerRequest(
	ctx context.Context,
	req reconcileRequest,
	outcome applyOutcome,
) {
	err := outcome.err
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		m.clearActiveRequest()

		return
	}

	raw := cloneOVSConfig(req.settings)
	rollback, isRollback := errors.AsType[*portRollbackError](err)
	now := m.clock.Now()

	m.Lock()
	m.workerRunning = false
	m.workerActive = nil

	if outcome.deferred {
		expired := m.scheduleStartupRetryLocked(ctx, outcome.deferUntil, now)
		m.lastResult = nil
		m.Unlock()

		if expired && m.Env != nil && m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile(startupRebindExpiredReason)
		}

		return
	}

	applied := workerRequestApplied(req, err)
	m.applyWorkerOutcomeLocked(ctx, req, raw, rollback, isRollback, outcome, applied, now)
	m.lastResult = &workerResult{
		request:  req,
		err:      err,
		consumed: false,
	}
	m.Unlock()

	if m.Env != nil && m.Env.RequestReconcile != nil {
		reason := "OVS configuration applied"
		if err != nil {
			reason = "OVS configuration failed"
		}

		m.Env.RequestReconcile(reason)
	}
}

func workerRequestApplied(req reconcileRequest, err error) bool {
	if err != nil {
		return false
	}

	if req.monitor == nil {
		return true
	}

	_, applied := req.monitor.report()

	return applied
}

func (m *module) applyWorkerOutcomeLocked(
	ctx context.Context,
	req reconcileRequest,
	raw ovsconfig.Config,
	rollback *portRollbackError,
	isRollback bool,
	outcome applyOutcome,
	applied bool,
	now time.Time,
) {
	switch {
	case req.skipPorts:
		m.finishSkipPortsRequestLocked(req, outcome, applied)
	case outcome.err == nil:
		if applied {
			m.hasApplied = true
			m.completeStartupRebindLocked()
			m.lastAppliedConfig = &raw
			copied := req
			m.lastAppliedOpenFlow = &copied
			m.recordAppliedTunnelStateLocked(req, outcome)
		} else {
			m.completeStartupRebindLocked()
			m.resetTunnelRefreshStateLocked()
		}

		m.clearPortBackoffLocked()
		m.slowWait = false
		m.slowWaitTimeout = 0
	case isRollback:
		m.stopStartupRetryTimerLocked()
		if m.hasApplied && req.monitor != nil && !req.monitor.isAppliedFor(req.monitorGen) {
			m.hasApplied = false
			m.lastAppliedOpenFlow = nil
			m.resetTunnelRefreshStateLocked()
		}

		m.recordPortRollbackLocked(ctx, raw, rollback, outcome.err, now)
		m.slowWait = false
		m.slowWaitTimeout = 0
	case isTimeoutOrSocketClose(outcome.err):
		m.stopStartupRetryTimerLocked()
		if !outcome.slowFired {
			m.slowWait = true
		}
	default:
		m.stopStartupRetryTimerLocked()
		m.hasApplied = false
		m.lastAppliedOpenFlow = nil
		m.resetTunnelRefreshStateLocked()
		if !outcome.slowFired {
			m.slowWait = false
			m.slowWaitTimeout = 0
		}
	}
}

func cloneSnapshotForWorker(snapshot wanstate.Snapshot) wanstate.Snapshot {
	copied := snapshot
	copied.Health = maps.Clone(snapshot.Health)
	copied.Connections = maps.Clone(snapshot.Connections)

	return copied
}
