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
	"net/netip"
	"reflect"
	"slices"
	"time"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

var errWorkerPanic = errors.New("OVS worker panicked")

type reconcileRequest struct {
	settings           ovsconfig.Config
	snapshot           wanstate.Snapshot
	leaseEvaluatedAt   time.Time
	leases             map[string]resolvedConnectionLeases
	routeNextHopMACs   map[netip.Addr]string
	startupPending     bool
	startupDeadline    time.Time
	neighborRefreshSeq uint64
	monitor            *switchMonitor
	monitorGen         uint64
	watchRev           uint64
	hasMonitor         bool
	monitorConnected   bool
	monitorLost        bool
	skipPorts          bool
	restoredPorts      []ovsconfig.Port
	fallbackOpenFlow   *ovsconfig.OpenFlowConfig
	fallbackReason     error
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
		req.neighborRefreshSeq != other.neighborRefreshSeq ||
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

	if hasForEachRouteFlows(req.settings.OpenFlow) {
		if !equalLearnedRoutes(req.snapshot.LearnedRoutes, other.snapshot.LearnedRoutes) {
			return false
		}

		if !maps.Equal(req.routeNextHopMACs, other.routeNextHopMACs) {
			return false
		}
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
		req.neighborRefreshSeq != applied.neighborRefreshSeq {
		return false
	}

	if !equalHealthMaps(req.snapshot.Health, applied.snapshot.Health) {
		return false
	}

	if hasLeaseValues(req.settings.OpenFlow) && !maps.Equal(req.leases, applied.leases) {
		return false
	}

	if hasForEachRouteFlows(req.settings.OpenFlow) {
		if !equalLearnedRoutes(req.snapshot.LearnedRoutes, applied.snapshot.LearnedRoutes) {
			return false
		}

		if !maps.Equal(req.routeNextHopMACs, applied.routeNextHopMACs) {
			return false
		}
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

func (m *module) getPendingCTFlush() []ctNATBinding {
	m.Lock()
	defer m.Unlock()

	return slices.Clone(m.pendingCTFlush)
}

func (m *module) getLastDesiredNAT() []ctNATBinding {
	m.Lock()
	defer m.Unlock()

	return slices.Clone(m.lastDesiredNAT)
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

func (m *module) scheduleRetryTimerLocked(
	ctx context.Context,
	wait time.Duration,
	panicMessage string,
	onFire func(),
) func() {
	if wait <= 0 || ctx.Err() != nil {
		return nil
	}

	timer := time.AfterFunc(
		wait,
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					slog.ErrorContext(ctx, panicMessage, "err", recovered)
				}
			}()

			onFire()
		},
	)

	stopCancel := context.AfterFunc(
		ctx,
		func() {
			timer.Stop()
		},
	)

	return func() {
		stopCancel()
		timer.Stop()
	}
}

func (m *module) schedulePortRetryLocked(ctx context.Context, wait time.Duration) {
	m.stopPortRetryTimerLocked()
	seq := m.portRetrySeq
	m.portRetryStop = m.scheduleRetryTimerLocked(
		ctx,
		wait,
		"OVS port retry timer panicked",
		func() { m.onPortRetryTimer(seq) },
	)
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

// startWorker launches the goroutine that runs
// OVSDB and OpenFlow updates off the main loop.
//
// Callstack: start > OVS setup > [worker]
//
// Called by:
//
//	Controller.initModules -> module.Init
//	(module.go)
//
// Calls:
//   - runWorker (worker.go, in goroutine)
//
// What it does:
//  1. Creates the worker context, wake channel,
//     and done channel.
//  2. Spawns a goroutine with panic recovery
//     that runs the worker loop.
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
	m.clearWorkerRetryLocked()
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

// runWorker pulls queued OVS requests one at a
// time until ctx is canceled.
//
// Callstack: OVS > queue > [worker] > apply
//
// Called by:
//
//	module.Init -> module.startWorker (worker.go)
//
// Calls:
//   - takeNextRequest (worker.go)
//   - clearActiveRequest (worker.go)
//   - executeWorkerRequestGuarded (worker.go)
//
// What it does:
//  1. Pulls the next pending request.
//  2. If the queue is empty, sleeps until wake
//     or ctx.Done.
//  3. If ctx is canceled, clears active state
//     and exits.
//  4. Executes the request under panic recovery.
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

// executeWorkerRequestGuarded applies one OVS
// request under panic recovery and records the
// result.
//
// Callstack: OVS > worker > [apply] > setup
//
// Called by:
//
//	module.startWorker -> module.runWorker
//	(worker.go)
//
// Calls:
//   - applyRequest (apply.go)
//   - finishWorkerRequest (worker.go)
//
// What it does:
//  1. Runs the OVS apply path (defers startup
//     placeholders, runs setupMode without a
//     monitor, or runs applyWithMonitor).
//  2. Saves the outcome and requests another
//     reconcile pass.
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
	hasTunnels, _, _ := configuredNeighborTargets(req.settings.Ports, req.snapshot)
	if !hasTunnels {
		m.resetTunnelRefreshStateLocked()
	} else if outcome.hasTunnelMACs {
		m.hasOVSTunnelMACs = true
		m.lastOVSTunnelMACs = maps.Clone(outcome.tunnelMACs)
	}

	if outcome.neighborRefreshSeq > m.lastNeighborRefreshSeq {
		m.lastNeighborRefreshSeq = outcome.neighborRefreshSeq
	}

	if outcome.refreshTable0 {
		m.table0RefreshCount.Add(1)
		if m.Env != nil && m.Env.LiveState != nil {
			m.Env.LiveState.RecordTable0Refresh()
		}
	}
}

func workerRetryBounds(settings ovsconfig.Config) (time.Duration, time.Duration) {
	var initial, maxWait time.Duration
	if settings.OpenFlow != nil {
		initial = time.Duration(settings.OpenFlow.ReconnectMaxMillis) * time.Millisecond
		maxWait = time.Duration(settings.OpenFlow.UpdateTimeoutMillis) * time.Millisecond
	}

	if maxWait <= 0 {
		maxWait = time.Duration(settings.TimeoutMillis) * time.Millisecond
	}

	if initial <= 0 {
		initial = time.Duration(settings.StatusPollMillis) * time.Millisecond
	}

	if maxWait <= 0 {
		maxWait = initial
	}

	if initial > maxWait {
		initial = maxWait
	}

	return initial, maxWait
}

func (m *module) stopWorkerRetryTimerLocked() {
	if m.workerRetryStop != nil {
		m.workerRetryStop()
		m.workerRetryStop = nil
	}

	m.workerRetrySeq++
}

func (m *module) clearWorkerRetryLocked() {
	m.stopWorkerRetryTimerLocked()
	m.workerRetry = nil
	m.workerRetryWait = 0
}

func (m *module) nextWorkerRetryWaitLocked(settings ovsconfig.Config) time.Duration {
	initial, maxWait := workerRetryBounds(settings)
	if initial <= 0 || maxWait <= 0 {
		return 0
	}

	var wait time.Duration
	switch {
	case m.workerRetryWait <= 0:
		wait = initial
	case m.workerRetryWait >= maxWait || m.workerRetryWait > maxWait/portBackoffMultiplier:
		wait = maxWait
	default:
		wait = m.workerRetryWait * portBackoffMultiplier
	}

	m.workerRetryWait = wait

	return wait
}

func (m *module) scheduleWorkerRetryForFailureLocked(
	ctx context.Context,
	req reconcileRequest,
) {
	if m.workerPending != nil || ctx.Err() != nil {
		return
	}

	copied := req
	m.workerRetry = &copied
	wait := m.nextWorkerRetryWaitLocked(req.settings)
	m.stopWorkerRetryTimerLocked()
	if wait <= 0 {
		return
	}

	seq := m.workerRetrySeq
	m.workerRetryStop = m.scheduleRetryTimerLocked(
		ctx,
		wait,
		"OVS worker retry timer panicked",
		func() { m.onWorkerRetryTimer(seq) },
	)
}

func (m *module) onWorkerRetryTimer(seq uint64) {
	m.Lock()
	if m.workerRetrySeq != seq || m.workerRetry == nil ||
		m.workerRunning || m.workerPending != nil {
		m.Unlock()

		return
	}

	retryReq := *m.workerRetry
	m.workerRetry = nil
	m.workerRetryStop = nil
	populateMonitorStatus(&retryReq)
	m.workerPending = &retryReq
	m.wakeWorkerLocked()
	m.Unlock()
}

func (m *module) retryFailedRequestOnReconnect() {
	m.Lock()
	if m.workerRetry == nil || m.workerRunning || m.workerPending != nil {
		m.Unlock()

		return
	}

	m.stopWorkerRetryTimerLocked()
	m.workerRetryWait = 0
	retryReq := *m.workerRetry
	m.workerRetry = nil
	if retryReq.monitor != nil {
		retryReq.monitor.acknowledgeReconnect()
	}

	populateMonitorStatus(&retryReq)
	m.workerPending = &retryReq
	m.wakeWorkerLocked()
	m.Unlock()
}

func (m *module) finishSkipPortsRequestLocked(
	ctx context.Context,
	req reconcileRequest,
	outcome applyOutcome,
	applied bool,
) {
	ctErr, isCTFlush := errors.AsType[*ctFlushError](outcome.err)

	switch {
	case outcome.err == nil:
		if applied {
			m.hasApplied = true
			if m.rolledBack != nil {
				m.applyOutcome = ApplyOutcomeRejectedRestored
			} else {
				m.applyOutcome = ApplyOutcomeApplied
			}

			m.completeStartupRebindLocked()
			copied := req
			m.lastAppliedOpenFlow = &copied
			m.omittedRules = slices.Clone(outcome.omitted)
			if outcome.hasDesiredNAT {
				m.lastDesiredNAT = slices.Clone(outcome.desiredNAT)
			}

			m.recordAppliedTunnelStateLocked(req, outcome)
		} else {
			m.applyOutcome = ApplyOutcomeUnknown
			m.omittedRules = nil
			m.resetTunnelRefreshStateLocked()
		}

		m.pendingCTFlush = nil
		m.ctFlushErr = nil
		m.clearWorkerRetryLocked()
		m.slowWait = false
		m.slowWaitTimeout = 0
	case isCTFlush:
		if applied {
			m.hasApplied = true
			if m.rolledBack != nil {
				m.applyOutcome = ApplyOutcomeRejectedRestored
			} else {
				m.applyOutcome = ApplyOutcomeApplied
			}

			m.completeStartupRebindLocked()
			copied := req
			m.lastAppliedOpenFlow = &copied
			m.omittedRules = slices.Clone(outcome.omitted)
			if outcome.hasDesiredNAT {
				m.lastDesiredNAT = slices.Clone(outcome.desiredNAT)
			}

			m.recordAppliedTunnelStateLocked(req, outcome)
		}

		m.pendingCTFlush = slices.Clone(ctErr.stale)
		m.ctFlushErr = ctErr.err
		m.slowWait = false
		m.slowWaitTimeout = 0
		m.scheduleWorkerRetryForFailureLocked(ctx, req)
	case isTimeoutOrSocketClose(outcome.err):
		if !outcome.slowFired {
			m.slowWait = true
		}

		m.scheduleWorkerRetryForFailureLocked(ctx, req)
	case isTransientOVSError(outcome.err):
		m.hasApplied = false
		m.applyOutcome = ApplyOutcomeUnknown
		m.lastAppliedOpenFlow = nil
		m.resetTunnelRefreshStateLocked()
		if !outcome.slowFired {
			m.slowWait = false
			m.slowWaitTimeout = 0
		}

		m.scheduleWorkerRetryForFailureLocked(ctx, req)
	default:
		m.clearWorkerRetryLocked()
		m.hasApplied = false
		m.applyOutcome = ApplyOutcomeUnknown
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
	now := time.Now()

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
	if err != nil && !isCTFlushError(err) {
		return false
	}

	if req.monitor == nil {
		return true
	}

	_, applied := req.monitor.report()

	return applied
}

func (m *module) resetAppliedStateLocked() {
	m.hasApplied = false
	m.applyOutcome = ApplyOutcomeUnknown
	m.lastAppliedOpenFlow = nil
	m.omittedRules = nil
	m.resetTunnelRefreshStateLocked()
}

func (m *module) recordAppliedOutcomeLocked(
	req reconcileRequest,
	raw ovsconfig.Config,
	outcome applyOutcome,
	applied bool,
) {
	if applied {
		m.hasApplied = true
		m.applyOutcome = ApplyOutcomeApplied
		m.completeStartupRebindLocked()
		m.lastAppliedConfig = &raw
		copied := req
		m.lastAppliedOpenFlow = &copied
		m.omittedRules = slices.Clone(outcome.omitted)
		if outcome.hasDesiredNAT {
			m.lastDesiredNAT = slices.Clone(outcome.desiredNAT)
		}

		m.recordAppliedTunnelStateLocked(req, outcome)

		return
	}

	m.applyOutcome = ApplyOutcomeUnknown
	m.omittedRules = nil
	m.completeStartupRebindLocked()
	m.resetTunnelRefreshStateLocked()
}

func (m *module) recordCTFlushFailureLocked(
	ctx context.Context,
	req reconcileRequest,
	raw ovsconfig.Config,
	ctErr *ctFlushError,
	outcome applyOutcome,
	applied bool,
) {
	if applied {
		m.recordAppliedOutcomeLocked(req, raw, outcome, true)
	}

	m.pendingCTFlush = slices.Clone(ctErr.stale)
	m.ctFlushErr = ctErr.err
	m.clearPortBackoffLocked()
	m.slowWait = false
	m.slowWaitTimeout = 0
	m.scheduleWorkerRetryForFailureLocked(ctx, req)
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
	ctErr, isCTFlush := errors.AsType[*ctFlushError](outcome.err)

	switch {
	case req.skipPorts:
		m.finishSkipPortsRequestLocked(ctx, req, outcome, applied)
	case outcome.err == nil:
		m.recordAppliedOutcomeLocked(req, raw, outcome, applied)
		m.pendingCTFlush = nil
		m.ctFlushErr = nil
		m.clearPortBackoffLocked()
		m.clearWorkerRetryLocked()
		m.slowWait = false
		m.slowWaitTimeout = 0
	case isCTFlush:
		m.recordCTFlushFailureLocked(ctx, req, raw, ctErr, outcome, applied)
	case isRollback:
		m.stopStartupRetryTimerLocked()
		m.clearWorkerRetryLocked()
		switch {
		case m.hasApplied && req.monitor != nil && !req.monitor.isAppliedFor(req.monitorGen):
			m.resetAppliedStateLocked()
		case m.hasApplied:
			m.applyOutcome = ApplyOutcomeRejectedRestored
		default:
			m.applyOutcome = ApplyOutcomeUnknown
		}

		m.recordPortRollbackLocked(ctx, raw, rollback, outcome.err, now)
		m.slowWait = false
		m.slowWaitTimeout = 0
	case isRollbackPendingError(outcome.err):
		m.stopStartupRetryTimerLocked()
		if m.hasApplied && (req.monitor == nil || req.monitor.isAppliedFor(req.monitorGen)) {
			m.applyOutcome = ApplyOutcomeRestorePending
		} else {
			m.resetAppliedStateLocked()
		}

		if !outcome.slowFired {
			m.slowWait = true
		}

		m.scheduleWorkerRetryForFailureLocked(ctx, req)
	case isTimeoutOrSocketClose(outcome.err):
		m.stopStartupRetryTimerLocked()
		if !m.hasApplied || (req.monitor != nil && !req.monitor.isAppliedFor(req.monitorGen)) {
			m.applyOutcome = ApplyOutcomeUnknown
		}

		if !outcome.slowFired {
			m.slowWait = true
		}

		m.scheduleWorkerRetryForFailureLocked(ctx, req)
	case isTransientOVSError(outcome.err):
		m.stopStartupRetryTimerLocked()
		m.resetAppliedStateLocked()
		if !outcome.slowFired {
			m.slowWait = false
			m.slowWaitTimeout = 0
		}

		m.scheduleWorkerRetryForFailureLocked(ctx, req)
	default:
		m.stopStartupRetryTimerLocked()
		m.clearWorkerRetryLocked()
		m.resetAppliedStateLocked()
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
	copied.LearnedRoutes = cloneLearnedRoutes(snapshot.LearnedRoutes)

	return copied
}
