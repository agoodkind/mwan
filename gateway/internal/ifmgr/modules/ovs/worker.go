package ovs

// Background worker execution isolates OVSDB and OpenFlow calls from the ifmgr
// main loop. For example, while the worker applies an MTU change on br-mwan,
// SIGHUP reloads can enqueue a newer network document and immediately return
// without delaying other gateway modules.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"time"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

var errWorkerPanic = errors.New("OVS worker panicked")

type reconcileRequest struct {
	settings         ovsconfig.Config
	snapshot         wanstate.Snapshot
	leaseEvaluatedAt time.Time
	leases           map[string]resolvedConnectionLeases
	failedProbeEpoch uint64
	monitor          *switchMonitor
	monitorGen       uint64
	watchRev         uint64
	hasMonitor       bool
}

type workerResult struct {
	request  reconcileRequest
	err      error
	consumed bool
}

func (req reconcileRequest) matches(other reconcileRequest) bool {
	if req.hasMonitor != other.hasMonitor || req.monitorGen != other.monitorGen ||
		req.watchRev != other.watchRev || req.failedProbeEpoch != other.failedProbeEpoch {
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

			m.finishWorkerRequest(ctx, req, err, false)
		}
	}()

	err, slowFired := m.applyRequest(ctx, req)
	m.finishWorkerRequest(ctx, req, err, slowFired)
}

func (m *module) finishWorkerRequest(
	ctx context.Context,
	req reconcileRequest,
	err error,
	slowFired bool,
) {
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		m.clearActiveRequest()

		return
	}

	raw := cloneOVSConfig(req.settings)
	applied := false
	if err == nil {
		if req.monitor == nil {
			applied = true
		} else {
			_, applied = req.monitor.report()
		}
	}

	_, isRollback := errors.AsType[*portRollbackError](err)

	m.Lock()
	m.workerRunning = false
	m.workerActive = nil

	switch {
	case err == nil:
		if applied {
			m.hasApplied = true
		}

		if req.failedProbeEpoch > m.lastFailedProbeEpoch {
			m.lastFailedProbeEpoch = req.failedProbeEpoch
		}

		m.rolledBack = nil
		m.rolledBackErr = nil
		m.slowWait = false
		m.slowWaitTimeout = 0
	case isRollback:
		m.hasApplied = false
		m.rolledBack = &raw
		m.rolledBackErr = err
		if !slowFired {
			m.slowWait = false
			m.slowWaitTimeout = 0
		}
	case isTimeoutOrSocketClose(err):
		if !slowFired {
			m.slowWait = true
		}
	default:
		m.hasApplied = false
		if !slowFired {
			m.slowWait = false
			m.slowWaitTimeout = 0
		}
	}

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

func cloneSnapshotForWorker(snapshot wanstate.Snapshot) wanstate.Snapshot {
	copied := snapshot
	copied.Health = maps.Clone(snapshot.Health)
	copied.Connections = maps.Clone(snapshot.Connections)

	return copied
}
