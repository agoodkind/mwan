package ovs

// Unit tests for ApplyPending verify that the OVS module reports pending
// background worker execution or queued apply requests during startup, while
// clearing the pending flag once idle or when the OpenFlow monitor disconnects.
//
// Example:
//
//	Running go test ./internal/controller/modules/ovs confirms ApplyPending
//	returns true while workerRunning is set or workerPending is non-nil, and
//	returns false when the worker is idle or monitorLost is recorded.

import (
	"fmt"
	"testing"
)

func TestErrApplyPendingHasZeroForwardingImpact(t *testing.T) {
	t.Parallel()

	assertZeroForwardingImpact(t, fmt.Errorf("reconcile OVS: %w", errApplyPending))
}

func TestApplyPendingReflectsWorkerAndMonitorState(t *testing.T) {
	t.Parallel()

	mod := &module{}
	if mod.ApplyPending() {
		t.Fatal("ApplyPending() = true for idle module, want false")
	}

	mod.workerRunning = true
	if !mod.ApplyPending() {
		t.Fatal("ApplyPending() = false while workerRunning is true, want true")
	}

	mod.workerRunning = false
	mod.workerPending = &reconcileRequest{}
	if !mod.ApplyPending() {
		t.Fatal("ApplyPending() = false while workerPending is non-nil, want true")
	}

	mod.monitor = &switchMonitor{lost: true}
	if mod.ApplyPending() {
		t.Fatal("ApplyPending() = true after monitorLost, want false")
	}

	mod.workerRunning = true
	if mod.ApplyPending() {
		t.Fatal("ApplyPending() = true while workerRunning with monitorLost, want false")
	}
}
