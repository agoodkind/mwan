package ovs_test

import (
	"errors"
	"fmt"
	"testing"

	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/ovs"
)

type forwardingImpactReporter interface {
	ForwardingFailureImpact() forwarding.State
}

func TestErrApplyPendingHasZeroForwardingImpact(t *testing.T) {
	t.Parallel()

	wrapped := fmt.Errorf("reconcile OVS: %w", ovs.ErrApplyPending)
	var reporter forwardingImpactReporter
	if !errors.As(wrapped, &reporter) {
		t.Fatalf("error %v does not implement ForwardingFailureImpact", wrapped)
	}

	impact := reporter.ForwardingFailureImpact()
	if impact.IPv4 || impact.IPv6 {
		t.Fatalf("ForwardingFailureImpact() = %+v, want both false", impact)
	}
}

func TestPendingSnapshotInitialApplyAndApplyPending(t *testing.T) {
	t.Parallel()

	var idle ovs.PendingSnapshot
	if !idle.InitialApplyPending() {
		t.Fatal("InitialApplyPending() = false for fresh snapshot, want true")
	}

	if idle.ApplyPending() {
		t.Fatal("ApplyPending() = true for idle snapshot, want false")
	}

	running := ovs.PendingSnapshot{WorkerRunning: true}
	if !running.ApplyPending() {
		t.Fatal("ApplyPending() = false while WorkerRunning is true, want true")
	}

	queued := ovs.PendingSnapshot{WorkerQueued: true}
	if !queued.ApplyPending() {
		t.Fatal("ApplyPending() = false while WorkerQueued is true, want true")
	}

	lost := ovs.PendingSnapshot{WorkerRunning: true, MonitorLost: true}
	if lost.ApplyPending() {
		t.Fatal("ApplyPending() = true after MonitorLost, want false")
	}

	if lost.InitialApplyPending() {
		t.Fatal("InitialApplyPending() = true after MonitorLost, want false")
	}

	applied := ovs.PendingSnapshot{HasApplied: true}
	if applied.InitialApplyPending() {
		t.Fatal("InitialApplyPending() = true after HasApplied, want false")
	}
}
