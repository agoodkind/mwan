//go:build firewall || protocol || systemd || netns

// Package testenv provides a SIGHUP-driven reconciliation barrier for running
// mwan-daemon integration processes. Tests call SyncRuntimeReconcile to prove
// that the controller main loop has processed any preceding kernel events and
// completed a full reload and reconciliation pass before asserting that an
// unwanted action did not happen.
//
// Example:
//
//	testenv.SyncRuntimeReconcile(t, daemon)
//	if count := len(replies.snapshot()); count != 0 {
//		t.Fatalf("DHCP sent %d packets for the disabled connection", count)
//	}
package testenv

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	reconcileBarrierTimeout      = 10 * time.Second
	reconcileBarrierPollInterval = 25 * time.Millisecond
	reconcileBarrierLogTailLines = 40
	reconcileMainLoopMarker      = "controller: entering main loop"
	reconcileCallMarker          = "controller: Reconcile"
	reconcileInitialPhaseMarker  = `"phase":"initial-reconcile"`
	reconcilePhaseFieldPrefix    = `"phase":`
	reconcileReloadFailedMarker  = "controller: network document reload failed"
)

// SyncRuntimeReconcile waits until daemon has entered its controller main loop,
// triggers a SIGHUP reload reconciliation pass, and uses a second SIGHUP to
// confirm the first pass finished every active module before returning.
func SyncRuntimeReconcile(t *testing.T, daemon *RuntimeDaemon) {
	t.Helper()

	WaitStaticRuntimeLog(t, daemon, reconcileMainLoopMarker)

	initialLog := RuntimeDaemonLog(t, daemon)
	modulesPerPass := countInitialReconcileLines(initialLog)
	if modulesPerPass == 0 {
		modulesPerPass = 1
	}

	reloadFailuresBefore := strings.Count(initialLog, reconcileReloadFailedMarker)
	reconcilesBefore := countReloadReconcileLines(initialLog)

	if err := daemon.Command.Process.Signal(unix.SIGHUP); err != nil {
		t.Fatalf("send first SIGHUP reconcile barrier: %v", err)
	}

	waitReloadReconcileCount(
		t,
		daemon,
		reconcilesBefore+modulesPerPass,
		reloadFailuresBefore,
		"first SIGHUP reconcile pass",
	)

	if err := daemon.Command.Process.Signal(unix.SIGHUP); err != nil {
		t.Fatalf("send second SIGHUP reconcile barrier: %v", err)
	}

	waitReloadReconcileCount(
		t,
		daemon,
		reconcilesBefore+2*modulesPerPass,
		reloadFailuresBefore,
		"second SIGHUP reconcile barrier",
	)
}

func waitReloadReconcileCount(
	t *testing.T,
	daemon *RuntimeDaemon,
	target int,
	reloadFailuresBefore int,
	stage string,
) {
	t.Helper()

	deadline := time.Now().Add(reconcileBarrierTimeout)
	for time.Now().Before(deadline) {
		logContent := RuntimeDaemonLog(t, daemon)
		if strings.Count(logContent, reconcileReloadFailedMarker) > reloadFailuresBefore {
			t.Fatalf(
				"network document reload failed during %s: %s",
				stage,
				RuntimeLogTail(t, daemon, reconcileBarrierLogTailLines),
			)
		}

		if countReloadReconcileLines(logContent) >= target {
			AssertRuntimeDaemonRunning(t, daemon)

			return
		}

		AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(reconcileBarrierPollInterval)
	}

	t.Fatalf(
		"daemon did not reach %d reload reconcile entries during %s: %s",
		target,
		stage,
		RuntimeLogTail(t, daemon, reconcileBarrierLogTailLines),
	)
}

func countInitialReconcileLines(logContent string) int {
	count := 0
	for line := range strings.SplitSeq(logContent, "\n") {
		if strings.Contains(line, reconcileCallMarker) &&
			strings.Contains(line, reconcileInitialPhaseMarker) {
			count++
		}
	}

	return count
}

func countReloadReconcileLines(logContent string) int {
	count := 0
	for line := range strings.SplitSeq(logContent, "\n") {
		if strings.Contains(line, reconcileCallMarker) &&
			!strings.Contains(line, reconcilePhaseFieldPrefix) {
			count++
		}
	}

	return count
}
