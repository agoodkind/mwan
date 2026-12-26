package ovs

// Worker retry and typed outcome tests verify that transient OVS failures
// retry on reconnect or bounded exponential backoff without waiting for a
// periodic reconcile pass, that explicit OVS rule rejections are not repeated
// for unchanged inputs, and that rejection with a timed-out rollback preserves
// forwarding readiness under ApplyOutcomeRestorePending.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestWorkerRetriesFailedPostRestartUpdateWithoutPeriodicPass(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			current := ovsconfig.Config{
				Socket:             "/run/openvswitch/db.sock",
				TimeoutMillis:      5000,
				StatusPollMillis:   50,
				PortRetryMaxMillis: 35000,
				Bridge:             "br-retry",
				DatapathType:       "netdev",
				Ports: []ovsconfig.Port{
					{Name: "p0", Type: "internal", MTU: new(1600)},
				},
				OpenFlow: &ovsconfig.OpenFlowConfig{
					UpdateTimeoutMillis: 2500,
					ReconnectMaxMillis:  1000,
					Socket:              "/run/openvswitch/br-retry.mgmt",
				},
			}

			loader := Loader(func() (ovsconfig.Config, error) {
				return cloneOVSConfig(current), nil
			})
			mod, err := newModule(loader)
			if err != nil {
				t.Fatal(err)
			}

			dropFirst := make(chan struct{})
			allowReconnect := make(chan time.Time, 1)
			var attemptMu sync.Mutex
			listenAttempt := 0
			mod.after = func(time.Duration) <-chan time.Time { return allowReconnect }
			mod.listen = func(
				_ monitorTarget,
				ctx context.Context,
				connected func(*tableWatch),
				_ func(string),
			) error {
				attemptMu.Lock()
				listenAttempt++
				currentAttempt := listenAttempt
				attemptMu.Unlock()

				connected(nil)
				if currentAttempt == 1 {
					select {
					case <-dropFirst:
						return net.ErrClosed
					case <-ctx.Done():
						return ctx.Err()
					}
				}

				<-ctx.Done()

				return ctx.Err()
			}

			harness := new(simulatedOVSHarness)
			mod.setup = harness.setup

			requests := make(chan string, 32)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			env := testOVSEnv(logger, wanstate.New(), time.Hour)
			env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
			if err := mod.Init(t.Context(), env); err != nil {
				t.Fatal(err)
			}

			defer func() { _ = mod.Shutdown(context.Background(), logger) }()

			_ = mod.Reconcile(t.Context(), logger)
			convergeOpenFlow(t, mod, harness, logger, requests, 1, 0, "initial apply")

			// Simulate an OVS restart: monitor disconnects, then reconnects.
			close(dropFirst)
			waitForRequestReason(t, requests, "OpenFlow monitor disconnected", "restart drop")
			_ = mod.Reconcile(t.Context(), logger)
			synctest.Wait()

			for len(requests) > 0 {
				<-requests
			}

			// First two updates after restart fail with transient timeout/socket errors.
			harness.setErrors(nil, context.DeadlineExceeded, nil)
			sendChannel(t, allowReconnect, time.Now(), "allow post-restart reconnect")
			waitForRequestReason(t, requests, "OpenFlow monitor connected", "restart reconnect")
			waitForRequestReason(t, requests, "OVS configuration failed", "first post-restart fail")
			synctest.Wait()
			firstErr := mod.Reconcile(t.Context(), logger)
			if !errors.Is(firstErr, context.DeadlineExceeded) {
				t.Fatalf("first post-restart error = %v, want DeadlineExceeded", firstErr)
			}

			mod.Lock()
			firstWait := mod.workerRetryWait
			mod.Unlock()
			if firstWait != time.Second {
				t.Fatalf("first worker retry wait = %v, want 1s", firstWait)
			}

			// Do NOT call Reconcile again (simulating a 1-hour periodic reconcile interval).
			// Worker retries after 1s, hits a second transient failure, and doubles backoff to 2s.
			harness.setErrors(nil, net.ErrClosed, nil)
			time.Sleep(time.Second)
			synctest.Wait()
			waitForRequestReason(
				t,
				requests,
				"OVS configuration failed",
				"second post-restart fail",
			)
			secondErr := mod.Reconcile(t.Context(), logger)
			if !errors.Is(secondErr, net.ErrClosed) {
				t.Fatalf("second post-restart error = %v, want net.ErrClosed", secondErr)
			}

			mod.Lock()
			secondWait := mod.workerRetryWait
			mod.Unlock()
			if secondWait != 2*time.Second {
				t.Fatalf("second worker retry wait = %v, want 2s", secondWait)
			}

			// OVS recovers; worker retries after 2s and installs rules without any periodic pass.
			harness.setErrors(nil, nil, nil)
			time.Sleep(2 * time.Second)
			synctest.Wait()
			waitForRequestReason(t, requests, "OVS configuration applied", "worker retry recovery")
			if err := mod.Reconcile(t.Context(), logger); err != nil {
				t.Fatalf("post-retry reconcile error = %v, want nil", err)
			}

			if _, outcome := mod.OpenFlowOutcome(); outcome != ApplyOutcomeApplied {
				t.Fatalf("OpenFlowOutcome() = %v, want %v", outcome, ApplyOutcomeApplied)
			}

			if _, ready := mod.OpenFlowApplied(); !ready {
				t.Fatal("OpenFlowApplied() = false after worker retry recovery, want true")
			}
		},
	)
}

func TestWorkerRetriesImmediatelyOnReconnectAndReplacesOnNewerRequest(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			var cfgMu sync.Mutex
			current := ovsconfig.Config{
				Socket:             "/run/openvswitch/db.sock",
				TimeoutMillis:      5000,
				StatusPollMillis:   50,
				PortRetryMaxMillis: 35000,
				Bridge:             "br-reconn",
				DatapathType:       "netdev",
				Ports: []ovsconfig.Port{
					{Name: "p0", Type: "internal", MTU: new(1600)},
				},
				OpenFlow: &ovsconfig.OpenFlowConfig{
					UpdateTimeoutMillis: 10000,
					ReconnectMaxMillis:  5000,
					Socket:              "/run/openvswitch/br-reconn.mgmt",
				},
			}

			loader := Loader(func() (ovsconfig.Config, error) {
				cfgMu.Lock()
				defer cfgMu.Unlock()

				return cloneOVSConfig(current), nil
			})
			mod, err := newModule(loader)
			if err != nil {
				t.Fatal(err)
			}

			dropConn := make(chan struct{})
			allowReconnect := make(chan time.Time, 1)
			var attemptMu sync.Mutex
			listenAttempt := 0
			mod.after = func(time.Duration) <-chan time.Time { return allowReconnect }
			mod.listen = func(
				_ monitorTarget,
				ctx context.Context,
				connected func(*tableWatch),
				_ func(string),
			) error {
				attemptMu.Lock()
				listenAttempt++
				currentAttempt := listenAttempt
				attemptMu.Unlock()

				connected(nil)
				if currentAttempt == 1 {
					select {
					case <-dropConn:
						return net.ErrClosed
					case <-ctx.Done():
						return ctx.Err()
					}
				}

				<-ctx.Done()

				return ctx.Err()
			}

			harness := new(simulatedOVSHarness)
			mod.setup = harness.setup

			requests := make(chan string, 32)
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			env := testOVSEnv(logger, wanstate.New(), time.Hour)
			env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
			if err := mod.Init(t.Context(), env); err != nil {
				t.Fatal(err)
			}

			defer func() { _ = mod.Shutdown(context.Background(), logger) }()

			// Initial apply fails with a socket close while backoff is 5s.
			harness.setErrors(nil, net.ErrClosed, nil)
			_ = mod.Reconcile(t.Context(), logger)
			waitForRequestReason(t, requests, "OpenFlow monitor connected", "initial connect")
			synctest.Wait()

			for len(requests) > 0 {
				<-requests
			}

			if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("initial fail reconcile error = %v, want net.ErrClosed", err)
			}

			synctest.Wait()

			for len(requests) > 0 {
				<-requests
			}

			mod.Lock()
			initialRetryArmed := mod.workerRetry != nil && mod.workerRetryStop != nil &&
				!mod.workerRunning && mod.workerPending == nil
			mod.Unlock()
			if !initialRetryArmed {
				t.Fatal("expected armed retry request and idle worker after initial socket failure")
			}

			// Reconnect occurs immediately (0s elapsed, well before the 5s backoff timer).
			// Worker retries immediately on reconnect without waiting for the 5s timer.
			harness.setErrors(nil, nil, nil)
			close(dropConn)
			waitForRequestReason(t, requests, "OpenFlow monitor disconnected", "conn drop")
			sendChannel(t, allowReconnect, time.Now(), "allow reconnect")
			waitForRequestReason(t, requests, "OVS configuration applied", "reconnect retry apply")
			if err := mod.Reconcile(t.Context(), logger); err != nil {
				t.Fatalf("post-reconnect reconcile error = %v, want nil", err)
			}

			if _, ready := mod.OpenFlowApplied(); !ready {
				t.Fatal("OpenFlowApplied() = false after immediate reconnect retry, want true")
			}

			// Next, fail an MTU edit so a 5s retry timer is armed, then replace it with a newer MTU.
			cfgMu.Lock()
			current.Ports[0].MTU = new(1500)
			cfgMu.Unlock()
			harness.setErrors(nil, context.DeadlineExceeded, nil)
			_ = mod.Reconcile(t.Context(), logger)
			waitForRequestReason(t, requests, "OVS configuration failed", "mtu 1500 timeout")
			_ = mod.Reconcile(t.Context(), logger)

			mod.Lock()
			hasPendingRetry := mod.workerRetry != nil && mod.workerRetryStop != nil
			mod.Unlock()
			if !hasPendingRetry {
				t.Fatal("expected stored retry request and armed timer after timeout")
			}

			// Newer request replaces the failed retry request and cancels its timer.
			cfgMu.Lock()
			current.Ports[0].MTU = new(1400)
			cfgMu.Unlock()
			harness.setErrors(nil, nil, nil)
			_ = mod.Reconcile(t.Context(), logger)
			waitForRequestReason(t, requests, "OVS configuration applied", "newer mtu apply")
			if err := mod.Reconcile(t.Context(), logger); err != nil {
				t.Fatalf("newer request reconcile error = %v, want nil", err)
			}

			installsAfterNewer := harness.snapshotStats().installs
			time.Sleep(10 * time.Second)
			synctest.Wait()
			if got := harness.snapshotStats().installs; got != installsAfterNewer {
				t.Fatalf(
					"canceled retry timer fired after newer request: installs=%d, want %d",
					got,
					installsAfterNewer,
				)
			}

			if gotMTU := *harness.snapshotStats().ports[0].MTU; gotMTU != 1400 {
				t.Fatalf("live MTU = %d, want 1400", gotMTU)
			}
		},
	)
}

func TestWorkerDoesNotRepeatRejectedRuleWhenInputsUnchanged(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			f := newWorkerModuleFixture(t)
			defer func() { _ = f.mod.Shutdown(context.Background(), f.logger) }()

			initialInstalls := f.harness.snapshotStats().installs

			// Change OpenFlow rules only (no port change) and have OVS reject the rule.
			f.mu.Lock()
			f.current.OpenFlow.Flows = []ovsconfig.Flow{
				{
					Name:     "bad-rule",
					Priority: 100,
					Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
				},
			}
			f.mu.Unlock()
			f.harness.setErrors(nil, &openFlowRejectionError{xid: 42, kind: 2, code: 6}, nil)

			if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
				t.Fatalf("rejected rule enqueue error = %v, want nil", err)
			}

			rejErr := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "rule rejection")
			if !errors.Is(rejErr, errOpenFlowRejected) {
				t.Fatalf("rule rejection error = %v, want errOpenFlowRejected", rejErr)
			}

			installsAfterRejection := f.harness.snapshotStats().installs
			if installsAfterRejection != initialInstalls+1 {
				t.Fatalf(
					"installs after rejection = %d, want %d",
					installsAfterRejection,
					initialInstalls+1,
				)
			}

			// Wait well past any backoff interval and call Reconcile repeatedly with unchanged inputs.
			time.Sleep(30 * time.Second)
			synctest.Wait()

			for pass := range 3 {
				repeatErr := f.mod.Reconcile(t.Context(), f.logger)
				if !errors.Is(repeatErr, errOpenFlowRejected) {
					t.Fatalf(
						"repeated reconcile #%d error = %v, want errOpenFlowRejected",
						pass+1,
						repeatErr,
					)
				}
			}

			synctest.Wait()
			if got := f.harness.snapshotStats().installs; got != installsAfterRejection {
				t.Fatalf(
					"worker repeated rejected rule with unchanged inputs: installs=%d, want %d",
					got,
					installsAfterRejection,
				)
			}

			// Changing the rule input clears the rejection suppression and applies the new rule.
			f.mu.Lock()
			f.current.OpenFlow.Flows[0].Priority = 200
			f.mu.Unlock()
			f.harness.setErrors(nil, nil, nil)

			_ = f.mod.Reconcile(t.Context(), f.logger)
			if err := waitForWorkerReconcile(
				t,
				f.mod,
				f.logger,
				f.requests,
				"fixed rule apply",
			); err != nil {
				t.Fatalf("fixed rule reconcile error = %v, want nil", err)
			}

			if got := f.harness.snapshotStats().installs; got != installsAfterRejection+1 {
				t.Fatalf("installs after input change = %d, want %d", got, installsAfterRejection+1)
			}
		},
	)
}

func TestRejectionWithSlowRollbackReturnsRestorePendingAndKeepsRoute(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			f := newWorkerModuleFixture(t)
			defer func() { _ = f.mod.Shutdown(context.Background(), f.logger) }()

			f.setPortMTU(1500)
			f.harness.setErrors(
				nil,
				&openFlowRejectionError{xid: 77, kind: 2, code: 6},
				context.DeadlineExceeded,
			)

			if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
				t.Fatalf("enqueue error = %v, want nil while applied", err)
			}

			err := waitForWorkerReconcile(
				t,
				f.mod,
				f.logger,
				f.requests,
				"rejection with timed-out rollback",
			)
			if !errors.Is(err, errOpenFlowRejected) {
				t.Fatalf("error = %v, want errOpenFlowRejected", err)
			}

			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error = %v, want DeadlineExceeded", err)
			}

			// Forwarding must remain active and routes must NOT be withdrawn while old rules forward.
			assertZeroForwardingImpact(t, err)

			if _, outcome := f.mod.OpenFlowOutcome(); outcome != ApplyOutcomeRestorePending {
				t.Fatalf("OpenFlowOutcome() = %v, want %v", outcome, ApplyOutcomeRestorePending)
			}

			if _, ready := f.mod.OpenFlowApplied(); !ready {
				t.Fatal("OpenFlowApplied() = false during ApplyOutcomeRestorePending, want true")
			}

			f.mod.EvaluateAlerts(t.Context(), f.logger, time.Now())
			if !f.recorder.Active(ovsSlowAlertKind, f.bridgeName()) {
				t.Fatal("ovs_slow alert inactive during timed-out rollback")
			}

			if !f.recorder.Active("ovs_reconcile", f.bridgeName()) {
				t.Fatal("ovs_reconcile alert inactive during timed-out rollback")
			}

			// The pre-change port snapshot must remain saved so the retry can complete rollback.
			if saved := f.mod.loadPendingSnapshot(f.bridgeName()); saved == nil {
				t.Fatal("pendingSnapshot was cleared before rollback succeeded")
			}

			// When OVS responds to the rollback on the worker's scheduled retry, rollback completes
			// and transitions cleanly to ApplyOutcomeRejectedRestored.
			f.harness.setErrors(
				nil,
				&openFlowRejectionError{xid: 78, kind: 2, code: 6},
				nil,
			)

			time.Sleep(time.Second)
			synctest.Wait()
			waitForRequestReason(t, f.requests, "OVS configuration failed", "rollback retry")
			restoredErr := f.mod.Reconcile(t.Context(), f.logger)
			if !errors.Is(restoredErr, errOpenFlowRejected) {
				t.Fatalf("post-restore error = %v, want errOpenFlowRejected", restoredErr)
			}

			assertZeroForwardingImpact(t, restoredErr)

			if _, outcome := f.mod.OpenFlowOutcome(); outcome != ApplyOutcomeRejectedRestored {
				t.Fatalf(
					"OpenFlowOutcome() after retry = %v, want %v",
					outcome,
					ApplyOutcomeRejectedRestored,
				)
			}

			if _, ready := f.mod.OpenFlowApplied(); !ready {
				t.Fatal("OpenFlowApplied() = false after rollback verified restored, want true")
			}

			if gotMTU := *f.harness.snapshotStats().ports[0].MTU; gotMTU != 1600 {
				t.Fatalf("restored live MTU = %d, want 1600", gotMTU)
			}

			if saved := f.mod.loadPendingSnapshot(f.bridgeName()); saved != nil {
				t.Fatalf("pendingSnapshot remained set after rollback completed: %+v", saved)
			}
		},
	)
}

func TestWorkerRetryBackoffBounds(t *testing.T) {
	t.Parallel()

	cfg := ovsconfig.Config{
		TimeoutMillis:    5000,
		StatusPollMillis: 50,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
		},
	}

	mod := &module{}
	var got []time.Duration

	for range 4 {
		got = append(got, mod.nextWorkerRetryWaitLocked(cfg))
	}

	want := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		2500 * time.Millisecond,
		2500 * time.Millisecond,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("worker retry schedule = %v, want %v", got, want)
	}
}
