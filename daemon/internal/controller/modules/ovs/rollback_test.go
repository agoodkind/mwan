package ovs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/clock"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func setTestDHCPv4Lease(store *wanstate.Store, id string, address string) {
	connID := connectionid.ID(id)
	store.SetConnections([]interfaceintent.Connection{
		{
			ID:    connID,
			Name:  id,
			Owner: interfaceintent.OwnerMWAN,
		},
	})
	store.SetAssignment(
		id,
		"ipv4",
		"dhcpv4",
		"valid",
		[]interfaceintent.Assignment{
			{
				ConnectionID: connID,
				Family:       "ipv4",
				Kind:         interfaceintent.AssignmentDHCPv4,
				Source:       "dhcpv4",
				Purpose:      interfaceintent.PurposeLocal,
				Value:        netip.MustParsePrefix(address + "/24"),
				Valid:        true,
			},
		},
	)
}

func TestLivePortRollbackContinuesOpenFlowUpdatesAndClearsOnSIGHUP(t *testing.T) {
	f := newWorkerModuleFixture(t)
	setTestDHCPv4Lease(f.store, "wan-a", "198.51.100.10")

	f.mu.Lock()
	f.current.OpenFlow.Flows = []ovsconfig.Flow{
		{
			Name:     "lease-flow",
			Priority: 200,
			Match: []ovsconfig.Match{
				{Field: "ip", Value: ""},
				{Field: "nw_dst", Value: "${dhcpv4:wan-a}"},
			},
			Actions: []ovsconfig.Action{{ID: 1, Name: "drop", Argument: ""}},
			Condition: &ovsconfig.Condition{
				HealthyConnection: "wan-a",
			},
		},
	}
	f.mu.Unlock()

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("lease flow enqueue reconcile error = %v, want nil", err)
	}

	if err := waitForWorkerReconcile(
		t,
		f.mod,
		f.logger,
		f.requests,
		"lease flow apply",
	); err != nil {
		t.Fatalf("lease flow confirm error = %v, want nil", err)
	}

	baseline := f.harness.snapshotStats()
	rejectedErr := fmt.Errorf("interface %q: %w: invalid queue count", "p0", errInterfaceRejected)

	f.harness.mu.Lock()
	f.harness.onReconcile = func(_ context.Context, _ ovsconfig.Config, alert slowAlert) error {
		if alert.onSlow != nil {
			alert.onSlow()
		}

		return rejectedErr
	}
	f.harness.mu.Unlock()

	f.setPortMTU(1500)
	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("rejected port edit enqueue error = %v, want nil", err)
	}

	rollErr := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "live port rollback")
	if !errors.Is(rollErr, errInterfaceRejected) {
		t.Fatalf("live port rollback error = %v, want errInterfaceRejected", rollErr)
	}

	assertZeroForwardingImpact(t, rollErr)

	if _, ready := f.mod.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() = false after live port rollback, want true")
	}

	f.mod.Lock()
	hasApplied := f.mod.hasApplied
	slowWait := f.mod.slowWait
	slowTimeout := f.mod.slowWaitTimeout
	f.mod.Unlock()
	if !hasApplied || slowWait || slowTimeout != 0 {
		t.Fatalf(
			"post-rollback module state: hasApplied=%t slowWait=%t slowWaitTimeout=%v, want true/false/0",
			hasApplied,
			slowWait,
			slowTimeout,
		)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if f.recorder.Active(ovsSlowAlertKind, f.bridgeName()) {
		t.Fatal("ovs_slow alert remained active after rollback cleared slowWait")
	}

	if !f.recorder.Active("ovs_reconcile", f.bridgeName()) {
		t.Fatal("ovs_reconcile alert inactive after live port rollback")
	}

	afterRollback := f.harness.snapshotStats()
	if afterRollback.reconciles != baseline.reconciles+1 || afterRollback.restores != 1 ||
		*afterRollback.ports[0].MTU != 1600 {
		t.Fatalf(
			"after rollback: reconciles=%d restores=%d liveMTU=%d, want %d/1/1600",
			afterRollback.reconciles,
			afterRollback.restores,
			*afterRollback.ports[0].MTU,
			baseline.reconciles+1,
		)
	}

	// Health changes during backoff run OpenFlow-only updates on restored ports.
	f.clk.Advance(2 * time.Second)
	f.store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {
			Verdict:   wanstate.HealthUnhealthy,
			V4Verdict: wanstate.HealthUnhealthy,
		},
	})

	healthEnqueueErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(healthEnqueueErr, errInterfaceRejected) {
		t.Fatalf("backoff health enqueue error = %v, want errInterfaceRejected", healthEnqueueErr)
	}

	assertZeroForwardingImpact(t, healthEnqueueErr)

	healthDoneErr := waitForWorkerReconcile(
		t,
		f.mod,
		f.logger,
		f.requests,
		"backoff health OpenFlow update",
	)
	if !errors.Is(healthDoneErr, errInterfaceRejected) {
		t.Fatalf("backoff health confirm error = %v, want errInterfaceRejected", healthDoneErr)
	}

	assertZeroForwardingImpact(t, healthDoneErr)

	afterHealth := f.harness.snapshotStats()
	f.harness.mu.Lock()
	installedHealth := f.harness.lastHealth["wan-a"].Verdict
	installedPortMTU := *f.harness.lastInstallCfg.Ports[0].MTU
	f.harness.mu.Unlock()
	if afterHealth.reconciles != afterRollback.reconciles ||
		afterHealth.installs != afterRollback.installs+1 ||
		installedHealth != wanstate.HealthUnhealthy ||
		installedPortMTU != 1600 {
		t.Fatalf(
			"after backoff health update: reconciles=%d installs=%d health=%q portMTU=%d",
			afterHealth.reconciles,
			afterHealth.installs,
			installedHealth,
			installedPortMTU,
		)
	}

	// DHCPv4 lease updates during backoff also bind and install OpenFlow rules without port edits.
	setTestDHCPv4Lease(f.store, "wan-a", "198.51.100.44")
	leaseEnqueueErr := f.mod.Reconcile(t.Context(), f.logger)
	if !errors.Is(leaseEnqueueErr, errInterfaceRejected) {
		t.Fatalf("backoff lease enqueue error = %v, want errInterfaceRejected", leaseEnqueueErr)
	}

	leaseDoneErr := waitForWorkerReconcile(
		t,
		f.mod,
		f.logger,
		f.requests,
		"backoff lease OpenFlow update",
	)
	if !errors.Is(leaseDoneErr, errInterfaceRejected) {
		t.Fatalf("backoff lease confirm error = %v, want errInterfaceRejected", leaseDoneErr)
	}

	afterLease := f.harness.snapshotStats()
	f.harness.mu.Lock()
	boundDst := f.harness.lastInstallCfg.OpenFlow.Flows[0].Match[1].Value
	f.harness.mu.Unlock()
	if afterLease.reconciles != afterRollback.reconciles ||
		afterLease.installs != afterHealth.installs+1 ||
		boundDst != "198.51.100.44" {
		t.Fatalf(
			"after backoff lease update: reconciles=%d installs=%d nw_dst=%q",
			afterLease.reconciles,
			afterLease.installs,
			boundDst,
		)
	}

	// SIGHUP clears rolledBack immediately so the next pass retries port reconciliation.
	if err := f.mod.Reconfigure(t.Context(), otherModuleConfig{}); !errors.Is(
		err,
		controller.ErrReloadSettings,
	) {
		t.Fatalf("Reconfigure(otherModuleConfig) = %v, want ErrReloadSettings", err)
	}

	if err := f.mod.Reconfigure(t.Context(), f.loader); err != nil {
		t.Fatalf("Reconfigure(loader) = %v, want nil", err)
	}

	f.harness.mu.Lock()
	f.harness.onReconcile = nil
	f.harness.mu.Unlock()
	f.harness.setErrors(nil, nil, nil)

	if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
		t.Fatalf("post-SIGHUP reconcile enqueue error = %v, want nil", err)
	}

	if err := waitForWorkerReconcile(
		t,
		f.mod,
		f.logger,
		f.requests,
		"post-SIGHUP apply",
	); err != nil {
		t.Fatalf("post-SIGHUP reconcile confirm error = %v, want nil", err)
	}

	afterSIGHUP := f.harness.snapshotStats()
	if afterSIGHUP.reconciles != afterRollback.reconciles+1 ||
		*afterSIGHUP.ports[0].MTU != 1500 {
		t.Fatalf(
			"after SIGHUP retry: reconciles=%d liveMTU=%d, want %d/1500",
			afterSIGHUP.reconciles,
			*afterSIGHUP.ports[0].MTU,
			afterRollback.reconciles+1,
		)
	}

	f.mod.EvaluateAlerts(t.Context(), f.logger, f.clk.Now())
	if f.recorder.Active("ovs_reconcile", f.bridgeName()) {
		t.Fatal("ovs_reconcile alert remained active after SIGHUP retry succeeded")
	}
}

func TestPortRollbackExponentialBackoffHonorsPortRetryMaxMillis(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			f := newWorkerModuleFixture(t)
			f.mod.clock = clock.Real{}
			defer func() { _ = f.mod.Shutdown(context.Background(), f.logger) }()

			initialReconciles := f.harness.snapshotStats().reconciles

			rejectedErr := fmt.Errorf(
				"interface %q: %w: unsupported MTU",
				"p0",
				errInterfaceRejected,
			)
			f.harness.setErrors(rejectedErr, nil, nil)
			f.setPortMTU(1500)

			if err := f.mod.Reconcile(t.Context(), f.logger); err != nil {
				t.Fatalf("attempt 1 enqueue error = %v, want nil", err)
			}

			err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "backoff attempt 1")
			if !errors.Is(err, errInterfaceRejected) {
				t.Fatalf("attempt 1 error = %v, want errInterfaceRejected", err)
			}

			wantSchedule := []time.Duration{
				10 * time.Second,
				20 * time.Second,
				35 * time.Second,
				35 * time.Second,
			}
			var gotWaits []time.Duration

			for index, stepWait := range wantSchedule[:3] {
				f.mod.Lock()
				gotWait := f.mod.rolledBackWait
				f.mod.Unlock()
				gotWaits = append(gotWaits, gotWait)
				if !slices.Equal(gotWaits, wantSchedule[:index+1]) {
					t.Fatalf(
						"retry waits after attempt %d = %v, want %v",
						index+1,
						gotWaits,
						wantSchedule[:index+1],
					)
				}

				// Reconciling 1s before the backoff deadline keeps the port edit suppressed.
				time.Sleep(stepWait - time.Second)
				synctest.Wait()
				reconcilesBefore := f.harness.snapshotStats().reconciles
				suppressedErr := f.mod.Reconcile(t.Context(), f.logger)
				if !errors.Is(suppressedErr, errInterfaceRejected) {
					t.Fatalf(
						"suppressed reconcile error = %v, want errInterfaceRejected",
						suppressedErr,
					)
				}

				if got := f.harness.snapshotStats().reconciles; got != reconcilesBefore {
					t.Fatalf("port reconcile ran early during %v backoff window", stepWait)
				}

				// Reaching the deadline fires the time.AfterFunc retry timer automatically.
				time.Sleep(time.Second)
				synctest.Wait()
				waitForRequestReason(
					t,
					f.requests,
					"retry rolled-back OVS port change",
					"backoff timer wakeup",
				)

				enqueueErr := f.mod.Reconcile(t.Context(), f.logger)
				if !errors.Is(enqueueErr, errInterfaceRejected) {
					t.Fatalf(
						"retry %d enqueue error = %v, want errInterfaceRejected",
						index+2,
						enqueueErr,
					)
				}

				attemptErr := waitForWorkerReconcile(
					t,
					f.mod,
					f.logger,
					f.requests,
					"backoff retry attempt",
				)
				if !errors.Is(attemptErr, errInterfaceRejected) {
					t.Fatalf("retry %d error = %v, want errInterfaceRejected", index+2, attemptErr)
				}
			}

			f.mod.Lock()
			gotWaits = append(gotWaits, f.mod.rolledBackWait)
			f.mod.Unlock()
			if !slices.Equal(gotWaits, wantSchedule) {
				t.Fatalf("recorded backoff schedule = %v, want %v", gotWaits, wantSchedule)
			}

			if got := f.harness.snapshotStats().reconciles; got != initialReconciles+4 {
				t.Fatalf("reconcile attempts = %d, want %d", got, initialReconciles+4)
			}

			// Once the capped 35s backoff expires and OVS accepts the edit, port reconciliation succeeds.
			f.harness.setErrors(nil, nil, nil)
			time.Sleep(35 * time.Second)
			synctest.Wait()
			waitForRequestReason(
				t,
				f.requests,
				"retry rolled-back OVS port change",
				"final backoff wakeup",
			)

			_ = f.mod.Reconcile(t.Context(), f.logger)
			if err := waitForWorkerReconcile(
				t,
				f.mod,
				f.logger,
				f.requests,
				"final backoff recovery",
			); err != nil {
				t.Fatalf("recovery error = %v, want nil", err)
			}

			if gotMTU := *f.harness.snapshotStats().ports[0].MTU; gotMTU != 1500 {
				t.Fatalf("recovered live MTU = %d, want 1500", gotMTU)
			}
		},
	)
}

func TestPendingSnapshotPersistsAcrossTimeoutsUntilRollback(t *testing.T) {
	f := newWorkerModuleFixture(t)

	f.mu.Lock()
	f.current.Ports = []ovsconfig.Port{
		{Name: "p0", Type: "internal", MTU: new(1500)},
		{Name: "p1", Type: "internal", MTU: new(1500)},
	}
	f.mu.Unlock()

	f.harness.setErrors(nil, context.DeadlineExceeded, nil)

	for attempt := range 2 {
		_ = f.mod.Reconcile(t.Context(), f.logger)
		err := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "timed-out port edit")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timeout attempt %d error = %v, want DeadlineExceeded", attempt+1, err)
		}
	}

	midStats := f.harness.snapshotStats()
	if midStats.restores != 0 || len(midStats.ports) != 2 || *midStats.ports[0].MTU != 1500 {
		t.Fatalf("after timeouts: restores=%d ports=%+v", midStats.restores, midStats.ports)
	}

	// Third attempt hits an explicit OpenFlow rejection and restores the original single-port state.
	f.harness.setErrors(nil, &openFlowRejectionError{xid: 19, kind: 2, code: 6}, nil)
	_ = f.mod.Reconcile(t.Context(), f.logger)
	rejErr := waitForWorkerReconcile(t, f.mod, f.logger, f.requests, "post-timeout rejection")
	if !errors.Is(rejErr, errOpenFlowRejected) {
		t.Fatalf("post-timeout rejection error = %v, want errOpenFlowRejected", rejErr)
	}

	assertZeroForwardingImpact(t, rejErr)

	restored := f.harness.snapshotStats()
	if restored.restores != 1 || len(restored.ports) != 1 ||
		restored.ports[0].Name != "p0" || *restored.ports[0].MTU != 1600 {
		t.Fatalf(
			"restored state after timeouts: restores=%d ports=%+v, want 1/[p0@1600]",
			restored.restores,
			restored.ports,
		)
	}

	if saved := f.mod.loadPendingSnapshot(f.bridgeName()); saved != nil {
		t.Fatalf("pendingSnapshot remained set after rollback: %+v", saved)
	}
}

func TestRetainUnmodifiedDynamicRequestsKeepsNilOFPortRequest(t *testing.T) {
	t.Parallel()

	snapshot := &portSnapshot{
		bridge: bridgeRow{Name: "br0"},
		ports: []ovsconfig.Port{
			{Name: "br0", Type: "internal", OFPortRequest: nil},
			{Name: "p-dyn", Type: "internal", OFPortRequest: new(4), MTU: new(1600)},
			{Name: "p-pinned", Type: "internal", OFPortRequest: new(7), MTU: new(1600)},
			{Name: "p-edited", Type: "internal", OFPortRequest: new(5), MTU: new(1600)},
		},
		origOFPortRequest: map[string]*int{
			"br0":      nil,
			"p-dyn":    nil,
			"p-pinned": new(7),
			"p-edited": nil,
		},
		createdBridge: false,
		changed:       true,
	}

	current := map[string]portRow{
		"br0":      {Name: "br0"},
		"p-dyn":    {Name: "p-dyn"},
		"p-pinned": {Name: "p-pinned"},
		"p-edited": {Name: "p-edited"},
		"p-new":    {Name: "p-new"},
	}
	byName := map[string]*interfaceRow{
		"br0": {
			Name: "br0",
			Type: "internal",
		},
		"p-dyn": {
			Name:          "p-dyn",
			Type:          "internal",
			OpenFlow:      new(4),
			OFPortRequest: nil,
			MTURequest:    new(1600),
			MTU:           new(1600),
		},
		"p-pinned": {
			Name:          "p-pinned",
			Type:          "internal",
			OpenFlow:      new(7),
			OFPortRequest: new(7),
			MTURequest:    new(1600),
			MTU:           new(1600),
		},
		"p-edited": {
			Name:          "p-edited",
			Type:          "internal",
			OpenFlow:      new(5),
			OFPortRequest: nil,
			MTURequest:    new(1500),
			MTU:           new(1500),
		},
	}

	rollbackPorts := cloneOVSPorts(snapshot.ports)
	snapshot.retainUnmodifiedDynamicRequests(current, byName, rollbackPorts)

	if rollbackPorts[1].OFPortRequest != nil {
		t.Fatalf(
			"unmodified dynamic port OFPortRequest = %v, want nil",
			*rollbackPorts[1].OFPortRequest,
		)
	}

	if rollbackPorts[2].OFPortRequest == nil || *rollbackPorts[2].OFPortRequest != 7 {
		t.Fatalf("pinned port OFPortRequest = %v, want 7", rollbackPorts[2].OFPortRequest)
	}

	if rollbackPorts[3].OFPortRequest == nil || *rollbackPorts[3].OFPortRequest != 5 {
		t.Fatalf(
			"modified dynamic port OFPortRequest = %v, want live port 5",
			rollbackPorts[3].OFPortRequest,
		)
	}

	owned := snapshotOwnedPorts("br0", snapshot)
	if len(owned) != 3 || owned[0].OFPortRequest != nil ||
		owned[1].OFPortRequest == nil || *owned[1].OFPortRequest != 7 ||
		owned[2].OFPortRequest != nil {
		t.Fatalf("snapshotOwnedPorts = %+v, want [nil, 7, nil]", owned)
	}
}

func TestFastSwitchRestartRecoveryDistinguishesMonitorStateAndReapplies(t *testing.T) {
	monA := new(switchMonitor)
	monB := new(switchMonitor)
	baseReq := reconcileRequest{
		settings:         ovsconfig.Config{Bridge: "br-fast"},
		hasMonitor:       true,
		monitor:          monA,
		monitorGen:       3,
		monitorConnected: true,
		monitorLost:      false,
	}

	diffMonitor := baseReq
	diffMonitor.monitor = monB
	if baseReq.matches(diffMonitor) {
		t.Fatal("reconcileRequest.matches ignored distinct switchMonitor pointer")
	}

	diffConnected := baseReq
	diffConnected.monitorConnected = false
	if baseReq.matches(diffConnected) {
		t.Fatal("reconcileRequest.matches ignored monitorConnected change")
	}

	diffLost := baseReq
	diffLost.monitorLost = true
	if baseReq.matches(diffLost) {
		t.Fatal("reconcileRequest.matches ignored monitorLost change")
	}

	current := ovsconfig.Config{
		Socket:             "/run/openvswitch/db.sock",
		TimeoutMillis:      5000,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 35000,
		Bridge:             "br-fast",
		DatapathType:       "netdev",
		Ports:              []ovsconfig.Port{{Name: "p0", Type: "internal", MTU: new(1600)}},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 2500,
			ReconnectMaxMillis:  1000,
			Socket:              "/run/openvswitch/br-fast.mgmt",
		},
	}

	mod, err := newModule(
		Loader(func() (ovsconfig.Config, error) {
			return cloneOVSConfig(current), nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	dropFirst := make(chan struct{})
	reconnected := make(chan struct{}, 1)
	immediateTick := make(chan time.Time, 1)
	immediateTick <- time.Unix(1_700_000_001, 0)

	var attemptMu sync.Mutex
	attempt := 0
	mod.after = func(time.Duration) <-chan time.Time { return immediateTick }
	mod.listen = func(
		_ monitorTarget,
		ctx context.Context,
		connected func(*tableWatch),
		_ func(string),
	) error {
		attemptMu.Lock()
		attempt++
		currentAttempt := attempt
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

		select {
		case reconnected <- struct{}{}:
		default:
		}

		<-ctx.Done()

		return ctx.Err()
	}

	harness := new(simulatedOVSHarness)
	mod.setup = harness.setup

	requests := make(chan string, 32)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, wanstate.New(), 10*time.Second)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	_ = mod.Reconcile(t.Context(), logger)
	convergeOpenFlow(t, mod, harness, logger, requests, 1, 0, "initial fast-restart setup")
	installsBefore := harness.snapshotStats().installs

	// Simulate an instant switch restart that finishes reconnecting before Reconcile runs.
	close(dropFirst)
	receiveChannel(t, reconnected, "instant monitor reconnect")

	// Drain pending monitor notifications and drive Reconcile until OpenFlow reinstalls.
	recovered := false

	for range 12 {
		recErr := mod.Reconcile(t.Context(), logger)
		_, ready := mod.OpenFlowApplied()
		if recErr == nil && ready && mod.workerIdle() &&
			harness.snapshotStats().installs > installsBefore {
			recovered = true

			break
		}

		receiveChannel(t, requests, "fast switch restart recovery progress")
	}

	if !recovered {
		t.Fatalf(
			"fast switch restart did not reinstall OpenFlow rules: installsBefore=%d installsNow=%d",
			installsBefore,
			harness.snapshotStats().installs,
		)
	}
}

func TestSetupCancelsStartupContextBeforeOpenFlowInstall(t *testing.T) {
	t.Parallel()

	readyBridge := &interfaceRow{Name: "br-mwan", Type: "internal", OpenFlow: new(1)}
	readyPort := &interfaceRow{
		Name:       "p0",
		Type:       "internal",
		OpenFlow:   new(2),
		MTURequest: new(1600),
		MTU:        new(1600),
	}
	db := newBridgeStatusDatabase(bridgeStatus{
		revision:   1,
		interfaces: []*interfaceRow{readyBridge, readyPort},
	})

	cfg := testBridgeConfig(ovsconfig.Port{
		Name: "p0",
		Type: "internal",
		MTU:  new(1600),
	})
	cfg.TimeoutMillis = 200
	cfg.OpenFlow = &ovsconfig.OpenFlowConfig{
		UpdateTimeoutMillis: 4500,
		ReconnectMaxMillis:  1000,
		Socket:              "/run/openvswitch/br-mwan.mgmt",
	}

	var slowAlerts atomic.Int32
	alert := slowAlert{
		onSlow: func() { slowAlerts.Add(1) },
	}

	timeout := time.Duration(cfg.TimeoutMillis) * time.Millisecond
	setupCtx, cancelSetup := startStartupTimeout(t.Context(), timeout)
	defer cancelSetup()

	notifySlow := alert.once()
	stopSlowWatch := context.AfterFunc(
		setupCtx,
		func() {
			if errors.Is(context.Cause(setupCtx), context.DeadlineExceeded) && notifySlow != nil {
				notifySlow()
			}
		},
	)
	finishSetup := func() {
		if !stopSlowWatch() &&
			errors.Is(context.Cause(setupCtx), context.DeadlineExceeded) &&
			notifySlow != nil {
			notifySlow()
		}

		cancelSetup()
	}
	defer finishSetup()

	installEntered := make(chan struct{}, 1)
	releaseInstall := make(chan struct{})
	var releaseOnce sync.Once
	unlockInstall := func() { releaseOnce.Do(func() { close(releaseInstall) }) }
	t.Cleanup(unlockInstall)

	var setupErrAtInstall error
	var remainingUpdateBudget time.Duration
	install := func(
		updateCtx context.Context,
		_ databaseClient,
		_ ovsconfig.Config,
		_ map[string]wanstate.MemberHealth,
		_ bool,
	) error {
		setupErrAtInstall = setupCtx.Err()
		deadline, hasDeadline := updateCtx.Deadline()
		if !hasDeadline {
			return errors.New("install context missing OpenFlow update deadline")
		}

		remainingUpdateBudget = time.Until(deadline)
		if err := sendChannelErr(installEntered, struct{}{}, "install entered"); err != nil {
			return err
		}

		if _, err := receiveChannelErr(releaseInstall, "release install"); err != nil {
			return err
		}

		return updateCtx.Err()
	}

	sharedAlert := slowAlert{onSlow: notifySlow}
	driver := buildSetupDriver(
		t.Context(),
		setupCtx,
		databaseClient{Client: db},
		cfg,
		nil,
		false,
		timeout,
		install,
		notifySlow,
		sharedAlert,
		finishSetup,
	)

	done := make(chan error, 1)
	go func() {
		done <- runSetupSteps(t.Context(), cfg.Bridge, true, driver)
	}()

	receiveChannel(t, installEntered, "OpenFlow install entered after port reconcile")

	if !errors.Is(setupErrAtInstall, context.Canceled) {
		t.Fatalf("setupCtx.Err() during install = %v, want context.Canceled", setupErrAtInstall)
	}

	if remainingUpdateBudget <= time.Second {
		t.Fatalf(
			"OpenFlow install remaining budget = %v, want > 1s from 4500ms UpdateTimeoutMillis",
			remainingUpdateBudget,
		)
	}

	// Waiting past the startup timeout during OpenFlow install must not raise ovs_slow or close db.
	time.Sleep(timeout + 50*time.Millisecond)
	unlockInstall()

	if err := receiveChannel(t, done, "runSetupSteps completion"); err != nil {
		t.Fatalf("runSetupSteps returned %v, want nil", err)
	}

	if slowAlerts.Load() != 0 {
		t.Fatalf("slow alerts after startup tick during install = %d, want 0", slowAlerts.Load())
	}

	if db.closeCount() != 0 {
		t.Fatalf("OVSDB client closed %d times during install, want 0", db.closeCount())
	}
}

func TestGroupChangesPlan(t *testing.T) {
	current := make(map[uint32]installedGroup)

	for _, id := range []uint32{2, 3, 9, 4} {
		desc := openflow15.NewGroupDesc()
		desc.GroupId = groupNamespace | id
		desc.Type = openflow15.GT_ALL
		data, err := desc.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}

		key, err := groupDescriptionKey(data, nil)
		if err != nil {
			t.Fatal(err)
		}

		current[desc.GroupId] = installedGroup{key: key}
	}

	create := openflow15.NewGroupMod()
	create.GroupId = groupNamespace | 1
	create.Type = openflow15.GT_ALL
	modify := openflow15.NewGroupMod()
	modify.GroupId = groupNamespace | 2
	modify.Type = openflow15.GT_SELECT
	retain := openflow15.NewGroupMod()
	retain.GroupId = groupNamespace | 3
	retain.Type = openflow15.GT_ALL
	desired := []*openflow15.GroupMod{create, modify, retain}

	for _, group := range desired {
		group.Command = openflow15.OFPGC_DELETE
	}

	changed, err := groupChanges(current, desired)
	if err != nil {
		t.Fatal(err)
	}

	type change struct {
		id      uint32
		command uint16
	}

	var actual []change

	for _, group := range changed {
		actual = append(actual, change{group.GroupId, group.Command})
	}

	want := []change{
		{groupNamespace | 1, openflow15.OFPGC_ADD},
		{groupNamespace | 2, openflow15.OFPGC_MODIFY},
		{groupNamespace | 4, openflow15.OFPGC_DELETE},
		{groupNamespace | 9, openflow15.OFPGC_DELETE},
	}
	if !slices.Equal(actual, want) {
		t.Fatalf("group changes = %+v, want %+v", actual, want)
	}

	for _, group := range desired {
		if group.Command != openflow15.OFPGC_DELETE {
			t.Errorf("groupChanges modified the desired command for group %d", group.GroupId)
		}
	}
}

func TestDelegatedMappingUsesCurrentAssignment(t *testing.T) {
	const connection = "isp-b"
	internal := netip.MustParsePrefix("fd01:203:405::/56")
	expected := netip.MustParsePrefix("2001:db8:1234::/60")
	cfg := ovsconfig.OpenFlowConfig{
		Mappings: map[string]config.NPTv6Translation{
			connection: {
				InternalPrefix: internal,
				ExternalSource: config.PrefixDelegated,
				ExpectedPrefix: expected,
			},
		},
	}
	if !hasLeaseValues(&cfg) {
		t.Fatal("reconciliation would skip the WAN lease snapshot")
	}

	now := time.Unix(100, 0)
	expires := now.Add(time.Hour)
	var state wanstate.ConnectionState
	assignment := interfaceintent.Assignment{
		Kind:       interfaceintent.AssignmentDHCPv6IAPD,
		Value:      netip.MustParsePrefix("2001:db8:4567::/48"),
		Valid:      true,
		ValidUntil: &expires,
	}
	state.IPv6.Assignments = []interfaceintent.Assignment{assignment}
	values := leaseValues{
		connections: map[string]wanstate.ConnectionState{connection: state},
		now:         now,
	}
	check := func(want netip.Prefix) {
		t.Helper()
		resolved, err := values.openFlow(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}

		got, found := resolved.Mappings[connection]
		if !found || got.InternalPrefix != internal || got.ExternalPrefix != want {
			t.Fatalf("resolved mapping = %+v, want %s to %s", got, internal, want)
		}

		if cfg.Mappings[connection].ExternalPrefix.IsValid() {
			t.Fatal("lease resolution modified the configured mapping")
		}
	}
	check(netip.MustParsePrefix("2001:db8:4567::/60"))
	values.now = expires
	check(netip.Prefix{})
	values.now = now
	state.IPv6.Assignments[0].Value = netip.MustParsePrefix("2001:db8:9876::/64")
	check(netip.Prefix{})
}
