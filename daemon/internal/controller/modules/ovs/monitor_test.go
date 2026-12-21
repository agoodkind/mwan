package ovs

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

type reconcileHookClock struct {
	mu     sync.Mutex
	now    time.Time
	once   sync.Once
	armed  bool
	onOnce func()
}

func (c *reconcileHookClock) arm(hook func()) {
	c.mu.Lock()
	c.onOnce = hook
	c.armed = true
	c.mu.Unlock()
}

func (c *reconcileHookClock) Now() time.Time {
	c.mu.Lock()
	now := c.now
	armed := c.armed
	hook := c.onOnce
	c.mu.Unlock()

	if armed {
		fire := false
		c.once.Do(func() { fire = true })
		if fire && hook != nil {
			hook()
		}
	}

	return now
}

func TestReconcileLoadedObservesWorkerCompletionBeforeLock(t *testing.T) {
	t.Parallel()

	settings := ovsconfig.Config{
		Socket:             "",
		TimeoutMillis:      0,
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		Bridge:             "br-mwan",
		DatapathType:       "",
		Offload:            "",
		Ports:              nil,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			UpdateTimeoutMillis: 400,
			ReconnectMaxMillis:  1000,
			Mappings:            nil,
			Socket:              "first",
			Flows:               nil,
			Groups:              nil,
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		return cloneOVSConfig(settings), nil
	})
	instance, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.DiscardHandler)
	store := wanstate.New()
	healthy := map[string]wanstate.MemberHealth{
		"wan": {
			Verdict:             wanstate.HealthHealthy,
			ConsecutiveFailures: 0,
			LastTransition:      time.Time{},
			V4:                  wanstate.ProbePass,
			V6:                  wanstate.ProbePass,
			V4Verdict:           wanstate.HealthHealthy,
			V6Verdict:           wanstate.HealthHealthy,
		},
	}
	store.SetHealth(healthy)

	requests := make(chan string, 16)
	clock := &reconcileHookClock{
		mu:     sync.Mutex{},
		now:    time.Date(2026, time.December, 19, 12, 0, 0, 0, time.UTC),
		once:   sync.Once{},
		armed:  false,
		onOnce: nil,
	}
	instance.clock = clock

	permit := make(chan bool, 1)
	instance.listen = func(
		_ monitorTarget,
		ctx context.Context,
		connected func(*tableWatch),
		_ func(string),
	) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case allowed := <-permit:
			if !allowed {
				return errors.New("listener unavailable")
			}
		}

		connected(nil)
		<-ctx.Done()

		return ctx.Err()
	}

	var gateActive atomic.Bool
	var setupCalls atomic.Int32
	setupEntered := make(chan struct{})
	releaseSetup := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() { close(releaseSetup) })
	}

	instance.setup = func(
		context.Context,
		ovsconfig.Config,
		map[string]wanstate.MemberHealth,
		bool,
		slowAlert,
	) error {
		if !gateActive.Load() {
			return nil
		}

		if setupCalls.Add(1) == 1 {
			close(setupEntered)
			<-releaseSetup
		}

		return nil
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		release()
		cancel()
		_ = instance.Shutdown(context.Background(), logger)
	})

	env := testOVSEnv(logger, store, time.Minute)
	env.RequestReconcile = func(reason string) { requests <- reason }
	if err := instance.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	waitWorkerCompletion := func() {
		t.Helper()

		for {
			reason := <-requests
			if isWorkerCompletionReason(reason) {
				return
			}
		}
	}

	if err := instance.Reconcile(ctx, logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	waitWorkerCompletion()
	permit <- true
	waitForRequestReason(t, requests, "OpenFlow monitor connected", "monitor connect")

	gateActive.Store(true)
	if err := instance.Reconcile(ctx, logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("post-connect enqueue = %v, want errApplyPending", err)
	}

	<-setupEntered

	onFirstClockRead := func() {
		release()
		waitWorkerCompletion()
	}
	clock.arm(onFirstClockRead)

	if err := instance.Reconcile(ctx, logger); err != nil {
		t.Fatalf("concurrent completion reconcile = %v, want nil", err)
	}

	if _, ready := instance.OpenFlowApplied(); !ready {
		t.Fatal("OpenFlowApplied() ready = false, want true")
	}

	if !instance.workerIdle() {
		t.Fatal("worker is not idle; duplicate pass was enqueued")
	}

	if got := setupCalls.Load(); got != 1 {
		t.Fatalf("setup calls = %d, want 1", got)
	}
}

func TestTableWatchRejectsPausedStream(t *testing.T) {
	ctx := t.Context()
	done := make(chan struct{})
	conn := scriptedOpenFlow(
		t,
		func(peer net.Conn) error {
			defer close(done)
			_, _, err := readOpenFlow(ctx, peer)

			return err
		},
	)
	watch := &tableWatch{conn: conn, done: done}
	watch.seed(0, [256]byte{6: 1})
	header := openflow15.NewOfp15Header()
	header.Type = openflow15.Type_MultiPartReply
	msg := make([]byte, multipartHeaderLength+8)
	binary.BigEndian.PutUint16(msg[flowHeaderLength:], openflow15.MultipartType_FlowMonitor)
	binary.BigEndian.PutUint16(msg[multipartHeaderLength:], 8)
	binary.BigEndian.PutUint16(msg[multipartHeaderLength+flowUpdateEvent:], openflow15.FME_PAUSED)
	if err := watch.observe(header, msg); !errors.Is(err, errFlowDescription) {
		t.Fatalf("pause returned %v", err)
	}

	if state, err := watch.checkpoint(ctx); !errors.Is(err, errMonitorDisconnected) ||
		state.verified {
		t.Fatalf("disconnected checkpoint returned %+v, %v", state, err)
	}
}

func TestTableWatchForeignFlowRemovals(t *testing.T) {
	makeRecord := func(event uint16, reason byte, cookie uint64) []byte {
		record := make([]byte, flowUpdateLength)
		binary.BigEndian.PutUint16(record[0:], flowUpdateLength)
		binary.BigEndian.PutUint16(record[flowUpdateEvent:], event)
		record[flowUpdateTable] = 2
		record[flowUpdateReason] = reason
		binary.BigEndian.PutUint64(record[flowUpdateCookie:], cookie)

		return record
	}

	for _, reason := range []byte{
		flowRemovedIdleTimeout,
		flowRemovedHardTimeout,
		flowRemovedEviction,
	} {
		watch := &tableWatch{}
		watch.seed(0, [256]byte{2: 1})
		if err := watch.change(makeRecord(openflow15.FME_REMOVED, reason, 0x7b)); err != nil {
			t.Fatalf("reason %d returned %v", reason, err)
		}

		if !watch.state.verified || watch.state.generation != 0 || watch.state.tables[2] != 1 {
			t.Fatalf("reason %d invalidated watch: %+v", reason, watch.state)
		}
	}

	const (
		flowRemovedDelete      = 2
		flowRemovedGroupDelete = 3
		flowRemovedMeterDelete = 4
	)

	for _, reason := range []byte{
		flowRemovedDelete,
		flowRemovedGroupDelete,
		flowRemovedMeterDelete,
	} {
		watch := &tableWatch{}
		watch.seed(0, [256]byte{2: 1})
		if err := watch.change(makeRecord(openflow15.FME_REMOVED, reason, 0x7b)); err != nil {
			t.Fatalf("delete reason %d returned %v", reason, err)
		}

		if watch.state.verified || watch.state.generation != 1 {
			t.Fatalf("delete reason %d did not invalidate watch: %+v", reason, watch.state)
		}
	}

	watch := &tableWatch{}
	watch.seed(0, [256]byte{2: 1})
	if err := watch.change(makeRecord(openflow15.FME_ABBREV, 0, 0x7b)); !errors.Is(
		err,
		errFlowDescription,
	) {
		t.Fatalf("abbreviated event returned %v, want %v", err, errFlowDescription)
	}
}

func TestTableWatchRequestsReconcileOnForeignChanges(t *testing.T) {
	makeAddedRecord := func(table byte, cookie uint64) []byte {
		record := make([]byte, flowUpdateLength+8)
		binary.BigEndian.PutUint16(record[0:], uint16(len(record)))
		binary.BigEndian.PutUint16(record[flowUpdateEvent:], openflow15.FME_ADDED)
		record[flowUpdateTable] = table
		binary.BigEndian.PutUint64(record[flowUpdateCookie:], cookie)
		// Empty OXM match: type=OFPMT_OXM (1), length=4, padded to 8 bytes.
		binary.BigEndian.PutUint16(record[flowUpdateLength:], 1)
		binary.BigEndian.PutUint16(record[flowUpdateLength+2:], 4)

		return record
	}

	makeRemovalRecord := func(event uint16, reason byte, table byte, cookie uint64) []byte {
		record := make([]byte, flowUpdateLength)
		binary.BigEndian.PutUint16(record[0:], flowUpdateLength)
		binary.BigEndian.PutUint16(record[flowUpdateEvent:], event)
		record[flowUpdateTable] = table
		record[flowUpdateReason] = reason
		binary.BigEndian.PutUint64(record[flowUpdateCookie:], cookie)

		return record
	}

	var reasons []string
	watch := &tableWatch{
		request: func(reason string) {
			reasons = append(reasons, reason)
		},
	}

	if err := watch.change(makeAddedRecord(9, 0x7b)); err != nil {
		t.Fatalf("first foreign add returned %v", err)
	}

	if len(reasons) != 1 {
		t.Fatalf("first foreign add requests = %d, want 1", len(reasons))
	}

	if err := watch.change(makeAddedRecord(9, 0x7c)); err != nil {
		t.Fatalf("second foreign add in same table returned %v", err)
	}

	if len(reasons) != 1 {
		t.Fatalf("second foreign add in same table requests = %d, want 1", len(reasons))
	}

	if err := watch.change(
		makeRemovalRecord(openflow15.FME_REMOVED, flowRemovedHardTimeout, 9, 0x7b),
	); err != nil {
		t.Fatalf("timeout removal returned %v", err)
	}

	if len(reasons) != 1 {
		t.Fatalf("timeout removal requests = %d, want 1", len(reasons))
	}

	if err := watch.change(makeRemovalRecord(openflow15.FME_MODIFIED, 0, 9, 0x7b)); err != nil {
		t.Fatalf("foreign modify returned %v", err)
	}

	if len(reasons) != 2 {
		t.Fatalf("foreign modify requests = %d, want 2", len(reasons))
	}
}

func TestReadTranslationFlowsMergesUnverifiedWatchTables(t *testing.T) {
	ctx := t.Context()
	watchDone := make(chan struct{})
	peerDone := make(chan struct{})
	watchConn := scriptedOpenFlow(
		t,
		func(peer net.Conn) error {
			for range 2 {
				header, _, err := readOpenFlow(ctx, peer)
				if err != nil {
					return err
				}

				reply := openflow15.NewBarrierReply()
				reply.Xid = header.Xid
				if err := sendOpenFlow(ctx, peer, reply); err != nil {
					return err
				}
			}

			<-peerDone

			return nil
		},
	)
	t.Cleanup(func() { close(peerDone) })
	watch := &tableWatch{
		conn: watchConn,
		done: watchDone,
		state: occupancy{
			tables:     [256]byte{7: 1},
			generation: 1,
			verified:   false,
		},
	}
	go func() {
		defer close(watchDone)

		for {
			header, frame, err := readOpenFlow(ctx, watchConn)
			if err != nil {
				return
			}

			if err := watch.observe(header, frame); err != nil {
				return
			}
		}
	}()

	readConn := scriptedOpenFlow(
		t,
		func(peer net.Conn) error {
			header, _, err := readOpenFlow(ctx, peer)
			if err != nil {
				return err
			}

			reply := make([]byte, multipartHeaderLength)
			reply[0] = openflow15.VERSION
			reply[1] = openflow15.Type_MultiPartReply
			binary.BigEndian.PutUint16(reply[2:], uint16(len(reply)))
			binary.BigEndian.PutUint32(reply[4:], header.Xid)
			binary.BigEndian.PutUint16(
				reply[flowHeaderLength:],
				openflow15.MultipartType_FlowMonitor,
			)

			return writeOpenFlow(ctx, peer, reply)
		},
	)

	installed := &installedEntries{watch: watch}
	if err := installed.readTranslationFlows(ctx, readConn, nil); err != nil {
		t.Fatalf("readTranslationFlows returned %v", err)
	}

	if installed.references[7] != 1 {
		t.Fatalf("installed.references[7] = %d, want 1", installed.references[7])
	}
}

func TestSwitchMonitorApplyAndReplacement(t *testing.T) {
	synctest.Test(t, checkSwitchMonitor)
}

func checkSwitchMonitor(t *testing.T) {
	var stateMu sync.Mutex
	settings := ovsconfig.Config{
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Socket:              "first",
			UpdateTimeoutMillis: 400,
			ReconnectMaxMillis:  1000,
		},
	}

	loader := Loader(func() (ovsconfig.Config, error) {
		stateMu.Lock()
		defer stateMu.Unlock()

		return cloneOVSConfig(settings), nil
	})
	instance, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.DiscardHandler)
	store := wanstate.New()
	store.SetHealth(map[string]wanstate.MemberHealth{"wan": {Verdict: wanstate.HealthHealthy}})
	requests := make(chan string, 16)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		_ = instance.Shutdown(context.Background(), log)
	})
	env := &controller.Env{
		LiveState:         store,
		Log:               log,
		RequestReconcile:  func(reason string) { requests <- reason },
		ReconcileInterval: time.Minute,
	}
	if err := instance.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	retry := make(chan time.Time, 1)
	scheduled := make(chan time.Duration, 4)
	instance.after = func(delay time.Duration) <-chan time.Time {
		scheduled <- delay

		return retry
	}

	attempts := make(chan string, 4)
	permit := make(chan bool, 4)
	loss := make(chan struct{}, 1)
	stopped := make(chan string, 4)
	instance.listen = func(
		target monitorTarget,
		ctx context.Context,
		connected func(*tableWatch),
		_ func(string),
	) error {
		attempts <- target.socket

		select {
		case <-ctx.Done():
			return ctx.Err()
		case available := <-permit:
			if !available {
				return errors.New("listener unavailable")
			}
		}

		connected(nil)
		defer func() { stopped <- target.socket }()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-loss:
			return errors.New("switch stopped")
		}
	}

	var setupErr error
	during := func() {}
	instance.setup = func(
		context.Context,
		ovsconfig.Config,
		map[string]wanstate.MemberHealth,
		bool,
		slowAlert,
	) error {
		stateMu.Lock()
		hook := during
		result := setupErr
		stateMu.Unlock()

		hook()

		return result
	}

	waitReason := func(want string) {
		t.Helper()

		for {
			if reason := <-requests; reason == want {
				return
			}
		}
	}

	waitWorkerDone := func() {
		t.Helper()

		for {
			if reason := <-requests; isWorkerCompletionReason(reason) {
				return
			}
		}
	}

	check := func(want bool) {
		t.Helper()
		_, ready := instance.OpenFlowApplied()
		if ready != want {
			t.Fatalf("OpenFlow applied = %t, want %t", ready, want)
		}
	}

	if err := instance.Reconcile(ctx, log); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial reconcile = %v, want errApplyPending", err)
	}

	waitWorkerDone()
	check(false)
	if socket := <-attempts; socket != "first" {
		t.Fatal(socket)
	}

	permit <- false
	if delay := <-scheduled; delay <= 0 || delay > 400*time.Millisecond {
		t.Fatal(delay)
	}

	retry <- time.Time{}
	<-attempts
	permit <- true
	waitReason("OpenFlow monitor connected")
	check(false)

	if err := instance.Reconcile(ctx, log); !errors.Is(err, errApplyPending) {
		t.Fatalf("post-connect enqueue = %v, want errApplyPending", err)
	}

	waitWorkerDone()
	if err := instance.Reconcile(ctx, log); err != nil {
		t.Fatalf("post-connect confirm = %v", err)
	}

	check(true)

	rejectedErr := errors.New("rule update rejected")

	stateMu.Lock()
	settings.Ports = []ovsconfig.Port{{Name: "p-reject"}}
	setupErr = rejectedErr
	stateMu.Unlock()

	if err := instance.Reconcile(ctx, log); err != nil {
		t.Fatalf("rejection enqueue = %v, want nil while applied", err)
	}

	waitWorkerDone()
	if err := instance.Reconcile(ctx, log); !errors.Is(err, rejectedErr) {
		t.Fatalf("rejection confirm = %v, want %v", err, rejectedErr)
	}

	check(false)

	stateMu.Lock()
	settings.Ports = []ovsconfig.Port{{Name: "p-snapshot"}}
	setupErr = nil
	during = func() {
		store.SetHealth(map[string]wanstate.MemberHealth{
			"wan": {Verdict: wanstate.HealthUnhealthy},
		})
	}
	stateMu.Unlock()

	if err := instance.Reconcile(ctx, log); !errors.Is(err, rejectedErr) {
		t.Fatalf("recovery enqueue = %v, want prior %v", err, rejectedErr)
	}

	waitWorkerDone()

	releaseLoss := make(chan struct{})
	lossApplied := make(chan struct{})
	stateMu.Lock()
	during = func() {
		<-releaseLoss
		loss <- struct{}{}
		<-lossApplied
	}
	stateMu.Unlock()

	if err := instance.Reconcile(ctx, log); err != nil {
		t.Fatalf("post-snapshot reconcile = %v, want nil", err)
	}

	health, ready := instance.OpenFlowApplied()
	if !ready || health["wan"].Verdict != wanstate.HealthHealthy {
		t.Fatalf("applied health %+v, ready %t", health, ready)
	}

	close(releaseLoss)
	waitReason("OpenFlow monitor disconnected")
	close(lossApplied)
	waitWorkerDone()
	check(false)
	<-stopped
	<-scheduled
	retry <- time.Time{}
	<-attempts
	permit <- true
	waitReason("OpenFlow monitor connected")
	check(false)

	stateMu.Lock()
	during = func() {}
	stateMu.Unlock()

	if err := instance.Reconcile(ctx, log); !errors.Is(err, errMonitorDisconnected) {
		t.Fatalf("disconnect enqueue = %v, want errMonitorDisconnected", err)
	}

	waitReason("reapply OpenFlow after switch loss")
	waitReason("OVS configuration failed")
	if err := instance.Reconcile(ctx, log); !errors.Is(err, errMonitorDisconnected) {
		t.Fatalf("disconnect confirm = %v, want errMonitorDisconnected", err)
	}

	_ = instance.Reconcile(ctx, log)
	waitWorkerDone()
	if err := instance.Reconcile(ctx, log); err != nil {
		t.Fatalf("reapply confirm = %v", err)
	}

	check(true)

	stateMu.Lock()
	settings.OpenFlow.Socket = "second"
	stateMu.Unlock()

	if err := instance.Reconcile(ctx, log); !errors.Is(err, errApplyPending) {
		t.Fatalf("socket swap enqueue = %v, want errApplyPending", err)
	}

	if socket := <-stopped; socket != "first" {
		t.Fatal(socket)
	}

	if socket := <-attempts; socket != "second" {
		t.Fatal(socket)
	}

	waitWorkerDone()
	check(false)
	permit <- true
	waitReason("OpenFlow monitor connected")

	_ = instance.Reconcile(ctx, log)
	waitWorkerDone()
	if err := instance.Reconcile(ctx, log); err != nil {
		t.Fatalf("second socket confirm = %v", err)
	}

	check(true)

	stateMu.Lock()
	settings.OpenFlow = nil
	stateMu.Unlock()

	if err := instance.Reconcile(ctx, log); err != nil {
		t.Fatalf("disable OpenFlow enqueue = %v, want nil", err)
	}

	if socket := <-stopped; socket != "second" {
		t.Fatal(socket)
	}

	waitWorkerDone()
	if err := instance.Reconcile(ctx, log); err != nil {
		t.Fatalf("disable OpenFlow confirm = %v", err)
	}

	check(false)

	stateMu.Lock()
	settings.OpenFlow = &ovsconfig.OpenFlowConfig{
		Socket:              "third",
		UpdateTimeoutMillis: 400,
		ReconnectMaxMillis:  1000,
	}
	stateMu.Unlock()

	if err := instance.Reconcile(ctx, log); !errors.Is(err, errApplyPending) {
		t.Fatalf("third socket enqueue = %v, want errApplyPending", err)
	}

	<-attempts
	waitWorkerDone()
	permit <- true
	waitReason("OpenFlow monitor connected")
	cancel()
	if err := instance.Shutdown(t.Context(), log); err != nil {
		t.Fatal(err)
	}

	if socket := <-stopped; socket != "third" {
		t.Fatal(socket)
	}

	check(false)
}

func TestWatchBFDClosesMonitorWhenDatabaseDisconnectsWithoutNotify(t *testing.T) {
	synctest.Test(
		t,
		func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() {
				_ = clientConn.Close()
				_ = serverConn.Close()
			}()

			var connected atomic.Bool
			connected.Store(true)

			var endpoint atomic.Value
			endpoint.Store("unix:/var/run/openvswitch/db.sock")
			currentEndpoint := func() string {
				value, _ := endpoint.Load().(string)

				return value
			}

			disconnect := make(chan struct{})
			ticker := time.NewTicker(50 * time.Millisecond)
			defer ticker.Stop()

			stop := watchBFDDisconnect(
				connected.Load,
				currentEndpoint,
				disconnect,
				clientConn,
				ticker.C,
			)
			defer stop()

			closed := make(chan error, 1)
			go func() {
				var buf [1]byte
				_, err := serverConn.Read(buf[:])
				closed <- err
			}()

			// Poll while Connected() and CurrentEndpoint() are valid keeps the monitor open.
			timer := time.NewTimer(50 * time.Millisecond)
			<-timer.C
			synctest.Wait()
			select {
			case err := <-closed:
				t.Fatalf("monitor closed while database endpoint remained active: %v", err)
			default:
			}

			// Server close clears CurrentEndpoint() while Connected() stays true.
			endpoint.Store("")
			timer = time.NewTimer(50 * time.Millisecond)
			<-timer.C
			synctest.Wait()

			select {
			case err := <-closed:
				if err == nil {
					t.Fatal("expected peer read error after monitor close")
				}
			default:
				t.Fatal("monitor connection did not close after CurrentEndpoint became empty")
			}
		},
	)
}

func TestConditionRequiresRuntimeEvaluation(t *testing.T) {
	config := ovsconfig.Config{
		StatusPollMillis:   50,
		PortRetryMaxMillis: 300000,
		OpenFlow: &ovsconfig.OpenFlowConfig{
			ReconnectMaxMillis: 1000,
			Flows: []ovsconfig.Flow{
				{
					Condition: &ovsconfig.Condition{HealthyConnection: "wan-a"},
				},
			},
		},
	}
	if err := Setup(t.Context(), config, nil); !errors.Is(err, errHealthStore) {
		t.Fatalf("Setup error = %v, want missing health snapshot", err)
	}

	mod, err := newModule(Loader(func() (ovsconfig.Config, error) { return config, nil }))
	if err != nil {
		t.Fatal(err)
	}

	mod.listen = func(
		_ monitorTarget,
		ctx context.Context,
		_ func(*tableWatch),
		_ func(string),
	) error {
		<-ctx.Done()

		return ctx.Err()
	}

	requests := make(chan string, 8)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, nil, time.Minute)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if err := mod.Init(t.Context(), env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = mod.Shutdown(context.Background(), logger) })

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errApplyPending) {
		t.Fatalf("initial Reconcile error = %v, want errApplyPending", err)
	}

	waitForRequestReason(t, requests, "OVS configuration failed", "missing health store apply")

	if err := mod.Reconcile(t.Context(), logger); !errors.Is(err, errHealthStore) {
		t.Fatalf("Reconcile error = %v, want missing health store", err)
	}
}
