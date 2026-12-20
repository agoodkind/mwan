package agent

// Restart readiness tests verify how the agent responds to clean-stop reports,
// failed readiness reads, undetermined startup reports, and not-ready reports
// using a fake BGP controller, a fake clock, and an in-process readiness server.
//
// Example:
//
//	PublishCleanStop(true, true) followed by failed dials keeps both routes active

import (
	"context"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/bgp"
	internalclock "goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/forwardingready"
)

type fakeBGPController struct {
	mu             sync.Mutex
	announcingV4   bool
	announcingV6   bool
	peeredV4       bool
	peeredV6       bool
	reconcileCalls int
	changed        chan struct{}
}

func newFakeBGPController() *fakeBGPController {
	return &fakeBGPController{
		changed: make(chan struct{}, 32),
	}
}

func (f *fakeBGPController) signalLocked() {
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

func (f *fakeBGPController) Status(_ context.Context) bgp.Status {
	f.mu.Lock()
	defer f.mu.Unlock()

	return bgp.Status{
		Announcing:   f.announcingV4 && f.announcingV6,
		AnnouncingV4: f.announcingV4,
		AnnouncingV6: f.announcingV6,
	}
}

func (*fakeBGPController) IsEstablished(_ context.Context) bool { return true }

func (f *fakeBGPController) AnnounceDefault() error {
	return f.SetDefaultAnnouncements(true, true)
}

func (f *fakeBGPController) WithdrawDefault() error {
	return f.SetDefaultAnnouncements(false, false)
}

func (f *fakeBGPController) SetDefaultAnnouncements(ipv4, ipv6 bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.announcingV4 = ipv4
	f.announcingV6 = ipv6
	f.peeredV4 = true
	f.peeredV6 = true
	f.signalLocked()

	return nil
}

func (f *fakeBGPController) ReconcileReadiness(
	_ context.Context,
	ipv4 forwardingready.Status,
	ipv6 forwardingready.Status,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if ipv4 == forwardingready.StatusReady || ipv4 == forwardingready.StatusNotReady {
		f.peeredV4 = true
		f.announcingV4 = ipv4 == forwardingready.StatusReady
	}

	if ipv6 == forwardingready.StatusReady || ipv6 == forwardingready.StatusNotReady {
		f.peeredV6 = true
		f.announcingV6 = ipv6 == forwardingready.StatusReady
	}

	f.reconcileCalls++
	f.signalLocked()

	return nil
}

func (f *fakeBGPController) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.reconcileCalls
}

func (f *fakeBGPController) waitCallsAtLeast(t *testing.T, ctx context.Context, want int) {
	t.Helper()

	for {
		if f.callCount() >= want {
			return
		}

		select {
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %d calls (got %d)", want, f.callCount())
		case <-f.changed:
		}
	}
}

func (f *fakeBGPController) waitState(
	t *testing.T,
	ctx context.Context,
	predicate func(v4, v6, peeredV4, peeredV6 bool) bool,
) {
	t.Helper()

	for {
		f.mu.Lock()
		ok := predicate(f.announcingV4, f.announcingV6, f.peeredV4, f.peeredV6)
		v4, v6, p4, p6 := f.announcingV4, f.announcingV6, f.peeredV4, f.peeredV6
		f.mu.Unlock()
		if ok {
			return
		}

		select {
		case <-ctx.Done():
			t.Fatalf("timeout waiting for BGP state v4=%v v6=%v p4=%v p6=%v", v4, v6, p4, p6)
		case <-f.changed:
		}
	}
}

func startReadinessServer(
	t *testing.T,
	socketPath string,
	initial forwardingready.Report,
) (*forwardingready.Server, context.CancelFunc, <-chan error) {
	t.Helper()

	srv, err := forwardingready.NewServer(initial, time.Second)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	srvCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(srvCtx, socketPath) }()

	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := forwardingready.ReadReport(srvCtx, socketPath, time.Second); err == nil {
			return srv, cancel, done
		}

		if time.Now().After(deadline) {
			cancel()
			t.Fatal("readiness server did not start")
		}

		runtime.Gosched()
	}
}

func newTestAgentWithFakeBGP(
	t *testing.T,
	socketPath string,
) (*Server, *fakeBGPController, *internalclock.Fake) {
	t.Helper()

	fakeBGP := newFakeBGPController()
	fakeClock := internalclock.NewFake(time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC))
	srv := NewServer(testLogger(t), nil)
	srv.bgp = fakeBGP
	srv.clock = fakeClock
	srv.SetForwardingReady(socketPath, 5*time.Second, time.Second, true, true, true)

	return srv, fakeBGP, fakeClock
}

func waitFakeTimer(t *testing.T, ctx context.Context, fakeClock *internalclock.Fake) time.Time {
	t.Helper()

	deadline, err := fakeClock.WaitForTimer(ctx)
	if err != nil {
		t.Fatalf("WaitForTimer: %v", err)
	}

	return deadline
}

func bothReadyReport() forwardingready.Report {
	return forwardingready.Report{
		IPv4: forwardingready.StatusReady,
		IPv6: forwardingready.StatusReady,
	}
}

func bothUndeterminedReport() forwardingready.Report {
	return forwardingready.Report{
		IPv4: forwardingready.StatusNotDetermined,
		IPv6: forwardingready.StatusNotDetermined,
	}
}

func TestCleanStopStaysInPlaceKeepsRoutesAcrossReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	srv1, stopSrv1, doneSrv1 := startReadinessServer(t, socketPath, bothReadyReport())

	agentSrv, fakeBGP, fakeClock := newTestAgentWithFakeBGP(t, socketPath)
	pollCtx, cancelPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		agentSrv.pollForwardingReady(pollCtx)
	}()
	t.Cleanup(func() {
		cancelPoll()
		<-pollDone
	})

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return v4 && v6 })

	srv1.PublishCleanStop(true, true)
	stopSrv1()
	if err := <-doneSrv1; err != nil {
		t.Fatalf("srv1 shutdown: %v", err)
	}

	// First retry timer fires while socket is absent; dial fails and parks again.
	fakeClock.Set(waitFakeTimer(t, ctx, fakeClock))
	nextDeadline := waitFakeTimer(t, ctx, fakeClock)

	status := fakeBGP.Status(ctx)
	if !status.AnnouncingV4 || !status.AnnouncingV6 {
		t.Fatalf("announcements withdrawn after clean stop: %+v", status)
	}

	// Start a new ifmgr reporting StatusNotDetermined; announcements stay active.
	_, stopSrv2, doneSrv2 := startReadinessServer(t, socketPath, bothUndeterminedReport())
	t.Cleanup(func() {
		stopSrv2()
		<-doneSrv2
	})

	callsBefore := fakeBGP.callCount()
	fakeClock.Set(nextDeadline)
	fakeBGP.waitCallsAtLeast(t, ctx, callsBefore+1)

	status = fakeBGP.Status(ctx)
	if !status.AnnouncingV4 || !status.AnnouncingV6 {
		t.Fatalf("announcements withdrawn on StatusNotDetermined: %+v", status)
	}
}

func TestCleanStopPartialRetentionWithdrawsOnlyNonRetainedFamily(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	srv, stopSrv, doneSrv := startReadinessServer(t, socketPath, bothReadyReport())

	agentSrv, fakeBGP, _ := newTestAgentWithFakeBGP(t, socketPath)
	pollCtx, cancelPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		agentSrv.pollForwardingReady(pollCtx)
	}()
	t.Cleanup(func() {
		cancelPoll()
		<-pollDone
	})

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return v4 && v6 })

	srv.PublishCleanStop(true, false)
	stopSrv()
	<-doneSrv

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return v4 && !v6 })
}

func TestFailedReadsWithoutCleanStopWithdrawRoutes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	_, stopSrv, doneSrv := startReadinessServer(t, socketPath, bothReadyReport())

	agentSrv, fakeBGP, _ := newTestAgentWithFakeBGP(t, socketPath)
	pollCtx, cancelPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		agentSrv.pollForwardingReady(pollCtx)
	}()
	t.Cleanup(func() {
		cancelPoll()
		<-pollDone
	})

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return v4 && v6 })

	// Stop server without PublishCleanStop to simulate SIGKILL.
	stopSrv()
	<-doneSrv

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return !v4 && !v6 })
}

func TestNewRunningIfmgrKilledAfterCleanStopWithdrawsRoutes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	srv1, stopSrv1, doneSrv1 := startReadinessServer(t, socketPath, bothReadyReport())

	agentSrv, fakeBGP, fakeClock := newTestAgentWithFakeBGP(t, socketPath)
	pollCtx, cancelPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		agentSrv.pollForwardingReady(pollCtx)
	}()
	t.Cleanup(func() {
		cancelPoll()
		<-pollDone
	})

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return v4 && v6 })

	srv1.PublishCleanStop(true, true)
	stopSrv1()
	<-doneSrv1

	nextDeadline := waitFakeTimer(t, ctx, fakeClock)
	_, stopSrv2, doneSrv2 := startReadinessServer(t, socketPath, bothUndeterminedReport())

	callsBefore := fakeBGP.callCount()
	fakeClock.Set(nextDeadline)
	fakeBGP.waitCallsAtLeast(t, ctx, callsBefore+1)

	// Kill the replacement ifmgr without PublishCleanStop.
	stopSrv2()
	<-doneSrv2

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return !v4 && !v6 })
}

func TestNotReadyFromRunningIfmgrWithdrawsAffectedFamily(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	srv, stopSrv, doneSrv := startReadinessServer(t, socketPath, bothReadyReport())
	t.Cleanup(func() {
		stopSrv()
		<-doneSrv
	})

	agentSrv, fakeBGP, _ := newTestAgentWithFakeBGP(t, socketPath)
	pollCtx, cancelPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		agentSrv.pollForwardingReady(pollCtx)
	}()
	t.Cleanup(func() {
		cancelPoll()
		<-pollDone
	})

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return v4 && v6 })

	report := forwardingready.Report{
		IPv4: forwardingready.StatusReady,
		IPv6: forwardingready.StatusNotReady,
	}
	srv.Publish(report)

	fakeBGP.waitState(t, ctx, func(v4, v6, _, _ bool) bool { return v4 && !v6 })
}

func TestAgentStartWithNotDeterminedAndFailedReadsDefersPeering(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	socketPath := filepath.Join(t.TempDir(), "ready.sock")
	agentSrv, fakeBGP, fakeClock := newTestAgentWithFakeBGP(t, socketPath)

	pollCtx, cancelPoll := context.WithCancel(ctx)
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		agentSrv.pollForwardingReady(pollCtx)
	}()
	t.Cleanup(func() {
		cancelPoll()
		<-pollDone
	})

	// Initial dial fails while ifmgr socket does not exist yet.
	nextDeadline := waitFakeTimer(t, ctx, fakeClock)

	fakeBGP.mu.Lock()
	peeredBefore := fakeBGP.peeredV4 || fakeBGP.peeredV6
	fakeBGP.mu.Unlock()
	if peeredBefore {
		t.Fatal("agent started peering after initial failed dial")
	}

	// New ifmgr starts with StatusNotDetermined for both families.
	srv, stopSrv, doneSrv := startReadinessServer(t, socketPath, bothUndeterminedReport())
	t.Cleanup(func() {
		stopSrv()
		<-doneSrv
	})

	callsBefore := fakeBGP.callCount()
	fakeClock.Set(nextDeadline)
	fakeBGP.waitCallsAtLeast(t, ctx, callsBefore+1)

	notPeered := func(_, _, peeredV4, peeredV6 bool) bool { return !peeredV4 && !peeredV6 }
	fakeBGP.waitState(t, ctx, notPeered)

	// First determined ready answer activates peering and announces routes.
	srv.Publish(bothReadyReport())

	allActive := func(v4, v6, peeredV4, peeredV6 bool) bool {
		return v4 && v6 && peeredV4 && peeredV6
	}
	fakeBGP.waitState(t, ctx, allActive)
}
