package ovs

// Bridge setup waits on OVSDB revisions and interface status rows before rule
// installation begins. For example, when an interface reports an Interface.error
// diagnostic or fails to converge on a requested MTU after two barrier rounds,
// readiness returns that error immediately without invoking the slow callback.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ovn-kubernetes/libovsdb/cache"
	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/model"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
)

const testChannelTimeout = 5 * time.Second

func sendChannel[Value any](t *testing.T, ch chan<- Value, value Value, label string) {
	t.Helper()

	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	select {
	case ch <- value:
	case <-timer.C:
		t.Fatalf("timed out sending %s", label)
	}
}

func receiveChannel[Value any](t *testing.T, ch <-chan Value, label string) Value {
	t.Helper()

	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	select {
	case value := <-ch:
		return value
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", label)

		var zero Value

		return zero
	}
}

func assertPending(t *testing.T, done <-chan error, label string) {
	t.Helper()

	select {
	case err := <-done:
		t.Fatalf("%s exited early with %v", label, err)
	default:
	}
}

type fakeConditionalAPI struct {
	client.ConditionalAPI
}

func (fakeConditionalAPI) Wait(
	ovsdb.WaitCondition,
	*int,
	model.Model,
	...any,
) ([]ovsdb.Operation, error) {
	return []ovsdb.Operation{{Op: ovsdb.OperationWait}}, nil
}

func (fakeConditionalAPI) Update(model.Model, ...any) ([]ovsdb.Operation, error) {
	return []ovsdb.Operation{{Op: ovsdb.OperationUpdate}}, nil
}

type bridgeStatus struct {
	revision   int
	interfaces []*interfaceRow
}

type bridgeStatusDatabase struct {
	client.Client
	mu              sync.Mutex
	statuses        []bridgeStatus
	switchReads     int
	interfaceReads  int
	mutations       int
	closes          int
	closedCh        chan struct{}
	closeOnce       sync.Once
	disconnectCh    chan struct{}
	switchRead      chan struct{}
	mutated         chan struct{}
	transactStarted chan struct{}
	blockTransact   bool
}

func newBridgeStatusDatabase(statuses ...bridgeStatus) *bridgeStatusDatabase {
	return &bridgeStatusDatabase{
		statuses:        statuses,
		closedCh:        make(chan struct{}),
		disconnectCh:    make(chan struct{}),
		switchRead:      make(chan struct{}, 8),
		mutated:         make(chan struct{}, 8),
		transactStarted: make(chan struct{}, 4),
	}
}

func (*bridgeStatusDatabase) Cache() *cache.TableCache {
	return nil
}

func (db *bridgeStatusDatabase) DisconnectNotify() chan struct{} {
	return db.disconnectCh
}

func (db *bridgeStatusDatabase) Close() {
	db.mu.Lock()
	db.closes++
	db.mu.Unlock()
	db.closeOnce.Do(func() { close(db.closedCh) })
}

func (*bridgeStatusDatabase) List(_ context.Context, result any) error {
	rows, ok := result.(*[]switchRow)
	if !ok {
		return fmt.Errorf("unexpected OVS list type %T", result)
	}

	*rows = []switchRow{
		{UUID: "switch", DatapathTypes: []string{"netdev"}, NextConfig: 0},
	}

	return nil
}

func (*bridgeStatusDatabase) Get(_ context.Context, _ model.Model) error {
	return client.ErrNotFound
}

func (*bridgeStatusDatabase) Where(...model.Model) client.ConditionalAPI {
	return fakeConditionalAPI{}
}

func (*bridgeStatusDatabase) Create(...model.Model) ([]ovsdb.Operation, error) {
	return []ovsdb.Operation{{Op: ovsdb.OperationInsert}}, nil
}

func (*bridgeStatusDatabase) Select(model.Model, ...any) ([]ovsdb.Operation, error) {
	return []ovsdb.Operation{{Op: ovsdb.OperationSelect}}, nil
}

func (db *bridgeStatusDatabase) Transact(
	_ context.Context,
	operations ...ovsdb.Operation,
) ([]ovsdb.OperationResult, error) {
	if db.blockTransact {
		select {
		case db.transactStarted <- struct{}{}:
		default:
		}

		timer := time.NewTimer(testChannelTimeout)
		defer timer.Stop()

		select {
		case <-db.closedCh:
			return nil, net.ErrClosed
		case <-timer.C:
			return nil, errors.New("timed out waiting for OVSDB client close")
		}
	}

	mutated := false
	results := make([]ovsdb.OperationResult, len(operations))

	db.mu.Lock()
	for _, op := range operations {
		if op.Op == ovsdb.OperationMutate {
			db.mutations++
			mutated = true
		}
	}

	db.mu.Unlock()

	if mutated {
		select {
		case db.mutated <- struct{}{}:
		default:
		}
	}

	return results, nil
}

func (db *bridgeStatusDatabase) GetSelectResults(
	_ []ovsdb.Operation,
	_ []ovsdb.OperationResult,
	target any,
) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	switch rows := target.(type) {
	case *[]*switchRow:
		if db.switchReads >= len(db.statuses) {
			return errors.New("OVS readiness polled after the final switch status")
		}

		status := db.statuses[db.switchReads]
		db.switchReads++
		*rows = []*switchRow{{UUID: "switch", CurrentConfig: status.revision}}

		select {
		case db.switchRead <- struct{}{}:
		default:
		}
	case *[]*interfaceRow:
		db.interfaceReads++
		*rows = db.statuses[db.switchReads-1].interfaces
	default:
		return fmt.Errorf("unexpected OVS status type %T", rows)
	}

	return nil
}

func (db *bridgeStatusDatabase) switchReadCount() int {
	db.mu.Lock()
	defer db.mu.Unlock()

	return db.switchReads
}

func (db *bridgeStatusDatabase) interfaceReadCount() int {
	db.mu.Lock()
	defer db.mu.Unlock()

	return db.interfaceReads
}

func (db *bridgeStatusDatabase) mutationCount() int {
	db.mu.Lock()
	defer db.mu.Unlock()

	return db.mutations
}

func (db *bridgeStatusDatabase) closeCount() int {
	db.mu.Lock()
	defer db.mu.Unlock()

	return db.closes
}

func testBridgeConfig(ports ...ovsconfig.Port) ovsconfig.Config {
	return ovsconfig.Config{
		Bridge:           "br-mwan",
		DatapathType:     "netdev",
		Offload:          "none",
		TimeoutMillis:    3000,
		StatusPollMillis: 0,
		Ports:            ports,
	}
}

func TestWaitForRequestedPortNumber(t *testing.T) {
	device := &interfaceRow{Name: "wan", Type: "internal", OFPortRequest: new(42), OpenFlow: new(1)}
	status := bridgeStatus{revision: 1, interfaces: []*interfaceRow{device}}
	db := newBridgeStatusDatabase(status)
	poll := make(chan time.Time)
	close(poll)

	var alerts atomic.Int32
	err := waitForPorts(
		t.Context(),
		databaseClient{Client: db},
		switchRow{UUID: "switch", NextConfig: 1},
		[]ovsconfig.Port{{Name: "wan", Type: "internal", OFPortRequest: new(42)}},
		portWait{poll: poll, onSlow: func() { alerts.Add(1) }},
	)
	if !errors.Is(err, errRenumber) || !strings.Contains(err.Error(), "assigned 1") {
		t.Fatalf("expected rejection of the unexpected port number, got %v", err)
	}

	if alerts.Load() != 0 {
		t.Fatalf("slow alert fired %d times on port number rejection, want 0", alerts.Load())
	}
}

func TestWaitForPortMTU(t *testing.T) {
	status := func(revision int, request, actual *int) bridgeStatus {
		return bridgeStatus{
			revision: revision,
			interfaces: []*interfaceRow{
				{
					Name:       "p0",
					Type:       "doca",
					OpenFlow:   new(1),
					MTURequest: request,
					MTU:        actual,
				},
			},
		}
	}

	t.Run(
		"converges on revision 2 after barrier mutate",
		func(t *testing.T) {
			db := newBridgeStatusDatabase(
				status(1, new(1500), new(1600)),
				status(1, new(1600), nil),
				status(1, new(1600), new(1500)),
				status(2, new(1600), new(1600)),
			)
			poll := make(chan time.Time)
			close(poll)

			var alerts atomic.Int32
			err := waitForPorts(
				t.Context(),
				databaseClient{Client: db},
				switchRow{UUID: "switch", NextConfig: 1},
				[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
				portWait{poll: poll, onSlow: func() { alerts.Add(1) }},
			)
			if err != nil {
				t.Fatal(err)
			}

			if db.mutationCount() != 1 {
				t.Fatalf("barrier mutations = %d, want 1", db.mutationCount())
			}

			if db.interfaceReadCount() != 3 {
				t.Fatalf("read interface status %d times, want 3", db.interfaceReadCount())
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times, want 0", alerts.Load())
			}
		},
	)

	t.Run(
		"converges on revision 3 after second barrier mutate",
		func(t *testing.T) {
			db := newBridgeStatusDatabase(
				status(1, new(1600), new(1500)),
				status(2, new(1600), new(1500)),
				status(3, new(1600), new(1600)),
			)
			poll := make(chan time.Time)
			close(poll)

			var alerts atomic.Int32
			err := waitForPorts(
				t.Context(),
				databaseClient{Client: db},
				switchRow{UUID: "switch", NextConfig: 1},
				[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
				portWait{poll: poll, onSlow: func() { alerts.Add(1) }},
			)
			if err != nil {
				t.Fatal(err)
			}

			if db.mutationCount() != 2 {
				t.Fatalf("barrier mutations = %d, want 2", db.mutationCount())
			}

			if db.interfaceReadCount() != 3 {
				t.Fatalf("read interface status %d times, want 3", db.interfaceReadCount())
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times, want 0", alerts.Load())
			}
		},
	)

	for _, test := range []struct {
		name   string
		actual *int
	}{
		{name: "MTU stays nil after second barrier", actual: nil},
		{name: "MTU stays 1500 after second barrier", actual: new(1500)},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				db := newBridgeStatusDatabase(
					status(1, new(1600), test.actual),
					status(2, new(1600), test.actual),
					status(3, new(1600), test.actual),
				)
				poll := make(chan time.Time)
				close(poll)

				var alerts atomic.Int32
				err := waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: 1},
					[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
					portWait{poll: poll, onSlow: func() { alerts.Add(1) }},
				)
				if !errors.Is(err, errInterfaceMTU) || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected immediate errInterfaceMTU, got %v", err)
				}

				if db.mutationCount() != 2 {
					t.Fatalf("barrier mutations = %d, want 2", db.mutationCount())
				}

				if db.interfaceReadCount() != 3 {
					t.Fatalf("read interface status %d times, want 3", db.interfaceReadCount())
				}

				if alerts.Load() != 0 {
					t.Fatalf("slow alert fired %d times on MTU rejection, want 0", alerts.Load())
				}
			},
		)
	}
}

func TestWaitForPorts(t *testing.T) {
	const requestedRevision = 2
	portNumber := 1
	diagnostic := "unsupported interface options"
	pending := &interfaceRow{Name: "first", Type: "internal"}
	rejected := &interfaceRow{Name: "second", Type: "internal", Error: &diagnostic}
	readyFirst := &interfaceRow{Name: "first", Type: "internal", OpenFlow: &portNumber}
	readySecond := &interfaceRow{Name: "second", Type: "internal", OpenFlow: &portNumber}
	ports := []ovsconfig.Port{
		{Name: "first", Type: "internal"},
		{Name: "second", Type: "internal"},
	}

	for _, test := range []struct {
		name           string
		statuses       []bridgeStatus
		interfaceReads int
		want           error
	}{
		{
			name: "applied rejection takes precedence over pending port",
			statuses: []bridgeStatus{
				{revision: requestedRevision, interfaces: []*interfaceRow{pending, rejected}},
			},
			interfaceReads: 1,
			want:           errInterfaceRejected,
		},
		{
			name: "stale rejection before the switch applies the revision",
			statuses: []bridgeStatus{
				{revision: requestedRevision - 1, interfaces: []*interfaceRow{readyFirst, rejected}},
				{revision: requestedRevision, interfaces: []*interfaceRow{readyFirst, readySecond}},
			},
			interfaceReads: 1,
		},
		{
			name: "pending port becomes ready",
			statuses: []bridgeStatus{
				{revision: requestedRevision, interfaces: []*interfaceRow{pending, readySecond}},
				{revision: requestedRevision, interfaces: []*interfaceRow{readyFirst, readySecond}},
			},
			interfaceReads: 2,
		},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				db := newBridgeStatusDatabase(test.statuses...)
				poll := make(chan time.Time)
				close(poll)

				var alerts atomic.Int32
				err := waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: requestedRevision},
					ports,
					portWait{poll: poll, onSlow: func() { alerts.Add(1) }},
				)
				if !errors.Is(err, test.want) {
					t.Fatalf("wait for ports: got %v, want %v", err, test.want)
				}

				if test.want != nil &&
					(errors.Is(err, context.DeadlineExceeded) ||
						!strings.Contains(err.Error(), `interface "second"`) ||
						!strings.Contains(err.Error(), diagnostic)) {
					t.Fatalf(
						"expected immediate interface rejection with switch diagnostic, got %v",
						err,
					)
				}

				if db.interfaceReadCount() != test.interfaceReads {
					t.Errorf(
						"read interface status %d times, want %d",
						db.interfaceReadCount(),
						test.interfaceReads,
					)
				}

				if alerts.Load() != 0 {
					t.Errorf("slow alert fired %d times, want 0", alerts.Load())
				}
			},
		)
	}
}

func TestWaitForPortsWakeups(t *testing.T) {
	const requestedRevision = 2
	ready := &interfaceRow{Name: "p0", Type: "internal", OpenFlow: new(1)}
	ports := []ovsconfig.Port{{Name: "p0", Type: "internal"}}

	t.Run(
		"cache update event wakes readiness wait without poll ticks",
		func(t *testing.T) {
			db := newBridgeStatusDatabase(
				bridgeStatus{revision: requestedRevision - 1, interfaces: nil},
				bridgeStatus{revision: requestedRevision, interfaces: []*interfaceRow{ready}},
			)
			events := make(chan struct{})
			poll := make(chan time.Time)
			done := make(chan error, 1)

			var alerts atomic.Int32
			go func() {
				done <- waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: requestedRevision},
					ports,
					portWait{events: events, poll: poll, onSlow: func() { alerts.Add(1) }},
				)
			}()

			receiveChannel(t, db.switchRead, "initial switch status read")
			assertPending(t, done, "waitForPorts")
			sendChannel(t, events, struct{}{}, "cache update event")

			if err := receiveChannel(t, done, "waitForPorts result"); err != nil {
				t.Fatalf("waitForPorts returned %v after cache update event, want nil", err)
			}

			if db.switchReadCount() != 2 {
				t.Fatalf("switch reads = %d, want 2", db.switchReadCount())
			}

			if db.interfaceReadCount() != 1 {
				t.Fatalf("interface reads = %d, want 1", db.interfaceReadCount())
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times, want 0", alerts.Load())
			}
		},
	)

	t.Run(
		"status poll wakes readiness wait when no cache update arrives",
		func(t *testing.T) {
			db := newBridgeStatusDatabase(
				bridgeStatus{revision: requestedRevision - 1, interfaces: nil},
				bridgeStatus{revision: requestedRevision, interfaces: []*interfaceRow{ready}},
			)
			events := make(chan struct{})
			poll := make(chan time.Time)
			done := make(chan error, 1)

			var alerts atomic.Int32
			go func() {
				done <- waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: requestedRevision},
					ports,
					portWait{events: events, poll: poll, onSlow: func() { alerts.Add(1) }},
				)
			}()

			receiveChannel(t, db.switchRead, "initial switch status read")
			assertPending(t, done, "waitForPorts")
			sendChannel(t, poll, time.Unix(1_700_000_001, 0), "status poll tick")

			if err := receiveChannel(t, done, "waitForPorts result"); err != nil {
				t.Fatalf("waitForPorts returned %v after status poll tick, want nil", err)
			}

			if db.switchReadCount() != 2 {
				t.Fatalf("switch reads = %d, want 2", db.switchReadCount())
			}

			if db.interfaceReadCount() != 1 {
				t.Fatalf("interface reads = %d, want 1", db.interfaceReadCount())
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times, want 0", alerts.Load())
			}
		},
	)
}

func TestStartupTimeoutAbortsSetup(t *testing.T) {
	readyBridge := &interfaceRow{Name: "br-mwan", Type: "internal", OpenFlow: new(1)}
	readyPort := &interfaceRow{Name: "p0", Type: "internal", OpenFlow: new(2)}
	config := testBridgeConfig(ovsconfig.Port{
		Name: "p0",
		Type: "internal",
	})

	t.Run(
		"reconcileBridge aborts port wait on startup timeout",
		func(t *testing.T) {
			db := newBridgeStatusDatabase(bridgeStatus{revision: 0})
			timeoutCh := make(chan time.Time)
			done := make(chan error, 1)

			var gotTimeout time.Duration
			var alerts atomic.Int32
			alert := slowAlert{
				after: func(timeout time.Duration) <-chan time.Time {
					gotTimeout = timeout

					return timeoutCh
				},
				onSlow: func() {
					alerts.Add(1)
				},
			}

			go func() {
				done <- reconcileBridge(t.Context(), databaseClient{Client: db}, config, alert)
			}()

			receiveChannel(t, db.switchRead, "initial switch status read")
			assertPending(t, done, "reconcileBridge")
			sendChannel(t, timeoutCh, time.Unix(1_700_000_003, 0), "startup timeout")

			err := receiveChannel(t, done, "reconcileBridge timeout result")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("reconcileBridge returned %v, want context.DeadlineExceeded", err)
			}

			if gotTimeout != 3*time.Second {
				t.Fatalf("startup timeout = %v, want 3s", gotTimeout)
			}

			if alerts.Load() != 1 {
				t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
			}

			if db.closeCount() == 0 {
				t.Fatal("reconcileBridge did not close OVSDB client on startup timeout")
			}

			if db.interfaceReadCount() != 0 {
				t.Fatalf("interface reads = %d, want 0", db.interfaceReadCount())
			}
		},
	)

	t.Run(
		"reconcileBridge closes stuck OVSDB client on startup timeout",
		func(t *testing.T) {
			db := newBridgeStatusDatabase()
			db.blockTransact = true
			timeoutCh := make(chan time.Time)
			done := make(chan error, 1)

			var gotTimeout time.Duration
			var alerts atomic.Int32
			alert := slowAlert{
				after: func(timeout time.Duration) <-chan time.Time {
					gotTimeout = timeout

					return timeoutCh
				},
				onSlow: func() {
					alerts.Add(1)
				},
			}

			go func() {
				done <- reconcileBridge(t.Context(), databaseClient{Client: db}, config, alert)
			}()

			receiveChannel(t, db.transactStarted, "blocked OVSDB transact")
			assertPending(t, done, "reconcileBridge")
			sendChannel(t, timeoutCh, time.Unix(1_700_000_003, 0), "startup timeout")

			err := receiveChannel(t, done, "reconcileBridge stuck transact result")
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("reconcileBridge = %v, want DeadlineExceeded and net.ErrClosed", err)
			}

			if gotTimeout != 3*time.Second {
				t.Fatalf("startup timeout = %v, want 3s", gotTimeout)
			}

			if alerts.Load() != 1 {
				t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
			}

			if db.closeCount() == 0 {
				t.Fatal("reconcileBridge did not close stuck OVSDB client on timeout")
			}
		},
	)

	t.Run(
		"reconcileBridge does not alert when OVS reports before startup timeout",
		func(t *testing.T) {
			status := bridgeStatus{revision: 1, interfaces: []*interfaceRow{readyBridge, readyPort}}
			db := newBridgeStatusDatabase(status)
			timeoutCh := make(chan time.Time)

			var gotTimeout time.Duration
			var alerts atomic.Int32
			alert := slowAlert{
				after: func(timeout time.Duration) <-chan time.Time {
					gotTimeout = timeout

					return timeoutCh
				},
				onSlow: func() {
					alerts.Add(1)
				},
			}

			err := reconcileBridge(t.Context(), databaseClient{Client: db}, config, alert)
			if err != nil {
				t.Fatalf("reconcileBridge returned %v, want nil", err)
			}

			if gotTimeout != 3*time.Second {
				t.Fatalf("startup timeout = %v, want 3s", gotTimeout)
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times, want 0", alerts.Load())
			}

			if db.closeCount() != 0 {
				t.Fatalf("OVSDB client closed %d times on success, want 0", db.closeCount())
			}
		},
	)

	t.Run(
		"waitForPorts aborts on portWait deadline",
		func(t *testing.T) {
			db := newBridgeStatusDatabase(bridgeStatus{revision: 1})
			deadline := make(chan time.Time)
			done := make(chan error, 1)

			var gotTimeout time.Duration
			var alerts atomic.Int32
			alert := slowAlert{
				after: func(timeout time.Duration) <-chan time.Time {
					gotTimeout = timeout

					return deadline
				},
				onSlow: func() {
					alerts.Add(1)
				},
			}

			go func() {
				done <- waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: 2},
					[]ovsconfig.Port{{Name: "p0", Type: "internal"}},
					portWait{deadline: alert.start(3 * time.Second), onSlow: alert.once()},
				)
			}()

			receiveChannel(t, db.switchRead, "initial switch status read")
			assertPending(t, done, "waitForPorts")
			sendChannel(t, deadline, time.Unix(1_700_000_003, 0), "port wait deadline")

			err := receiveChannel(t, done, "waitForPorts deadline result")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("waitForPorts returned %v, want context.DeadlineExceeded", err)
			}

			if gotTimeout != 3*time.Second {
				t.Fatalf("port wait deadline = %v, want 3s", gotTimeout)
			}

			if alerts.Load() != 1 {
				t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
			}
		},
	)
}

func TestOVSDBDisconnectAbortsSetup(t *testing.T) {
	t.Run(
		"waitForPorts aborts on disconnect without wrapping errInterfaceMTU",
		func(t *testing.T) {
			staleMTU := &interfaceRow{
				Name:       "p0",
				Type:       "doca",
				OpenFlow:   new(1),
				MTURequest: new(1600),
				MTU:        new(1500),
			}
			status := bridgeStatus{revision: 1, interfaces: []*interfaceRow{staleMTU}}
			db := newBridgeStatusDatabase(status)
			disconnect := make(chan struct{})
			done := make(chan error, 1)

			var alerts atomic.Int32
			go func() {
				done <- waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: 1},
					[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
					portWait{disconnect: disconnect, onSlow: func() { alerts.Add(1) }},
				)
			}()

			receiveChannel(t, db.mutated, "MTU barrier mutation")
			close(disconnect)

			err := receiveChannel(t, done, "waitForPorts disconnect result")
			if !errors.Is(err, client.ErrNotConnected) {
				t.Fatalf("waitForPorts returned %v, want client.ErrNotConnected", err)
			}

			if errors.Is(err, errInterfaceMTU) {
				t.Fatalf("disconnect error wrapped errInterfaceMTU: %v", err)
			}

			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("disconnect error wrapped context.DeadlineExceeded: %v", err)
			}

			if alerts.Load() != 1 {
				t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
			}

			if db.mutationCount() != 1 {
				t.Fatalf("barrier mutations = %d, want 1", db.mutationCount())
			}
		},
	)

	t.Run(
		"reconcileBridge aborts on disconnect, alerts once, and closes client",
		func(t *testing.T) {
			readyBridge := &interfaceRow{Name: "br-mwan", Type: "internal", OpenFlow: new(1)}
			staleMTU := &interfaceRow{
				Name:       "p0",
				Type:       "internal",
				OpenFlow:   new(2),
				MTURequest: new(1600),
				MTU:        new(1500),
			}
			status := bridgeStatus{revision: 1, interfaces: []*interfaceRow{readyBridge, staleMTU}}
			db := newBridgeStatusDatabase(status)
			config := testBridgeConfig(ovsconfig.Port{
				Name: "p0",
				Type: "internal",
				MTU:  new(1600),
			})
			timeoutCh := make(chan time.Time)
			done := make(chan error, 1)

			var alerts atomic.Int32
			alert := slowAlert{
				after:  func(time.Duration) <-chan time.Time { return timeoutCh },
				onSlow: func() { alerts.Add(1) },
			}

			go func() {
				done <- reconcileBridge(t.Context(), databaseClient{Client: db}, config, alert)
			}()

			receiveChannel(t, db.mutated, "MTU barrier mutation")
			close(db.disconnectCh)

			err := receiveChannel(t, done, "reconcileBridge disconnect result")
			if !errors.Is(err, client.ErrNotConnected) {
				t.Fatalf("reconcileBridge returned %v, want client.ErrNotConnected", err)
			}

			if errors.Is(err, errInterfaceMTU) {
				t.Fatalf("disconnect error wrapped errInterfaceMTU: %v", err)
			}

			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("disconnect error wrapped context.DeadlineExceeded: %v", err)
			}

			if alerts.Load() != 1 {
				t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
			}

			if db.closeCount() == 0 {
				t.Fatal("reconcileBridge did not close OVSDB client on disconnect")
			}

			if db.mutationCount() != 1 {
				t.Fatalf("barrier mutations = %d, want 1", db.mutationCount())
			}
		},
	)
}

func TestExplicitRejectionsSkipSlowAlert(t *testing.T) {
	readyBridge := &interfaceRow{Name: "br-mwan", Type: "internal", OpenFlow: new(1)}
	diagnostic := "unsupported interface options"

	t.Run(
		"reconcileBridge returns Interface.error without slow alert or close",
		func(t *testing.T) {
			rejected := &interfaceRow{Name: "p0", Type: "internal", Error: &diagnostic}
			status := bridgeStatus{revision: 1, interfaces: []*interfaceRow{readyBridge, rejected}}
			db := newBridgeStatusDatabase(status)
			config := testBridgeConfig(ovsconfig.Port{
				Name: "p0",
				Type: "internal",
			})
			timeoutCh := make(chan time.Time)

			var alerts atomic.Int32
			alert := slowAlert{
				after:  func(time.Duration) <-chan time.Time { return timeoutCh },
				onSlow: func() { alerts.Add(1) },
			}

			err := reconcileBridge(t.Context(), databaseClient{Client: db}, config, alert)
			if !errors.Is(err, errInterfaceRejected) || !strings.Contains(err.Error(), diagnostic) {
				t.Fatalf("reconcileBridge returned %v, want errInterfaceRejected", err)
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times on Interface.error, want 0", alerts.Load())
			}

			if db.closeCount() != 0 {
				t.Fatalf("OVSDB client closed %d times on Interface.error, want 0", db.closeCount())
			}
		},
	)

	t.Run(
		"reconcileBridge returns port renumbering error without slow alert or close",
		func(t *testing.T) {
			wrongPort := &interfaceRow{
				Name:          "p0",
				Type:          "internal",
				OFPortRequest: new(42),
				OpenFlow:      new(2),
			}
			status := bridgeStatus{revision: 1, interfaces: []*interfaceRow{readyBridge, wrongPort}}
			db := newBridgeStatusDatabase(status)
			port := ovsconfig.Port{Name: "p0", Type: "internal", OFPortRequest: new(42)}
			config := testBridgeConfig(port)
			timeoutCh := make(chan time.Time)

			var alerts atomic.Int32
			alert := slowAlert{
				after:  func(time.Duration) <-chan time.Time { return timeoutCh },
				onSlow: func() { alerts.Add(1) },
			}

			err := reconcileBridge(t.Context(), databaseClient{Client: db}, config, alert)
			if !errors.Is(err, errRenumber) || !strings.Contains(err.Error(), "assigned 2") {
				t.Fatalf("reconcileBridge returned %v, want errRenumber", err)
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times on renumber error, want 0", alerts.Load())
			}

			if db.closeCount() != 0 {
				t.Fatalf("OVSDB client closed %d times on renumber error, want 0", db.closeCount())
			}
		},
	)

	t.Run(
		"finishStartupError returns MTU rejection without slow alert or close",
		func(t *testing.T) {
			db := newBridgeStatusDatabase()
			timeoutCh := make(chan time.Time)
			after := func(time.Duration) <-chan time.Time { return timeoutCh }
			setupCtx, cancel := startStartupTimeout(t.Context(), 3*time.Second, after)
			defer cancel()

			var alerts atomic.Int32
			onSlow := func() { alerts.Add(1) }
			err := finishStartupError(t.Context(), setupCtx, db, onSlow, errInterfaceMTU)
			if !errors.Is(err, errInterfaceMTU) {
				t.Fatalf("finishStartupError returned %v, want errInterfaceMTU", err)
			}

			if alerts.Load() != 0 {
				t.Fatalf("slow alert fired %d times on MTU rejection, want 0", alerts.Load())
			}

			if db.closeCount() != 0 {
				t.Fatalf("OVSDB client closed %d times on MTU rejection, want 0", db.closeCount())
			}
		},
	)
}

func (alert slowAlert) start(timeout time.Duration) <-chan time.Time {
	if timeout <= 0 {
		return nil
	}

	after := alert.after
	if after == nil {
		after = time.After
	}

	return after(timeout)
}
