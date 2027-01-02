package ovsdb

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
	"testing/synctest"
	"time"

	"github.com/ovn-kubernetes/libovsdb/cache"
	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/model"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/core/ovsconfig"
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
	interfaces []*InterfaceRow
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
	rows, ok := result.(*[]SwitchRow)
	if !ok {
		return fmt.Errorf("unexpected OVS list type %T", result)
	}

	*rows = []SwitchRow{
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
	case *[]*SwitchRow:
		if db.switchReads >= len(db.statuses) {
			return errors.New("OVS readiness polled after the final switch status")
		}

		status := db.statuses[db.switchReads]
		db.switchReads++
		*rows = []*SwitchRow{{UUID: "switch", CurrentConfig: status.revision}}

		select {
		case db.switchRead <- struct{}{}:
		default:
		}
	case *[]*InterfaceRow:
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
	device := &InterfaceRow{Name: "wan", Type: "internal", OFPortRequest: new(42), OpenFlow: new(1)}
	status := bridgeStatus{revision: 1, interfaces: []*InterfaceRow{device}}
	db := newBridgeStatusDatabase(status)
	poll := make(chan time.Time)
	close(poll)

	var alerts atomic.Int32
	err := waitForPorts(
		t.Context(),
		DatabaseClient{Client: db},
		SwitchRow{UUID: "switch", NextConfig: 1},
		[]ovsconfig.Port{{Name: "wan", Type: "internal", OFPortRequest: new(42)}},
		portWait{poll: poll, onSlow: func() { alerts.Add(1) }},
	)
	if !errors.Is(err, ErrRenumber) || !strings.Contains(err.Error(), "assigned 1") {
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
			interfaces: []*InterfaceRow{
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
				DatabaseClient{Client: db},
				SwitchRow{UUID: "switch", NextConfig: 1},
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
				DatabaseClient{Client: db},
				SwitchRow{UUID: "switch", NextConfig: 1},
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
					DatabaseClient{Client: db},
					SwitchRow{UUID: "switch", NextConfig: 1},
					[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
					portWait{poll: poll, onSlow: func() { alerts.Add(1) }},
				)
				if !errors.Is(err, ErrInterfaceMTU) || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected immediate ErrInterfaceMTU, got %v", err)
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
	pending := &InterfaceRow{Name: "first", Type: "internal"}
	rejected := &InterfaceRow{Name: "second", Type: "internal", Error: &diagnostic}
	readyFirst := &InterfaceRow{Name: "first", Type: "internal", OpenFlow: &portNumber}
	readySecond := &InterfaceRow{Name: "second", Type: "internal", OpenFlow: &portNumber}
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
				{revision: requestedRevision, interfaces: []*InterfaceRow{pending, rejected}},
			},
			interfaceReads: 1,
			want:           ErrInterfaceRejected,
		},
		{
			name: "stale rejection before the switch applies the revision",
			statuses: []bridgeStatus{
				{revision: requestedRevision - 1, interfaces: []*InterfaceRow{readyFirst, rejected}},
				{revision: requestedRevision, interfaces: []*InterfaceRow{readyFirst, readySecond}},
			},
			interfaceReads: 1,
		},
		{
			name: "pending port becomes ready",
			statuses: []bridgeStatus{
				{revision: requestedRevision, interfaces: []*InterfaceRow{pending, readySecond}},
				{revision: requestedRevision, interfaces: []*InterfaceRow{readyFirst, readySecond}},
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
					DatabaseClient{Client: db},
					SwitchRow{UUID: "switch", NextConfig: requestedRevision},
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
	ready := &InterfaceRow{Name: "p0", Type: "internal", OpenFlow: new(1)}
	ports := []ovsconfig.Port{{Name: "p0", Type: "internal"}}

	t.Run(
		"cache update event wakes readiness wait without poll ticks",
		func(t *testing.T) {
			db := newBridgeStatusDatabase(
				bridgeStatus{revision: requestedRevision - 1, interfaces: nil},
				bridgeStatus{revision: requestedRevision, interfaces: []*InterfaceRow{ready}},
			)
			events := make(chan struct{})
			poll := make(chan time.Time)
			done := make(chan error, 1)

			var alerts atomic.Int32
			go func() {
				done <- waitForPorts(
					t.Context(),
					DatabaseClient{Client: db},
					SwitchRow{UUID: "switch", NextConfig: requestedRevision},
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
				bridgeStatus{revision: requestedRevision, interfaces: []*InterfaceRow{ready}},
			)
			events := make(chan struct{})
			poll := make(chan time.Time)
			done := make(chan error, 1)

			var alerts atomic.Int32
			go func() {
				done <- waitForPorts(
					t.Context(),
					DatabaseClient{Client: db},
					SwitchRow{UUID: "switch", NextConfig: requestedRevision},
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
	readyBridge := &InterfaceRow{Name: "br-mwan", Type: "internal", OpenFlow: new(1)}
	readyPort := &InterfaceRow{Name: "p0", Type: "internal", OpenFlow: new(2)}
	config := testBridgeConfig(ovsconfig.Port{
		Name: "p0",
		Type: "internal",
	})

	t.Run(
		"ReconcileBridge aborts port wait on startup timeout",
		func(t *testing.T) {
			synctest.Test(
				t,
				func(t *testing.T) {
					db := newBridgeStatusDatabase(bridgeStatus{revision: 0})
					done := make(chan error, 1)

					var alerts atomic.Int32
					alert := SlowAlert{
						OnSlow: func() {
							alerts.Add(1)
						},
					}

					go func() {
						done <- ReconcileBridge(
							t.Context(),
							DatabaseClient{Client: db},
							config,
							alert,
							ReconcileHooks{},
						)
					}()

					<-db.switchRead
					synctest.Wait()
					select {
					case err := <-done:
						t.Fatalf("ReconcileBridge finished early with %v", err)
					default:
					}

					time.Sleep(3 * time.Second)
					synctest.Wait()

					err := <-done
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("ReconcileBridge returned %v, want context.DeadlineExceeded", err)
					}

					if alerts.Load() != 1 {
						t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
					}

					if db.closeCount() == 0 {
						t.Fatal("ReconcileBridge did not close OVSDB client on startup timeout")
					}

					if db.interfaceReadCount() != 0 {
						t.Fatalf("interface reads = %d, want 0", db.interfaceReadCount())
					}
				},
			)
		},
	)

	t.Run(
		"ReconcileBridge closes stuck OVSDB client on startup timeout",
		func(t *testing.T) {
			synctest.Test(
				t,
				func(t *testing.T) {
					db := newBridgeStatusDatabase()
					db.blockTransact = true
					done := make(chan error, 1)

					var alerts atomic.Int32
					alert := SlowAlert{
						OnSlow: func() {
							alerts.Add(1)
						},
					}

					go func() {
						done <- ReconcileBridge(
							t.Context(),
							DatabaseClient{Client: db},
							config,
							alert,
							ReconcileHooks{},
						)
					}()

					<-db.transactStarted
					synctest.Wait()
					select {
					case err := <-done:
						t.Fatalf("ReconcileBridge finished early with %v", err)
					default:
					}

					time.Sleep(3 * time.Second)
					synctest.Wait()

					err := <-done
					if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, net.ErrClosed) {
						t.Fatalf(
							"ReconcileBridge = %v, want DeadlineExceeded and net.ErrClosed",
							err,
						)
					}

					if alerts.Load() != 1 {
						t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
					}

					if db.closeCount() == 0 {
						t.Fatal("ReconcileBridge did not close stuck OVSDB client on timeout")
					}
				},
			)
		},
	)

	t.Run(
		"ReconcileBridge does not alert when OVS reports before startup timeout",
		func(t *testing.T) {
			status := bridgeStatus{revision: 1, interfaces: []*InterfaceRow{readyBridge, readyPort}}
			db := newBridgeStatusDatabase(status)

			var alerts atomic.Int32
			alert := SlowAlert{
				OnSlow: func() {
					alerts.Add(1)
				},
			}

			err := ReconcileBridge(
				t.Context(),
				DatabaseClient{Client: db},
				config,
				alert,
				ReconcileHooks{},
			)
			if err != nil {
				t.Fatalf("ReconcileBridge returned %v, want nil", err)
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
		"waitForPorts aborts on startup context deadline",
		func(t *testing.T) {
			synctest.Test(
				t,
				func(t *testing.T) {
					db := newBridgeStatusDatabase(bridgeStatus{revision: 1})
					done := make(chan error, 1)

					var alerts atomic.Int32
					alert := SlowAlert{
						OnSlow: func() {
							alerts.Add(1)
						},
					}

					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					defer cancel()

					go func() {
						done <- waitForPorts(
							ctx,
							DatabaseClient{Client: db},
							SwitchRow{UUID: "switch", NextConfig: 2},
							[]ovsconfig.Port{{Name: "p0", Type: "internal"}},
							portWait{onSlow: alert.once()},
						)
					}()

					<-db.switchRead
					synctest.Wait()
					select {
					case err := <-done:
						t.Fatalf("waitForPorts finished early with %v", err)
					default:
					}

					time.Sleep(3 * time.Second)
					synctest.Wait()

					err := <-done
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("waitForPorts returned %v, want context.DeadlineExceeded", err)
					}

					if alerts.Load() != 1 {
						t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
					}
				},
			)
		},
	)
}

func TestOVSDBDisconnectAbortsSetup(t *testing.T) {
	t.Run(
		"waitForPorts aborts on disconnect without wrapping ErrInterfaceMTU",
		func(t *testing.T) {
			staleMTU := &InterfaceRow{
				Name:       "p0",
				Type:       "doca",
				OpenFlow:   new(1),
				MTURequest: new(1600),
				MTU:        new(1500),
			}
			status := bridgeStatus{revision: 1, interfaces: []*InterfaceRow{staleMTU}}
			db := newBridgeStatusDatabase(status)
			disconnect := make(chan struct{})
			done := make(chan error, 1)

			var alerts atomic.Int32
			go func() {
				done <- waitForPorts(
					t.Context(),
					DatabaseClient{Client: db},
					SwitchRow{UUID: "switch", NextConfig: 1},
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

			if errors.Is(err, ErrInterfaceMTU) {
				t.Fatalf("disconnect error wrapped ErrInterfaceMTU: %v", err)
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
		"ReconcileBridge aborts on disconnect, alerts once, and closes client",
		func(t *testing.T) {
			readyBridge := &InterfaceRow{Name: "br-mwan", Type: "internal", OpenFlow: new(1)}
			staleMTU := &InterfaceRow{
				Name:       "p0",
				Type:       "internal",
				OpenFlow:   new(2),
				MTURequest: new(1600),
				MTU:        new(1500),
			}
			status := bridgeStatus{revision: 1, interfaces: []*InterfaceRow{readyBridge, staleMTU}}
			db := newBridgeStatusDatabase(status)
			config := testBridgeConfig(ovsconfig.Port{
				Name: "p0",
				Type: "internal",
				MTU:  new(1600),
			})
			done := make(chan error, 1)

			var alerts atomic.Int32
			alert := SlowAlert{
				OnSlow: func() { alerts.Add(1) },
			}

			go func() {
				done <- ReconcileBridge(
					t.Context(),
					DatabaseClient{Client: db},
					config,
					alert,
					ReconcileHooks{},
				)
			}()

			receiveChannel(t, db.mutated, "MTU barrier mutation")
			close(db.disconnectCh)

			err := receiveChannel(t, done, "ReconcileBridge disconnect result")
			if !errors.Is(err, client.ErrNotConnected) {
				t.Fatalf("ReconcileBridge returned %v, want client.ErrNotConnected", err)
			}

			if errors.Is(err, ErrInterfaceMTU) {
				t.Fatalf("disconnect error wrapped ErrInterfaceMTU: %v", err)
			}

			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("disconnect error wrapped context.DeadlineExceeded: %v", err)
			}

			if alerts.Load() != 1 {
				t.Fatalf("slow alert fired %d times, want 1", alerts.Load())
			}

			if db.closeCount() == 0 {
				t.Fatal("ReconcileBridge did not close OVSDB client on disconnect")
			}

			if db.mutationCount() != 1 {
				t.Fatalf("barrier mutations = %d, want 1", db.mutationCount())
			}
		},
	)
}

func TestExplicitRejectionsSkipSlowAlert(t *testing.T) {
	readyBridge := &InterfaceRow{Name: "br-mwan", Type: "internal", OpenFlow: new(1)}
	diagnostic := "unsupported interface options"

	t.Run(
		"ReconcileBridge returns Interface.error without slow alert or close",
		func(t *testing.T) {
			rejected := &InterfaceRow{Name: "p0", Type: "internal", Error: &diagnostic}
			status := bridgeStatus{revision: 1, interfaces: []*InterfaceRow{readyBridge, rejected}}
			db := newBridgeStatusDatabase(status)
			config := testBridgeConfig(ovsconfig.Port{
				Name: "p0",
				Type: "internal",
			})
			var alerts atomic.Int32
			alert := SlowAlert{
				OnSlow: func() { alerts.Add(1) },
			}

			err := ReconcileBridge(
				t.Context(),
				DatabaseClient{Client: db},
				config,
				alert,
				ReconcileHooks{},
			)
			if !errors.Is(err, ErrInterfaceRejected) || !strings.Contains(err.Error(), diagnostic) {
				t.Fatalf("ReconcileBridge returned %v, want ErrInterfaceRejected", err)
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
		"ReconcileBridge returns port renumbering error without slow alert or close",
		func(t *testing.T) {
			wrongPort := &InterfaceRow{
				Name:          "p0",
				Type:          "internal",
				OFPortRequest: new(42),
				OpenFlow:      new(2),
			}
			status := bridgeStatus{revision: 1, interfaces: []*InterfaceRow{readyBridge, wrongPort}}
			db := newBridgeStatusDatabase(status)
			port := ovsconfig.Port{Name: "p0", Type: "internal", OFPortRequest: new(42)}
			config := testBridgeConfig(port)
			var alerts atomic.Int32
			alert := SlowAlert{
				OnSlow: func() { alerts.Add(1) },
			}

			err := ReconcileBridge(
				t.Context(),
				DatabaseClient{Client: db},
				config,
				alert,
				ReconcileHooks{},
			)
			if !errors.Is(err, ErrRenumber) || !strings.Contains(err.Error(), "assigned 2") {
				t.Fatalf("ReconcileBridge returned %v, want ErrRenumber", err)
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
		"FinishStartupError returns MTU rejection without slow alert or close",
		func(t *testing.T) {
			db := newBridgeStatusDatabase()
			setupCtx, cancel := StartStartupTimeout(t.Context(), 3*time.Second)
			defer cancel()

			var alerts atomic.Int32
			onSlow := func() { alerts.Add(1) }
			err := FinishStartupError(
				t.Context(),
				setupCtx,
				DatabaseClient{Client: db},
				onSlow,
				ErrInterfaceMTU,
			)
			if !errors.Is(err, ErrInterfaceMTU) {
				t.Fatalf("FinishStartupError returned %v, want ErrInterfaceMTU", err)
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
