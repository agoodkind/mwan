package ovs

// These tests simulate OVS configuration revisions and interface states.
// Once OVS applies the requested revision, setup reports an explicit rejection
// with the interface name and switch diagnostic.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/model"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

type bridgeStatus struct {
	revision   int
	interfaces []*interfaceRow
}

type bridgeStatusDatabase struct {
	client.Client
	test           *testing.T
	statuses       []bridgeStatus
	switchReads    int
	interfaceReads int
	mutations      int
}

func (*bridgeStatusDatabase) Select(model.Model, ...any) ([]ovsdb.Operation, error) {
	return []ovsdb.Operation{{Op: ovsdb.OperationSelect}}, nil
}

func (db *bridgeStatusDatabase) Transact(
	_ context.Context,
	operations ...ovsdb.Operation,
) ([]ovsdb.OperationResult, error) {
	results := make([]ovsdb.OperationResult, len(operations))
	for _, op := range operations {
		if op.Op == ovsdb.OperationMutate {
			db.mutations++
		}
	}

	return results, nil
}

func (db *bridgeStatusDatabase) GetSelectResults(
	_ []ovsdb.Operation,
	_ []ovsdb.OperationResult,
	target any,
) error {
	db.test.Helper()

	switch rows := target.(type) {
	case *[]*switchRow:
		if db.switchReads >= len(db.statuses) {
			db.test.Fatal("OVS readiness polled after the final switch status")
		}

		status := db.statuses[db.switchReads]
		db.switchReads++
		*rows = []*switchRow{{UUID: "switch", CurrentConfig: status.revision}}
	case *[]*interfaceRow:
		db.interfaceReads++
		*rows = db.statuses[db.switchReads-1].interfaces
	default:
		db.test.Fatalf("unexpected OVS status type %T", rows)
	}

	return nil
}

func TestWaitForRequestedPortNumber(t *testing.T) {
	device := &interfaceRow{Name: "wan", Type: "internal", OFPortRequest: new(42), OpenFlow: new(1)}
	db := &bridgeStatusDatabase{
		test: t,
		statuses: []bridgeStatus{
			{revision: 1, interfaces: []*interfaceRow{device}},
		},
	}
	poll := make(chan time.Time)
	close(poll)
	err := waitForPorts(
		t.Context(),
		databaseClient{Client: db},
		switchRow{UUID: "switch", NextConfig: 1},
		[]ovsconfig.Port{{Name: "wan", Type: "internal", OFPortRequest: new(42)}},
		poll,
		nil,
		nil,
	)
	if !errors.Is(err, errRenumber) || !strings.Contains(err.Error(), "assigned 1") {
		t.Fatalf("expected rejection of the unexpected port number, got %v", err)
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
			db := &bridgeStatusDatabase{
				test: t,
				statuses: []bridgeStatus{
					status(1, new(1500), new(1600)),
					status(1, new(1600), nil),
					status(1, new(1600), new(1500)),
					status(2, new(1600), new(1600)),
				},
			}
			poll := make(chan time.Time)
			close(poll)
			err := waitForPorts(
				t.Context(),
				databaseClient{Client: db},
				switchRow{UUID: "switch", NextConfig: 1},
				[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
				poll,
				nil,
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}

			if db.mutations != 1 {
				t.Fatalf("barrier mutations = %d, want 1", db.mutations)
			}

			if db.interfaceReads != 3 {
				t.Fatalf("read interface status %d times, want 3", db.interfaceReads)
			}
		},
	)

	t.Run(
		"converges on revision 3 after second barrier mutate",
		func(t *testing.T) {
			db := &bridgeStatusDatabase{
				test: t,
				statuses: []bridgeStatus{
					status(1, new(1600), new(1500)),
					status(2, new(1600), new(1500)),
					status(3, new(1600), new(1600)),
				},
			}
			poll := make(chan time.Time)
			close(poll)
			err := waitForPorts(
				t.Context(),
				databaseClient{Client: db},
				switchRow{UUID: "switch", NextConfig: 1},
				[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
				poll,
				nil,
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}

			if db.mutations != 2 {
				t.Fatalf("barrier mutations = %d, want 2", db.mutations)
			}

			if db.interfaceReads != 3 {
				t.Fatalf("read interface status %d times, want 3", db.interfaceReads)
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
				db := &bridgeStatusDatabase{
					test: t,
					statuses: []bridgeStatus{
						status(1, new(1600), test.actual),
						status(2, new(1600), test.actual),
						status(3, new(1600), test.actual),
					},
				}
				poll := make(chan time.Time)
				close(poll)
				err := waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: 1},
					[]ovsconfig.Port{{Name: "p0", Type: "doca", MTU: new(1600)}},
					poll,
					nil,
					nil,
				)
				if !errors.Is(err, errInterfaceMTU) || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected immediate errInterfaceMTU, got %v", err)
				}

				if db.mutations != 2 {
					t.Fatalf("barrier mutations = %d, want 2", db.mutations)
				}

				if db.interfaceReads != 3 {
					t.Fatalf("read interface status %d times, want 3", db.interfaceReads)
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
				db := &bridgeStatusDatabase{test: t, statuses: test.statuses}
				poll := make(chan time.Time)
				close(poll)

				err := waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: requestedRevision},
					ports,
					poll,
					nil,
					nil,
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

				if db.interfaceReads != test.interfaceReads {
					t.Errorf(
						"read interface status %d times, want %d",
						db.interfaceReads,
						test.interfaceReads,
					)
				}
			},
		)
	}
}

func TestWaitForPortsSlowAlertContinuesUntilOVSReports(t *testing.T) {
	const requestedRevision = 2
	ready := &interfaceRow{Name: "p0", Type: "internal", OpenFlow: new(1)}
	ports := []ovsconfig.Port{{Name: "p0", Type: "internal"}}

	t.Run(
		"fires alert once after startup timeout and finishes when OVS reports",
		func(t *testing.T) {
			db := &bridgeStatusDatabase{
				test: t,
				statuses: []bridgeStatus{
					{revision: requestedRevision - 1, interfaces: nil},
					{revision: requestedRevision, interfaces: []*interfaceRow{ready}},
				},
			}
			poll := make(chan time.Time)
			slowTick := make(chan time.Time, 1)
			alerted := make(chan struct{}, 2)
			var gotTimeout time.Duration
			alert := slowAlert{
				after: func(timeout time.Duration) <-chan time.Time {
					gotTimeout = timeout

					return slowTick
				},
				onSlow: func() {
					alerted <- struct{}{}
				},
			}
			slow := alert.start(3 * time.Second)
			done := make(chan error, 1)

			go func() {
				done <- waitForPorts(
					t.Context(),
					databaseClient{Client: db},
					switchRow{UUID: "switch", NextConfig: requestedRevision},
					ports,
					poll,
					&slow,
					alert.onSlow,
				)
			}()

			slowTick <- time.Unix(1_700_000_003, 0)
			<-alerted

			select {
			case err := <-done:
				t.Fatalf("waitForPorts exited on slow alert with %v, want continued polling", err)
			default:
			}

			poll <- time.Unix(1_700_000_004, 0)
			if err := <-done; err != nil {
				t.Fatalf("waitForPorts returned %v after late OVS report, want nil", err)
			}

			if gotTimeout != 3*time.Second {
				t.Fatalf("slow alert timeout = %v, want 3s", gotTimeout)
			}

			if len(alerted) != 0 {
				t.Fatalf("slow alert fired %d extra times, want 0", len(alerted))
			}

			if db.interfaceReads != 1 {
				t.Fatalf("read interface status %d times, want 1", db.interfaceReads)
			}
		},
	)

	t.Run(
		"does not fire alert when OVS reports before startup timeout",
		func(t *testing.T) {
			db := &bridgeStatusDatabase{
				test: t,
				statuses: []bridgeStatus{
					{revision: requestedRevision, interfaces: []*interfaceRow{ready}},
				},
			}
			poll := make(chan time.Time)
			slowTick := make(chan time.Time)
			alertCount := 0
			alert := slowAlert{
				after: func(time.Duration) <-chan time.Time {
					return slowTick
				},
				onSlow: func() {
					alertCount++
				},
			}
			slow := alert.start(3 * time.Second)

			err := waitForPorts(
				t.Context(),
				databaseClient{Client: db},
				switchRow{UUID: "switch", NextConfig: requestedRevision},
				ports,
				poll,
				&slow,
				alert.onSlow,
			)
			if err != nil {
				t.Fatalf("waitForPorts returned %v, want nil", err)
			}

			if alertCount != 0 {
				t.Fatalf("slow alert fired %d times, want 0", alertCount)
			}
		},
	)
}
