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
}

func (*bridgeStatusDatabase) Select(model.Model, ...any) ([]ovsdb.Operation, error) {
	return []ovsdb.Operation{{Op: ovsdb.OperationSelect}}, nil
}

func (*bridgeStatusDatabase) Transact(
	context.Context,
	...ovsdb.Operation,
) ([]ovsdb.OperationResult, error) {
	return []ovsdb.OperationResult{{}}, nil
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
	)
	if !errors.Is(err, errRenumber) || !strings.Contains(err.Error(), "assigned 1") {
		t.Fatalf("expected rejection of the unexpected port number, got %v", err)
	}
}

func TestWaitForPortMTU(t *testing.T) {
	status := func(request, actual *int) bridgeStatus {
		return bridgeStatus{
			revision: 1,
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
	db := &bridgeStatusDatabase{
		test: t,
		statuses: []bridgeStatus{
			status(new(1500), new(1600)),
			status(new(1600), nil),
			status(new(1600), new(1500)),
			status(new(1600), new(1600)),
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
	)
	if err != nil {
		t.Fatal(err)
	}

	if db.interfaceReads != len(db.statuses) {
		t.Fatal("setup reported readiness before the requested and actual MTUs matched")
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
