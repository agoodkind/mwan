package ovs

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/ovn-kubernetes/libovsdb/cache"
	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/model"
	libovsdb "github.com/ovn-kubernetes/libovsdb/ovsdb"
)

type fakeConditionalAPI struct {
	client.ConditionalAPI
}

func (fakeConditionalAPI) Wait(
	libovsdb.WaitCondition,
	*int,
	model.Model,
	...any,
) ([]libovsdb.Operation, error) {
	return []libovsdb.Operation{{Op: libovsdb.OperationWait}}, nil
}

func (fakeConditionalAPI) Update(model.Model, ...any) ([]libovsdb.Operation, error) {
	return []libovsdb.Operation{{Op: libovsdb.OperationUpdate}}, nil
}

type bridgeStatus struct {
	revision   int
	interfaces []*interfaceRow
}

type bridgeStatusDatabase struct {
	client.Client
	mu          sync.Mutex
	statuses    []bridgeStatus
	switchReads int
	closes      int
	closeOnce   sync.Once
	closedCh    chan struct{}
}

func newBridgeStatusDatabase(statuses ...bridgeStatus) *bridgeStatusDatabase {
	return &bridgeStatusDatabase{
		statuses: statuses,
		closedCh: make(chan struct{}),
	}
}

func (*bridgeStatusDatabase) Cache() *cache.TableCache {
	return nil
}

func (db *bridgeStatusDatabase) Close() {
	db.mu.Lock()
	db.closes++
	db.mu.Unlock()
	db.closeOnce.Do(func() { close(db.closedCh) })
}

func (db *bridgeStatusDatabase) closeCount() int {
	db.mu.Lock()
	defer db.mu.Unlock()

	return db.closes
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

func (*bridgeStatusDatabase) DisconnectNotify() chan struct{} {
	return nil
}

func (*bridgeStatusDatabase) Where(...model.Model) client.ConditionalAPI {
	return fakeConditionalAPI{}
}

func (*bridgeStatusDatabase) Create(...model.Model) ([]libovsdb.Operation, error) {
	return []libovsdb.Operation{{Op: libovsdb.OperationInsert}}, nil
}

func (*bridgeStatusDatabase) Select(model.Model, ...any) ([]libovsdb.Operation, error) {
	return []libovsdb.Operation{{Op: libovsdb.OperationSelect}}, nil
}

func (*bridgeStatusDatabase) Transact(
	_ context.Context,
	operations ...libovsdb.Operation,
) ([]libovsdb.OperationResult, error) {
	return make([]libovsdb.OperationResult, len(operations)), nil
}

func (db *bridgeStatusDatabase) GetSelectResults(
	_ []libovsdb.Operation,
	_ []libovsdb.OperationResult,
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
	case *[]*interfaceRow:
		*rows = db.statuses[db.switchReads-1].interfaces
	default:
		return fmt.Errorf("unexpected OVS status type %T", rows)
	}

	return nil
}
