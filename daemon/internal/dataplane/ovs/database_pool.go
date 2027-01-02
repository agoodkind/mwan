package ovs

import (
	"context"

	"goodkind.io/mwan/daemon/internal/backends/ovsdb"
)

func (m *module) acquireDatabase(ctx context.Context, socket string) (ovsdb.DatabaseClient, error) {
	m.ovsdbMu.Lock()
	defer m.ovsdbMu.Unlock()

	if m.ovsdbClient.Client != nil && m.ovsdbSocket == socket {
		return m.ovsdbClient, nil
	}

	var empty ovsdb.DatabaseClient
	if m.ovsdbClient.Client != nil {
		m.ovsdbClient.Close()
		m.ovsdbClient = empty
		m.ovsdbSocket = ""
	}

	dial := m.connectDB
	if dial == nil {
		dial = ovsdb.Connect
	}

	database, err := dial(ctx, socket)
	if err != nil {
		return empty, err
	}

	database.Shared = true
	m.ovsdbClient = database
	m.ovsdbSocket = socket

	return database, nil
}

func (m *module) closeModuleDatabase() {
	var empty ovsdb.DatabaseClient

	m.ovsdbMu.Lock()
	database := m.ovsdbClient
	m.ovsdbClient = empty
	m.ovsdbSocket = ""
	m.ovsdbMu.Unlock()

	if database.Client != nil {
		database.Close()
	}
}
