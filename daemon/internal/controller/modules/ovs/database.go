package ovs

// Bridge setup uses this OVSDB client to write configuration. Bridge setup
// and OpenFlow installation use its row models to follow references from a
// bridge to its ports and from each port to its interfaces.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"syscall"

	"github.com/ovn-kubernetes/libovsdb/cache"
	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/model"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
)

const (
	ownerKey   = "mwan-owner"
	ownerValue = "mwan"
)

type databaseClient struct {
	client.Client
}

type switchRow struct {
	UUID          string            `ovsdb:"_uuid"`
	Bridges       []string          `ovsdb:"bridges"`
	OtherConfig   map[string]string `ovsdb:"other_config"`
	DatapathTypes []string          `ovsdb:"datapath_types"`
	CurrentConfig int               `ovsdb:"cur_cfg"`
	NextConfig    int               `ovsdb:"next_cfg"`
}

type bridgeRow struct {
	UUID         string            `ovsdb:"_uuid"`
	Name         string            `ovsdb:"name"`
	DatapathType string            `ovsdb:"datapath_type"`
	FailMode     *string           `ovsdb:"fail_mode"`
	Ports        []string          `ovsdb:"ports"`
	ExternalIDs  map[string]string `ovsdb:"external_ids"`
	Controllers  []string          `ovsdb:"controller"`
	Protocols    []string          `ovsdb:"protocols"`
	DatapathID   *string           `ovsdb:"datapath_id"`
}

type portRow struct {
	UUID        string            `ovsdb:"_uuid"`
	Name        string            `ovsdb:"name"`
	Interfaces  []string          `ovsdb:"interfaces"`
	ExternalIDs map[string]string `ovsdb:"external_ids"`
}

type interfaceRow struct {
	UUID          string            `ovsdb:"_uuid"`
	Name          string            `ovsdb:"name"`
	Type          string            `ovsdb:"type"`
	Options       map[string]string `ovsdb:"options"`
	ExternalIDs   map[string]string `ovsdb:"external_ids"`
	BFD           map[string]string `ovsdb:"bfd"`
	BFDStatus     map[string]string `ovsdb:"bfd_status"`
	MTURequest    *int              `ovsdb:"mtu_request"`
	MTU           *int              `ovsdb:"mtu"`
	OpenFlow      *int              `ovsdb:"ofport"`
	OFPortRequest *int              `ovsdb:"ofport_request"`
	Error         *string           `ovsdb:"error"`
}

func connect(ctx context.Context, socket string) (databaseClient, error) {
	database, err := model.NewClientDBModel(
		"Open_vSwitch",
		map[string]model.Model{
			"Open_vSwitch": new(switchRow),
			"Bridge":       new(bridgeRow),
			"Port":         new(portRow),
			"Interface":    new(interfaceRow),
		},
	)
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB model creation failed", "err", err)

		return databaseClient{}, fmt.Errorf("define OVSDB client model: %w", err)
	}

	connection, err := client.NewOVSDBClient(database, client.WithEndpoint("unix:"+socket))
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB client creation failed", "socket", socket, "err", err)

		return databaseClient{}, fmt.Errorf("configure OVSDB client: %w", err)
	}

	stopClose := closeOnContextDone(ctx, connection)
	defer stopClose()

	if err := connection.Connect(ctx); err != nil {
		connection.Close()
		err = contextFailure(ctx, err)
		slog.ErrorContext(ctx, "OVSDB connection failed", "socket", socket, "err", err)

		return databaseClient{}, fmt.Errorf("connect to OVSDB socket %s: %w", socket, err)
	}

	monitor := connection.NewMonitor()
	monitor.Tables = monitoredTables(database)
	if _, err := connection.Monitor(ctx, monitor); err != nil {
		connection.Close()
		err = contextFailure(ctx, err)
		slog.ErrorContext(ctx, "OVSDB monitor failed", "socket", socket, "err", err)

		return databaseClient{}, fmt.Errorf("monitor OVSDB: %w", err)
	}

	if !stopClose() {
		connection.Close()
		err := context.Cause(ctx)
		slog.ErrorContext(ctx, "OVSDB connection canceled", "socket", socket, "err", err)

		return databaseClient{}, fmt.Errorf("connect to OVSDB socket %s: %w", socket, err)
	}

	return databaseClient{Client: connection}, nil
}

// OVSDB can send a statistics update alongside an MTU change. libovsdb rejects
// the entire modification if any column lacks a corresponding model field.
func monitoredTables(database model.ClientDBModel) []client.TableMonitor {
	tables := make([]client.TableMonitor, 0, len(database.Types()))

	for table, row := range database.Types() {
		var columns []string

		for field := range row.Elem().Fields() {
			// OVSDB supplies the row UUID as the key of each update.
			if column := field.Tag.Get("ovsdb"); column != "" && column != "_uuid" {
				columns = append(columns, column)
			}
		}

		tables = append(tables, client.TableMonitor{Table: table, Fields: columns})
	}

	return tables
}

// Subscribe to libovsdb cache updates with a capacity-1 channel.
// Readiness loops wake on monitor events without blocking the cache worker.
func watchCacheChanges(database client.Client) <-chan struct{} {
	if database == nil {
		return nil
	}

	tableCache := database.Cache()
	if tableCache == nil {
		return nil
	}

	changes := make(chan struct{}, 1)
	notify := func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	}

	handler := &cache.EventHandlerFuncs{
		AddFunc: func(string, model.Model) {
			notify()
		},
		UpdateFunc: func(string, model.Model, model.Model) {
			notify()
		},
		DeleteFunc: func(string, model.Model) {
			notify()
		},
	}
	tableCache.AddEventHandler(handler)

	return changes
}

func disconnectNotify(database client.Client) <-chan struct{} {
	if database == nil {
		return nil
	}

	return database.DisconnectNotify()
}

func closeDatabase(database client.Client) {
	if database != nil {
		database.Close()
	}
}

func closeOnContextDone(ctx context.Context, database client.Client) func() bool {
	if database == nil {
		return func() bool { return true }
	}

	return context.AfterFunc(ctx, database.Close)
}

func contextFailure(ctx context.Context, err error) error {
	if ctx.Err() == nil {
		return err
	}

	cause := context.Cause(ctx)
	if !errors.Is(err, cause) {
		slog.WarnContext(
			ctx,
			"OVSDB operation ended after context failure",
			"cause",
			cause,
			"err",
			err,
		)

		return errors.Join(cause, err)
	}

	return err
}

func isSocketCloseError(err error) bool {
	return errors.Is(err, client.ErrNotConnected) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

func transact(ctx context.Context, database databaseClient, operations []ovsdb.Operation) error {
	results, err := database.Transact(ctx, operations...)
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB write failed", "err", err)

		return fmt.Errorf("write OVSDB configuration: %w", err)
	}

	failures, err := ovsdb.CheckOperationResults(results, operations)
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB rejected configuration", "err", err, "failures", failures)

		return fmt.Errorf("OVSDB rejected configuration changes: %w (%v)", err, failures)
	}

	return nil
}

type statusRow interface {
	switchRow | interfaceRow | bridgeRow | portRow
}

func readRows[Row statusRow](ctx context.Context, database databaseClient, target *[]*Row) error {
	operations, results, err := selectRows(ctx, database, new(Row))
	if err != nil {
		return err
	}

	*target, err = decodeRows[Row](ctx, database, operations, results)

	return err
}

func decodeRows[Row statusRow](
	ctx context.Context,
	database databaseClient,
	operations []ovsdb.Operation,
	results []ovsdb.OperationResult,
) ([]*Row, error) {
	var rows []*Row
	if err := database.GetSelectResults(operations, results, &rows); err != nil {
		slog.ErrorContext(ctx, "OVSDB result decoding failed", "err", err)

		return nil, fmt.Errorf("decode OVSDB select results: %w", err)
	}

	return rows, nil
}

func selectRows(
	ctx context.Context,
	database databaseClient,
	rows ...model.Model,
) ([]ovsdb.Operation, []ovsdb.OperationResult, error) {
	var operations []ovsdb.Operation

	for _, row := range rows {
		selection, err := database.Select(row)
		if err != nil {
			slog.ErrorContext(ctx, "OVSDB select preparation failed", "err", err)

			return nil, nil, fmt.Errorf("prepare OVSDB select: %w", err)
		}

		operations = append(operations, selection...)
	}

	results, err := database.Transact(ctx, operations...)
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB select failed", "err", err)

		return nil, nil, fmt.Errorf("read OVSDB rows: %w", err)
	}

	if _, err := ovsdb.CheckOperationResults(results, operations); err != nil {
		slog.ErrorContext(ctx, "OVSDB rejected select", "err", err)

		return nil, nil, fmt.Errorf("OVSDB rejected a select operation: %w", err)
	}

	return operations, results, nil
}
