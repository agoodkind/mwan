package ovsdb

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
	"sync"
	"syscall"
	"time"

	"github.com/ovn-kubernetes/libovsdb/cache"
	"github.com/ovn-kubernetes/libovsdb/client"
	"github.com/ovn-kubernetes/libovsdb/model"
	"github.com/ovn-kubernetes/libovsdb/ovsdb"
)

const (
	ownerKey               = "mwan-owner"
	ownerValue             = "mwan"
	ovsdbReconnectTimeout  = 5 * time.Second
	ovsdbInactivityTimeout = 10 * time.Second
	ovsdbBackoffInitial    = 100 * time.Millisecond
	ovsdbBackoffMax        = 5 * time.Second
	ovsdbBackoffMultiplier = 2
)

// DatabaseClient wraps a libovsdb client with an optional shared-lifecycle
// flag and a cache event fan-out watcher.
type DatabaseClient struct {
	client.Client

	Shared  bool
	watcher *cacheWatcher
}

type ovsdbBackoff struct {
	mu      sync.Mutex
	initial time.Duration
	max     time.Duration
	current time.Duration
}

// openVSwitchTable is the root Open vSwitch table identifier in OVSDB.
const openVSwitchTable = "Open_vSwitch"

// NewOVSDBBackoff constructs a jitter-free exponential backoff timer for OVSDB
// reconnects.
var NewOVSDBBackoff = newOVSDBBackoff

func newOVSDBBackoff(initial, maxWait time.Duration) *ovsdbBackoff {
	return &ovsdbBackoff{
		mu:      sync.Mutex{},
		initial: initial,
		max:     maxWait,
		current: initial,
	}
}

func (b *ovsdbBackoff) NextBackOff() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	wait := b.current
	next := wait * ovsdbBackoffMultiplier
	if next > b.max || next <= 0 {
		next = b.max
	}

	b.current = next

	return wait
}

func (b *ovsdbBackoff) Reset() {
	b.mu.Lock()
	b.current = b.initial
	b.mu.Unlock()
}

type cacheWatcher struct {
	mu          sync.Mutex
	nextID      uint64
	subscribers map[uint64]chan struct{}
}

func newCacheWatcher(database client.Client) *cacheWatcher {
	if database == nil {
		return nil
	}

	tableCache := database.Cache()
	if tableCache == nil {
		return nil
	}

	watcher := &cacheWatcher{
		mu:          sync.Mutex{},
		nextID:      0,
		subscribers: make(map[uint64]chan struct{}),
	}
	notify := func() {
		watcher.mu.Lock()
		for _, events := range watcher.subscribers {
			select {
			case events <- struct{}{}:
			default:
			}
		}

		watcher.mu.Unlock()
	}

	tableCache.AddEventHandler(&cache.EventHandlerFuncs{
		AddFunc:    func(string, model.Model) { notify() },
		UpdateFunc: func(string, model.Model, model.Model) { notify() },
		DeleteFunc: func(string, model.Model) { notify() },
	})

	return watcher
}

func (w *cacheWatcher) subscribe() (<-chan struct{}, func()) {
	events := make(chan struct{}, 1)
	w.mu.Lock()
	w.nextID++
	subscriberID := w.nextID
	w.subscribers[subscriberID] = events
	w.mu.Unlock()

	return events, func() {
		w.mu.Lock()
		delete(w.subscribers, subscriberID)
		w.mu.Unlock()
	}
}

// SwitchRow represents a row from the Open_vSwitch table.
type SwitchRow struct {
	UUID          string            `ovsdb:"_uuid"`
	Bridges       []string          `ovsdb:"bridges"`
	OtherConfig   map[string]string `ovsdb:"other_config"`
	DatapathTypes []string          `ovsdb:"datapath_types"`
	CurrentConfig int               `ovsdb:"cur_cfg"`
	NextConfig    int               `ovsdb:"next_cfg"`
}

// BridgeRow represents a row from the Bridge table.
type BridgeRow struct {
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

// PortRow represents a row from the Port table.
type PortRow struct {
	UUID        string            `ovsdb:"_uuid"`
	Name        string            `ovsdb:"name"`
	Interfaces  []string          `ovsdb:"interfaces"`
	ExternalIDs map[string]string `ovsdb:"external_ids"`
}

// InterfaceRow represents a row from the Interface table.
type InterfaceRow struct {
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

// Connect opens and monitors an OVSDB connection over socket.
//
// What it does:
//  1. Builds the Open_vSwitch client model and connects
//     to socket.
//  2. Starts table monitors so local reads stay current.
//
// Example:
//
//	"unix:/run/openvswitch/db.sock" -> DatabaseClient
func Connect(ctx context.Context, socket string) (DatabaseClient, error) {
	database, err := model.NewClientDBModel(
		openVSwitchTable,
		map[string]model.Model{
			openVSwitchTable: new(SwitchRow),
			"Bridge":         new(BridgeRow),
			"Port":           new(PortRow),
			"Interface":      new(InterfaceRow),
		},
	)
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB model creation failed", "err", err)

		return DatabaseClient{}, fmt.Errorf("define OVSDB client model: %w", err)
	}

	reconnectBackoff := newOVSDBBackoff(ovsdbBackoffInitial, ovsdbBackoffMax)
	connection, err := client.NewOVSDBClient(
		database,
		client.WithEndpoint("unix:"+socket),
		client.WithReconnect(ovsdbReconnectTimeout, reconnectBackoff),
		client.WithInactivityCheck(ovsdbInactivityTimeout, ovsdbReconnectTimeout, reconnectBackoff),
	)
	if err != nil {
		slog.ErrorContext(ctx, "OVSDB client creation failed", "socket", socket, "err", err)

		return DatabaseClient{}, fmt.Errorf("configure OVSDB client: %w", err)
	}

	stopClose := CloseOnContextDone(
		ctx,
		DatabaseClient{Client: connection, Shared: false, watcher: nil},
	)
	defer stopClose()

	if err := connection.Connect(ctx); err != nil {
		connection.Close()
		err = ContextFailure(ctx, err)
		slog.ErrorContext(ctx, "OVSDB connection failed", "socket", socket, "err", err)

		return DatabaseClient{}, fmt.Errorf("connect to OVSDB socket %s: %w", socket, err)
	}

	monitor := connection.NewMonitor()
	monitor.Tables = monitoredTables(database)
	if _, err := connection.Monitor(ctx, monitor); err != nil {
		connection.Close()
		err = ContextFailure(ctx, err)
		slog.ErrorContext(ctx, "OVSDB monitor failed", "socket", socket, "err", err)

		return DatabaseClient{}, fmt.Errorf("monitor OVSDB: %w", err)
	}

	if !stopClose() {
		connection.Close()
		err := context.Cause(ctx)
		slog.ErrorContext(ctx, "OVSDB connection canceled", "socket", socket, "err", err)

		return DatabaseClient{}, fmt.Errorf("connect to OVSDB socket %s: %w", socket, err)
	}

	return DatabaseClient{
		Client:  connection,
		Shared:  false,
		watcher: newCacheWatcher(connection),
	}, nil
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

// WatchCacheChanges subscribes to libovsdb cache updates with a capacity-1
// channel.
// Readiness loops wake on monitor events without blocking the cache worker.
//
// What it does:
//  1. Registers a non-blocking notification channel on
//     the database cache watcher.
//  2. Returns the channel and an unsubscribe callback.
//
// Example:
//
//	cache row updated -> channel receives signal
func WatchCacheChanges(database DatabaseClient) (<-chan struct{}, func()) {
	if database.watcher != nil {
		return database.watcher.subscribe()
	}

	if database.Client == nil {
		return nil, func() {}
	}

	tableCache := database.Cache()
	if tableCache == nil {
		return nil, func() {}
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

	return changes, func() {}
}

// DisconnectNotify returns the client disconnect channel or nil when database
// is nil.
//
// What it does:
//  1. Returns database.DisconnectNotify() when database
//     is non-nil, otherwise nil.
//
// Example:
//
//	nil client -> nil channel
func DisconnectNotify(database client.Client) <-chan struct{} {
	if database == nil {
		return nil
	}

	return database.DisconnectNotify()
}

// CloseDatabase closes non-shared OVSDB clients.
//
// What it does:
//  1. Closes database.Client when database is non-nil
//     and not marked shared.
//
// Example:
//
//	dedicated client -> closed cleanly
func CloseDatabase(database DatabaseClient) {
	if database.Client != nil && !database.Shared {
		database.Close()
	}
}

// CloseOnContextDone closes a non-shared client when ctx is canceled.
//
// What it does:
//  1. Registers a context stop callback that closes
//     database when ctx ends.
//
// Example:
//
//	canceled ctx -> database socket closed
func CloseOnContextDone(ctx context.Context, database DatabaseClient) func() bool {
	if database.Client == nil || database.Shared {
		return func() bool { return true }
	}

	return context.AfterFunc(ctx, database.Close)
}

// ContextFailure joins the context cause when ctx has already ended.
//
// What it does:
//  1. Returns err joined with [context.Cause] when
//     ctx is done.
//
// Example:
//
//	canceled ctx with read error -> joined error
func ContextFailure(ctx context.Context, err error) error {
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

// IsSocketCloseError reports whether err indicates a closed OVSDB socket.
//
// What it does:
//  1. Checks err for EOF, closed network connection, or
//     broken pipe failures.
//
// Example:
//
//	io.EOF -> true
func IsSocketCloseError(err error) bool {
	return errors.Is(err, client.ErrNotConnected) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

// Transact executes OVSDB operations and verifies every operation result.
//
// What it does:
//  1. Sends operations through database and returns an
//     error when any result reports failure.
//
// Example:
//
//	rejected bridge mutation -> error
func Transact(ctx context.Context, database DatabaseClient, operations []ovsdb.Operation) error {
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

// StatusRow constrains the OVSDB row models supported by ReadRows and
// DecodeRows.
type StatusRow interface {
	SwitchRow | InterfaceRow | BridgeRow | PortRow
}

// ReadRows selects and decodes all rows of type Row from database.
//
// What it does:
//  1. Executes an OVSDB select for Row and decodes all
//     matching rows into target.
//
// Example:
//
//	read Bridge rows -> []*BridgeRow
func ReadRows[Row StatusRow](ctx context.Context, database DatabaseClient, target *[]*Row) error {
	operations, results, err := SelectRows(ctx, database, new(Row))
	if err != nil {
		return err
	}

	*target, err = DecodeRows[Row](ctx, database, operations, results)

	return err
}

// DecodeRows decodes OVSDB select results into a slice of Row pointers.
//
// What it does:
//  1. Maps raw OVSDB select result rows into typed Row
//     structs using the table mapper.
//
// Example:
//
//	two raw Bridge rows -> []*BridgeRow length 2
func DecodeRows[Row StatusRow](
	ctx context.Context,
	database DatabaseClient,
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

// SelectRows builds and executes OVSDB select operations for rows.
//
// What it does:
//  1. Issues an OVSDB select operation for the named
//     table and returns the raw results.
//
// Example:
//
//	select "Bridge" -> []ovsdb.OperationResult
func SelectRows(
	ctx context.Context,
	database DatabaseClient,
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
