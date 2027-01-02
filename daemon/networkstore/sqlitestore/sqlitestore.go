// Package sqlitestore implements
// networkstore.Backend and networkstore.Writer
// backed by a local SQLite database file.
//
// Each Save appends a new immutable revision
// row to the network_configs table so early-boot
// commands and mwan-daemon read the latest
// validated document without a database server.
//
// Example:
//
//	path: "/var/lib/mwan/network.db" -> backend: "sqlite"
package sqlitestore

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"goodkind.io/mwan/daemon/networkstore"
)

const (
	backendName         = "sqlite"
	driverName          = "sqlite"
	defaultPollInterval = time.Second
	watchBufSize        = 4
	integrityOK         = "ok"
)

var (
	// ErrCorruptDatabase reports a SQLite file
	// that fails quick_check or row digest
	// verification.
	ErrCorruptDatabase = errors.New("sqlitestore: database is corrupt or unreadable")

	errEmptyPath  = errors.New("sqlitestore: database path is required")
	errWatchPanic = errors.New("sqlitestore: watch loop panic")
)

//go:embed sql/schema.sql
var schemaSQL string

//go:embed sql/integrity_check.sql
var integrityCheckSQL string

//go:embed sql/load_latest.sql
var loadLatestSQL string

//go:embed sql/latest_revision.sql
var latestRevisionSQL string

//go:embed sql/save_revision.sql
var saveRevisionSQL string

// Options configures how OpenWithOptions opens
// and watches a SQLite network store.
type Options struct {
	Path            string
	CreateIfMissing bool
	PollInterval    time.Duration
	WatchTicks      <-chan time.Time
}

// Store reads, writes, and watches versioned
// network documents in a local SQLite file.
type Store struct {
	path         string
	db           *sql.DB
	pollInterval time.Duration
	watchTicks   <-chan time.Time
}

// Open opens an existing SQLite network store
// at path and verifies database integrity.
//
// Missing or damaged files fail loudly instead
// of creating an empty fallback database.
//
// Example:
//
//	/var/lib/mwan/network.db -> backend "sqlite"
func Open(ctx context.Context, path string) (*Store, error) {
	return OpenWithOptions(
		ctx,
		Options{
			Path:            path,
			CreateIfMissing: false,
			PollInterval:    defaultPollInterval,
			WatchTicks:      nil,
		},
	)
}

// OpenOrCreate opens a SQLite network store at
// path, creating the database file and schema
// when absent.
//
// Example:
//
//	/var/lib/mwan/network.db -> initialized backend "sqlite"
func OpenOrCreate(ctx context.Context, path string) (*Store, error) {
	return OpenWithOptions(
		ctx,
		Options{
			Path:            path,
			CreateIfMissing: true,
			PollInterval:    defaultPollInterval,
			WatchTicks:      nil,
		},
	)
}

// OpenWithOptions opens a SQLite network store
// with explicit creation and watch settings.
//
// When CreateIfMissing is false, a missing file
// wraps both [os.ErrNotExist] and
// networkstore.ErrNotFound.
//
// Example:
//
//	Options{Path: "/var/lib/mwan/network.db", CreateIfMissing: false}
func OpenWithOptions(ctx context.Context, opts Options) (*Store, error) {
	cleaned := filepath.Clean(opts.Path)
	if opts.Path == "" || cleaned == "." {
		slog.ErrorContext(ctx, "sqlitestore: missing database path", "err", errEmptyPath)

		return nil, errEmptyPath
	}

	if !opts.CreateIfMissing {
		if _, err := os.Stat(cleaned); err != nil {
			slog.ErrorContext(
				ctx,
				"sqlitestore: database file missing",
				"path",
				cleaned,
				"err",
				err,
			)

			if errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("open %s: %w: %w", cleaned, networkstore.ErrNotFound, err)
			}

			return nil, fmt.Errorf("open %s: %w", cleaned, err)
		}
	}

	database, err := sql.Open(driverName, cleaned)
	if err != nil {
		slog.ErrorContext(ctx, "sqlitestore: open driver failed", "path", cleaned, "err", err)

		return nil, fmt.Errorf("open %s: %w", cleaned, err)
	}

	database.SetMaxOpenConns(1)

	if err := verifyAndPrepareDB(ctx, database, cleaned, opts.CreateIfMissing); err != nil {
		_ = database.Close()

		return nil, err
	}

	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}

	return &Store{
		path:         cleaned,
		db:           database,
		pollInterval: pollInterval,
		watchTicks:   opts.WatchTicks,
	}, nil
}

func verifyAndPrepareDB(
	ctx context.Context,
	database *sql.DB,
	path string,
	createIfMissing bool,
) error {
	var result string
	if err := database.QueryRowContext(ctx, integrityCheckSQL).Scan(&result); err != nil {
		slog.ErrorContext(ctx, "sqlitestore: integrity check failed", "path", path, "err", err)

		return fmt.Errorf("open %s: %w: %w", path, ErrCorruptDatabase, err)
	}

	if !strings.EqualFold(strings.TrimSpace(result), integrityOK) {
		slog.ErrorContext(
			ctx,
			"sqlitestore: integrity check rejected database",
			"path",
			path,
			"result",
			result,
			"err",
			ErrCorruptDatabase,
		)

		return fmt.Errorf("open %s: %w", path, ErrCorruptDatabase)
	}

	if createIfMissing {
		if _, err := database.ExecContext(ctx, schemaSQL); err != nil {
			slog.ErrorContext(ctx, "sqlitestore: create schema failed", "path", path, "err", err)

			return fmt.Errorf("init schema %s: %w", path, err)
		}
	}

	return nil
}

// Name returns the backend identifier "sqlite".
//
// Example:
//
//	sqlite
func (*Store) Name() string {
	return backendName
}

// Source returns the configured SQLite database
// file path.
//
// Example:
//
//	/var/lib/mwan/network.db
func (s *Store) Source() string {
	return s.path
}

// Close closes the underlying SQLite database
// connection handle.
//
// Example:
//
//	nil
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		slog.Error("sqlitestore: close database failed", "path", s.path, "err", err)

		return fmt.Errorf("close %s: %w", s.path, err)
	}

	return nil
}

// Load reads the newest configuration revision
// from network_configs and verifies its SHA-256
// digest.
//
// Example:
//
//	Document{Revision: 3, Hash: "<64-char sha256>"}
func (s *Store) Load(ctx context.Context) (networkstore.Document, error) {
	var (
		revision   int64
		body       []byte
		storedHash string
	)

	err := s.db.QueryRowContext(ctx, loadLatestSQL).Scan(&revision, &body, &storedHash)
	if err != nil {
		slog.ErrorContext(ctx, "sqlitestore: load failed", "path", s.path, "err", err)

		if errors.Is(err, sql.ErrNoRows) {
			return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
				"load %s: %w",
				s.path,
				networkstore.ErrNotFound,
			)
		}

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"load %s: %w",
			s.path,
			err,
		)
	}

	computedHash := networkstore.SHA256Hex(body)
	if storedHash != "" && storedHash != computedHash {
		slog.ErrorContext(
			ctx,
			"sqlitestore: stored digest mismatch",
			"path",
			s.path,
			"revision",
			revision,
			"err",
			ErrCorruptDatabase,
		)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"load %s revision %d: %w",
			s.path,
			revision,
			ErrCorruptDatabase,
		)
	}

	return networkstore.Document{
		Data:     bytes.Clone(body),
		Hash:     computedHash,
		Revision: revision,
	}, nil
}

// Save inserts a new immutable revision row
// into network_configs inside a transaction and
// returns the saved Document with its revision.
//
// Example:
//
//	Document{Revision: 4, Hash: "<64-char sha256>"}
func (s *Store) Save(ctx context.Context, data []byte) (networkstore.Document, error) {
	copied := bytes.Clone(data)
	hash := networkstore.SHA256Hex(copied)
	createdAt := time.Now().UTC().Format(time.RFC3339Nano)

	txn, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		slog.ErrorContext(ctx, "sqlitestore: begin tx failed", "path", s.path, "err", err)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"save %s: %w",
			s.path,
			err,
		)
	}

	result, err := txn.ExecContext(ctx, saveRevisionSQL, copied, hash, createdAt)
	if err != nil {
		_ = txn.Rollback()
		slog.ErrorContext(ctx, "sqlitestore: insert revision failed", "path", s.path, "err", err)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"save %s: %w",
			s.path,
			err,
		)
	}

	revision, err := result.LastInsertId()
	if err != nil {
		_ = txn.Rollback()
		slog.ErrorContext(ctx, "sqlitestore: read revision id failed", "path", s.path, "err", err)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"save %s: %w",
			s.path,
			err,
		)
	}

	if err := txn.Commit(); err != nil {
		slog.ErrorContext(ctx, "sqlitestore: commit tx failed", "path", s.path, "err", err)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"save %s: %w",
			s.path,
			err,
		)
	}

	return networkstore.Document{
		Data:     copied,
		Hash:     hash,
		Revision: revision,
	}, nil
}

// Watch polls the newest revision in
// network_configs and emits a ChangeEvent each
// time a newer revision or digest is committed.
//
// Example:
//
//	ChangeEvent{Revision: 4, Hash: "<64-char sha256>"}
func (s *Store) Watch(ctx context.Context) (<-chan networkstore.ChangeEvent, error) {
	lastRev, lastHash, err := s.readLatestRevision(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		slog.ErrorContext(
			ctx,
			"sqlitestore: read initial revision failed",
			"path",
			s.path,
			"err",
			err,
		)

		return nil, fmt.Errorf("watch %s: %w", s.path, err)
	}

	events := make(chan networkstore.ChangeEvent, watchBufSize)

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(
					ctx,
					"sqlitestore: watch loop panic",
					"path",
					s.path,
					"err",
					fmt.Errorf("%w: %v", errWatchPanic, recovered),
				)
			}
		}()

		s.runWatchLoop(ctx, lastRev, lastHash, events)
	}()

	return events, nil
}

func (s *Store) readLatestRevision(ctx context.Context) (int64, string, error) {
	var (
		revision int64
		hash     string
	)

	err := s.db.QueryRowContext(ctx, latestRevisionSQL).Scan(&revision, &hash)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			slog.WarnContext(
				ctx,
				"sqlitestore: query latest revision failed",
				"path",
				s.path,
				"err",
				err,
			)
		}

		return 0, "", fmt.Errorf("query latest revision %s: %w", s.path, err)
	}

	return revision, hash, nil
}

func (s *Store) runWatchLoop(
	ctx context.Context,
	lastRev int64,
	lastHash string,
	events chan<- networkstore.ChangeEvent,
) {
	defer close(events)

	ticks := s.watchTicks
	if ticks == nil {
		ticker := time.NewTicker(s.pollInterval)
		defer ticker.Stop()

		ticks = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-ticks:
			if !ok {
				return
			}

			rev, hash, err := s.readLatestRevision(ctx)
			if err != nil || (rev == lastRev && hash == lastHash) {
				continue
			}

			lastRev = rev
			lastHash = hash

			select {
			case events <- networkstore.ChangeEvent{Revision: rev, Hash: hash}:
			case <-ctx.Done():
				return
			}
		}
	}
}
