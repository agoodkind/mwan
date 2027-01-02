// Package filestore implements networkstore.Backend
// and networkstore.Writer backed by a local file
// such as /etc/mwan/network.json.
//
// Example:
//
//	path: "/etc/mwan/network.json" -> backend: "file"
package filestore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/fsnotify/fsnotify"
	"github.com/google/renameio/v2"

	"goodkind.io/mwan/daemon/networkstore"
)

const (
	backendName  = "file"
	fileMode     = 0o600
	watchBufSize = 4
)

var (
	errEmptyPath  = errors.New("filestore: network file path is required")
	errWatchPanic = errors.New("filestore: watch loop panic")
)

// Store reads, writes, and watches a single
// network configuration file on local disk.
type Store struct {
	path string
}

// New constructs a file-backed network storage
// adapter for path.
//
// New rejects an empty path rather than
// substituting a default location.
//
// Example:
//
//	/etc/mwan/network.json -> backend "file"
func New(path string) (*Store, error) {
	cleaned := filepath.Clean(path)
	if path == "" || cleaned == "." {
		return nil, errEmptyPath
	}

	return &Store{path: cleaned}, nil
}

// Name returns the backend identifier "file".
//
// Example:
//
//	file
func (*Store) Name() string {
	return backendName
}

// Source returns the configured file path.
//
// Example:
//
//	/etc/mwan/network.json
func (s *Store) Source() string {
	return s.path
}

// Load reads the configured file and computes
// its SHA-256 hex digest.
//
// Missing files wrap both [os.ErrNotExist] and
// networkstore.ErrNotFound so callers can match
// either error.
//
// Example:
//
//	{"ietf-interfaces:interfaces": {...}}
func (s *Store) Load(ctx context.Context) (networkstore.Document, error) {
	if err := ctx.Err(); err != nil {
		slog.ErrorContext(ctx, "filestore: load canceled", "path", s.path, "err", err)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"read %s: %w",
			s.path,
			err,
		)
	}

	data, err := os.ReadFile(s.path)
	if err != nil {
		slog.ErrorContext(ctx, "filestore: read failed", "path", s.path, "err", err)

		if errors.Is(err, os.ErrNotExist) {
			return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
				"read %s: %w: %w",
				s.path,
				networkstore.ErrNotFound,
				err,
			)
		}

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"read %s: %w",
			s.path,
			err,
		)
	}

	return networkstore.Document{
		Data:     data,
		Hash:     networkstore.SHA256Hex(data),
		Revision: 0,
	}, nil
}

// Save atomically replaces the configured file
// with data using renameio.
//
// Callers must validate data before calling
// Save so invalid documents never reach disk.
//
// Example:
//
//	Document{Hash: "<64-char sha256>", Revision: 0}
func (s *Store) Save(ctx context.Context, data []byte) (networkstore.Document, error) {
	if err := ctx.Err(); err != nil {
		slog.ErrorContext(ctx, "filestore: save canceled", "path", s.path, "err", err)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"write %s: %w",
			s.path,
			err,
		)
	}

	if err := renameio.WriteFile(s.path, data, fileMode); err != nil {
		slog.ErrorContext(ctx, "filestore: write failed", "path", s.path, "err", err)

		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, fmt.Errorf(
			"write %s: %w",
			s.path,
			err,
		)
	}

	copied := bytes.Clone(data)

	return networkstore.Document{
		Data:     copied,
		Hash:     networkstore.SHA256Hex(copied),
		Revision: 0,
	}, nil
}

// Watch monitors the parent directory of the
// configured file and emits ChangeEvent values
// when the file is written, created, or renamed
// into place.
//
// Watching the parent directory catches atomic
// rename replacements as well as in-place edits.
//
// Example:
//
//	ChangeEvent{Revision: 0, Hash: "<64-char sha256>"}
func (s *Store) Watch(ctx context.Context) (<-chan networkstore.ChangeEvent, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		slog.ErrorContext(ctx, "filestore: create watcher failed", "path", s.path, "err", err)

		return nil, fmt.Errorf("watch %s: create watcher: %w", s.path, err)
	}

	dir := filepath.Dir(s.path)
	if err := watcher.Add(dir); err != nil {
		_ = watcher.Close()
		slog.ErrorContext(ctx, "filestore: watch dir failed", "dir", dir, "err", err)

		return nil, fmt.Errorf("watch %s: add directory %s: %w", s.path, dir, err)
	}

	events := make(chan networkstore.ChangeEvent, watchBufSize)
	target := filepath.Clean(s.path)

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(
					ctx,
					"filestore: watch loop panic",
					"path",
					target,
					"err",
					fmt.Errorf("%w: %v", errWatchPanic, recovered),
				)
			}
		}()

		runWatchLoop(ctx, watcher, target, events)
	}()

	return events, nil
}

func runWatchLoop(
	ctx context.Context,
	watcher *fsnotify.Watcher,
	target string,
	events chan<- networkstore.ChangeEvent,
) {
	defer close(events)
	defer func() {
		_ = watcher.Close()
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}

			if !emitWatchEvent(ctx, target, event, events) {
				return
			}
		case _, ok := <-watcher.Errors:
			if !ok {
				return
			}
		}
	}
}

func emitWatchEvent(
	ctx context.Context,
	target string,
	event fsnotify.Event,
	events chan<- networkstore.ChangeEvent,
) bool {
	if filepath.Clean(event.Name) != target {
		return true
	}

	if !event.Has(fsnotify.Write) &&
		!event.Has(fsnotify.Create) &&
		!event.Has(fsnotify.Rename) {
		return true
	}

	hash := ""
	if raw, readErr := os.ReadFile(target); readErr == nil {
		hash = networkstore.SHA256Hex(raw)
	}

	change := networkstore.ChangeEvent{
		Revision: 0,
		Hash:     hash,
	}

	select {
	case events <- change:
		return true
	case <-ctx.Done():
		return false
	}
}
