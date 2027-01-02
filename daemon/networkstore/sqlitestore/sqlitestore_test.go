package sqlitestore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/networkstore"
	"goodkind.io/mwan/daemon/networkstore/sqlitestore"
)

func TestOpenMissingFileFailsLoudly(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "absent.db")
	if _, err := sqlitestore.Open(t.Context(), missing); !errors.Is(err, networkstore.ErrNotFound) {
		t.Fatalf("Open missing err = %v, want networkstore.ErrNotFound", err)
	}
}

func TestOpenCorruptDatabaseFailsLoudly(t *testing.T) {
	t.Parallel()

	corrupt := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("not a sqlite database"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := sqlitestore.Open(t.Context(), corrupt); !errors.Is(
		err,
		sqlitestore.ErrCorruptDatabase,
	) {
		t.Fatalf("Open corrupt err = %v, want ErrCorruptDatabase", err)
	}
}

func TestSaveLoadRevisionsAndWatch(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "network.db")
	ticks := make(chan time.Time, 2)

	store, err := sqlitestore.OpenWithOptions(
		t.Context(),
		sqlitestore.Options{
			Path:            dbPath,
			CreateIfMissing: true,
			PollInterval:    time.Second,
			WatchTicks:      ticks,
		},
	)
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}

	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	}()

	if store.Name() != "sqlite" || store.Source() != dbPath {
		t.Fatalf("Name/Source = (%q, %q), want (sqlite, %q)", store.Name(), store.Source(), dbPath)
	}

	if _, err := store.Load(t.Context()); !errors.Is(err, networkstore.ErrNotFound) {
		t.Fatalf("Load empty db err = %v, want ErrNotFound", err)
	}

	first := []byte(`{"v":1}`)
	saved1, err := store.Save(t.Context(), first)
	if err != nil {
		t.Fatalf("Save 1: %v", err)
	}

	if saved1.Revision != 1 || saved1.Hash != networkstore.SHA256Hex(first) {
		t.Fatalf("saved1 = %+v, want rev 1", saved1)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	events, err := store.Watch(ctx)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}

	second := []byte(`{"v":2}`)
	saved2, err := store.Save(t.Context(), second)
	if err != nil {
		t.Fatalf("Save 2: %v", err)
	}

	if saved2.Revision != 2 {
		t.Fatalf("saved2.Revision = %d, want 2", saved2.Revision)
	}

	ticks <- time.Now()

	select {
	case ev := <-events:
		if ev.Revision != 2 || ev.Hash != saved2.Hash {
			t.Fatalf("watch event = %+v, want rev 2 hash %q", ev, saved2.Hash)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sqlite watch event")
	}

	loaded, err := store.Load(t.Context())
	if err != nil {
		t.Fatalf("Load latest: %v", err)
	}

	if loaded.Revision != 2 || !bytes.Equal(loaded.Data, second) {
		t.Fatalf(
			"loaded = (rev=%d data=%q), want (rev=2 data=%q)",
			loaded.Revision,
			loaded.Data,
			second,
		)
	}
}
