package filestore_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/networkstore"
	"goodkind.io/mwan/daemon/networkstore/filestore"
)

func TestNewRejectsEmptyPath(t *testing.T) {
	t.Parallel()

	if _, err := filestore.New(""); err == nil {
		t.Fatal("New(\"\") = nil, want error")
	}
}

func TestLoadMissingFileWrapsNotFound(t *testing.T) {
	t.Parallel()

	store, err := filestore.New(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = store.Load(t.Context())
	if !errors.Is(err, networkstore.ErrNotFound) {
		t.Fatalf("Load err = %v, want networkstore.ErrNotFound", err)
	}

	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load err = %v, want os.ErrNotExist", err)
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "network.json")
	store, err := filestore.New(path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if store.Name() != "file" {
		t.Fatalf("Name() = %q, want file", store.Name())
	}

	if store.Source() != path {
		t.Fatalf("Source() = %q, want %q", store.Source(), path)
	}

	payload := []byte(`{"ietf-interfaces:interfaces":{}}`)
	saved, err := store.Save(t.Context(), payload)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}

	wantHash := networkstore.SHA256Hex(payload)
	if saved.Hash != wantHash {
		t.Fatalf("saved.Hash = %q, want %q", saved.Hash, wantHash)
	}

	loaded, err := store.Load(t.Context())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if !bytes.Equal(loaded.Data, payload) {
		t.Fatalf("loaded.Data = %q, want %q", loaded.Data, payload)
	}

	if loaded.Hash != wantHash {
		t.Fatalf("loaded.Hash = %q, want %q", loaded.Hash, wantHash)
	}
}

func TestWatchEmitsOnAtomicSave(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "network.json")
	store, err := filestore.New(path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := store.Save(t.Context(), []byte(`{"v":1}`)); err != nil {
		t.Fatalf("initial Save: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	events, err := store.Watch(ctx)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}

	updated := []byte(`{"v":2}`)
	if _, err := store.Save(t.Context(), updated); err != nil {
		t.Fatalf("updated Save: %v", err)
	}

	wantHash := networkstore.SHA256Hex(updated)
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()

	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("watch channel closed before receiving updated hash")
			}

			if ev.Hash == wantHash {
				return
			}
		case <-deadline.C:
			t.Fatalf("timed out waiting for watch event with hash %s", wantHash)
		}
	}
}
