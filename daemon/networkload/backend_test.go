package networkload_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"goodkind.io/mwan/daemon/networkload"
	"goodkind.io/mwan/daemon/networkstore"
)

type memoryReadOnlyBackend struct {
	mu     sync.RWMutex
	data   []byte
	rev    int64
	events chan networkstore.ChangeEvent
	closed bool
}

func (b *memoryReadOnlyBackend) Name() string {
	return "memory"
}

func (b *memoryReadOnlyBackend) Source() string {
	return "memory://network"
}

func (b *memoryReadOnlyBackend) Load(ctx context.Context) (networkstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, err
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	copied := bytes.Clone(b.data)

	return networkstore.Document{
		Data:     copied,
		Hash:     networkstore.SHA256Hex(copied),
		Revision: b.rev,
	}, nil
}

func (b *memoryReadOnlyBackend) Watch(
	ctx context.Context,
) (<-chan networkstore.ChangeEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return b.events, nil
}

func (b *memoryReadOnlyBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closed = true

	return nil
}

type memoryWritableBackend struct {
	memoryReadOnlyBackend
	saves int
}

func (b *memoryWritableBackend) Save(
	ctx context.Context,
	data []byte,
) (networkstore.Document, error) {
	if err := ctx.Err(); err != nil {
		return networkstore.Document{Data: nil, Hash: "", Revision: 0}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	b.data = bytes.Clone(data)
	b.rev++
	b.saves++

	return networkstore.Document{
		Data:     bytes.Clone(b.data),
		Hash:     networkstore.SHA256Hex(b.data),
		Revision: b.rev,
	}, nil
}

func TestStoreFromReadOnlyBackend(t *testing.T) {
	original := readFile(t, networkMinPath)
	backend := &memoryReadOnlyBackend{
		mu:     sync.RWMutex{},
		data:   original,
		rev:    1,
		events: make(chan networkstore.ChangeEvent, 1),
		closed: false,
	}

	store, err := networkload.NewStoreFromBackend(t.Context(), backend, writeSchemaDir(t))
	if err != nil {
		t.Fatalf("NewStoreFromBackend: %v", err)
	}

	if store.BackendName() != "memory" {
		t.Fatalf("BackendName() = %q, want memory", store.BackendName())
	}

	if _, err := store.Save(t.Context(), original); !errors.Is(err, networkstore.ErrReadOnly) {
		t.Fatalf("Save on read-only backend err = %v, want ErrReadOnly", err)
	}

	events, err := store.Watch(t.Context())
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}

	backend.events <- networkstore.ChangeEvent{Revision: 2, Hash: "abc"}

	got := <-events
	if got.Revision != 2 || got.Hash != "abc" {
		t.Fatalf("watch event = %+v, want rev 2 hash abc", got)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if !backend.closed {
		t.Fatal("Close did not close underlying io.Closer backend")
	}
}

func TestStoreSaveValidatesBeforeWritingBackend(t *testing.T) {
	original := readFile(t, networkMinPath)
	backend := &memoryWritableBackend{
		memoryReadOnlyBackend: memoryReadOnlyBackend{
			mu:     sync.RWMutex{},
			data:   original,
			rev:    1,
			events: make(chan networkstore.ChangeEvent, 1),
			closed: false,
		},
		saves: 0,
	}

	store, err := networkload.NewStoreFromBackend(t.Context(), backend, writeSchemaDir(t))
	if err != nil {
		t.Fatalf("NewStoreFromBackend: %v", err)
	}

	if _, err := store.Save(t.Context(), []byte("{not-json")); err == nil {
		t.Fatal("Save accepted malformed JSON")
	}

	if backend.saves != 0 {
		t.Fatalf("backend.saves = %d after invalid Save, want 0", backend.saves)
	}

	updated := []byte(
		strings.Replace(string(original), `"probe-timeout": 2000`, `"probe-timeout": 3500`, 1),
	)
	if string(updated) == string(original) {
		updated = append([]byte("// comment\n"), original...)
	}

	if _, err := store.Save(t.Context(), updated); err != nil {
		t.Fatalf("Save valid update: %v", err)
	}

	if backend.saves != 1 {
		t.Fatalf("backend.saves = %d, want 1", backend.saves)
	}

	if got, want := store.CurrentHash(), networkstore.SHA256Hex(updated); got != want {
		t.Fatalf("CurrentHash() = %q, want %q", got, want)
	}
}
