package networkload_test

// These tests verify that Store tracks the SHA-256 hex digest of raw
// network.json bytes and keeps both the active config and digest unchanged
// when reading or committing a reload fails.
//
// Example:
//
//	Writing malformed JSON to network.json and calling Store.Read leaves
//	Store.Current and Store.CurrentHash pointing at the last valid document.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkload"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

func TestStoreReadCommitRestoreAndHashTracking(t *testing.T) {
	original := readFile(t, networkMinPath)
	path := writeDocument(t, original)
	store, err := networkload.NewStore(path, writeSchemaDir(t))
	if err != nil {
		t.Fatal(err)
	}

	wantOriginalHash := sha256Hex(original)
	if got := store.CurrentHash(); got != wantOriginalHash {
		t.Fatalf("initial CurrentHash() = %q, want %q", got, wantOriginalHash)
	}

	first := store.Snapshot()
	if first.Config != store.Current() || first.Hash != wantOriginalHash {
		t.Fatalf("initial Snapshot() mismatch: %+v", first)
	}

	updated := []byte(
		strings.Replace(string(original), `"probe-timeout": 2000`, `"probe-timeout": 3500`, 1),
	)
	if string(updated) == string(original) {
		updated = append([]byte("// updated comment\n"), original...)
	}

	if err := os.WriteFile(path, updated, 0o600); err != nil {
		t.Fatal(err)
	}

	candidate, err := store.Read()
	if err != nil {
		t.Fatalf("Store.Read() failed: %v", err)
	}

	wantUpdatedHash := sha256Hex(updated)
	if candidate.Hash != wantUpdatedHash {
		t.Fatalf("Read().Hash = %q, want %q", candidate.Hash, wantUpdatedHash)
	}

	// Read must not mutate the active store state.
	if store.Current() != first.Config {
		t.Fatal("Store.Read mutated Store.Current before Commit")
	}

	if store.CurrentHash() != wantOriginalHash {
		t.Fatalf(
			"Store.Read mutated CurrentHash: got %q, want %q",
			store.CurrentHash(),
			wantOriginalHash,
		)
	}

	store.Commit(candidate.Config, candidate.Hash)
	if store.Current() != candidate.Config || store.CurrentHash() != wantUpdatedHash {
		t.Fatalf("after Commit: hash=%q want %q", store.CurrentHash(), wantUpdatedHash)
	}

	store.Restore(first)
	if store.Current() != first.Config || store.CurrentHash() != wantOriginalHash {
		t.Fatalf("after Restore: hash=%q want %q", store.CurrentHash(), wantOriginalHash)
	}

	// Invalid document leaves both current config and hash intact.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := store.Read(); err == nil {
		t.Fatal("Store.Read accepted malformed JSON")
	}

	if store.Current() != first.Config || store.CurrentHash() != wantOriginalHash {
		t.Fatalf(
			"failed Read mutated store: hash=%q want %q",
			store.CurrentHash(),
			wantOriginalHash,
		)
	}
}
