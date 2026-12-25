package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteCreatesUpdatesAndPreservesUnchangedFile(t *testing.T) {
	t.Parallel()

	target := filepath.Join(t.TempDir(), "nested", "lease.json")
	content := []byte(`{"lease":"v1"}`)

	changed, err := Write(target, content, 0o600)
	if err != nil {
		t.Fatalf("Write initial: %v", err)
	}

	if !changed {
		t.Fatal("Write initial reported changed=false, want true")
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("Stat target: %v", err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %o, want 600", info.Mode().Perm())
	}

	changed, err = Write(target, content, 0o600)
	if err != nil {
		t.Fatalf("Write identical: %v", err)
	}

	if changed {
		t.Fatal("Write identical reported changed=true, want false")
	}

	updated := []byte(`{"lease":"v2"}`)
	changed, err = Write(target, updated, 0o600)
	if err != nil {
		t.Fatalf("Write updated: %v", err)
	}

	if !changed {
		t.Fatal("Write updated reported changed=false, want true")
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	if string(got) != string(updated) {
		t.Fatalf("content = %q, want %q", got, updated)
	}
}
