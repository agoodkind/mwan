package osfs_test

import (
	"path/filepath"
	"testing"

	osfs "goodkind.io/mwan/packaging/internal/fs"
)

func TestOSFilesystemRoundTrip(t *testing.T) {
	t.Parallel()

	adapter := osfs.New()
	root := t.TempDir()

	subDir := filepath.Join(root, "sub")
	if err := adapter.MkdirAll(subDir, 0o750); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}

	target := filepath.Join(subDir, "item.txt")
	if err := adapter.WriteFile(target, []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	got, err := adapter.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	if string(got) != "hello" {
		t.Fatalf("ReadFile = %q, want %q", string(got), "hello")
	}

	matches, err := adapter.Glob(filepath.Join(subDir, "*.txt"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("Glob = (%v, %v), want 1 match", matches, err)
	}

	if err := adapter.WriteRootFile(root, "sub/root.txt", []byte("scoped"), 0o600); err != nil {
		t.Fatalf("WriteRootFile failed: %v", err)
	}

	rootGot, err := adapter.ReadRootFile(root, "sub/root.txt")
	if err != nil {
		t.Fatalf("ReadRootFile failed: %v", err)
	}

	if string(rootGot) != "scoped" {
		t.Fatalf("ReadRootFile = %q, want %q", string(rootGot), "scoped")
	}

	if err := adapter.RemoveAll(subDir); err != nil {
		t.Fatalf("RemoveAll failed: %v", err)
	}
}
