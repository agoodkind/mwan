package ovspatch_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/packaging/ovspatch"
)

type fakeCommandCall struct {
	dir  string
	name string
	args []string
}

type fakeRunner struct {
	calls        []fakeCommandCall
	writeTrees   []string
	writeTreeIdx int
	failOn       string
}

func (r *fakeRunner) Run(
	_ context.Context,
	dir string,
	_ []string,
	name string,
	args ...string,
) ([]byte, error) {
	r.calls = append(
		r.calls,
		fakeCommandCall{
			dir:  dir,
			name: name,
			args: append([]string(nil), args...),
		},
	)

	joined := name + " " + strings.Join(args, " ")
	if r.failOn != "" && strings.HasPrefix(joined, r.failOn) {
		return nil, errors.New("simulated command failure")
	}

	if name == "git" && len(args) == 1 && args[0] == "write-tree" {
		if r.writeTreeIdx >= len(r.writeTrees) {
			return nil, errors.New("unexpected write-tree call")
		}

		tree := r.writeTrees[r.writeTreeIdx]
		r.writeTreeIdx++

		return []byte(tree + "\n"), nil
	}

	return nil, nil
}

type fakeFS struct {
	files   map[string][]byte
	removed []string
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		files: map[string][]byte{},
	}
}

func (f *fakeFS) ReadFile(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	data, ok := f.files[clean]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return append([]byte(nil), data...), nil
}

func (f *fakeFS) WriteFile(path string, data []byte, _ fs.FileMode) error {
	f.files[filepath.Clean(path)] = append([]byte(nil), data...)

	return nil
}

func (f *fakeFS) MkdirAll(_ string, _ fs.FileMode) error {
	return nil
}

func (f *fakeFS) RemoveAll(path string) error {
	f.removed = append(f.removed, filepath.Clean(path))

	return nil
}

func (f *fakeFS) MkdirTemp(_ string, _ string) (string, error) {
	return "/mem/temp", nil
}

func (f *fakeFS) ReadRootFile(rootDir string, relPath string) ([]byte, error) {
	return f.ReadFile(filepath.Join(rootDir, relPath))
}

func (f *fakeFS) WriteRootFile(
	rootDir string,
	relPath string,
	data []byte,
	perm fs.FileMode,
) error {
	return f.WriteFile(filepath.Join(rootDir, relPath), data, perm)
}

func TestInMemoryPrepareTreeAndDebianPackaging(t *testing.T) {
	t.Parallel()

	memFS := newFakeFS()
	patchBody := []byte("diff --git a/a b/a\n")
	patchSum := sha256.Sum256(patchBody)
	patchHex := hex.EncodeToString(patchSum[:])

	manifestDir := "/mem/patches"
	patchAbs := filepath.Join(manifestDir, "0001-fix.patch")
	memFS.files[patchAbs] = patchBody

	runner := &fakeRunner{
		writeTrees: []string{"tree-base", "tree-after-0001"},
	}

	patcher, err := ovspatch.New(ovspatch.Dependencies{
		Runner: runner,
		FS:     memFS,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	source := ovspatch.Source{
		Name:           "doca-openvswitch",
		DOCAVersion:    "3.6.1",
		PackageVersion: "3.6.1000-1",
		PatchedVersion: "3.6.1000-1+mwan1",
		ArchiveURL:     "https://example.invalid/ovs.deb",
		ArchiveSHA256:  strings.Repeat("a", 64),
		BaseTree:       "tree-base",
		ExpectedTree:   "tree-after-0001",
		Patches: []ovspatch.Patch{
			{
				Path:         "0001-fix.patch",
				Ticket:       "MWAN-100",
				SHA256:       patchHex,
				ExpectedTree: "tree-after-0001",
			},
		},
	}

	if err := patcher.PrepareTree(
		context.Background(),
		manifestDir,
		source,
		"/mem/src",
	); err != nil {
		t.Fatalf("PrepareTree failed: %v", err)
	}

	if len(memFS.removed) != 1 || memFS.removed[0] != "/mem/src/.git" {
		t.Fatalf("removed = %v, want [/mem/src/.git]", memFS.removed)
	}

	memFS.files["/mem/src/debian/control"] = []byte(
		"Package: openvswitch-switch\nDepends: openvswitch-common (= ${binary:Version})\n",
	)
	memFS.files["/mem/src/debian/changelog"] = []byte("openvswitch (3.6.1000-1) stable;\n")
	memFS.files["/mem/src/lib/util.c"] = []byte(
		"                                    OVS_DOCA_VERSION_STRING\"\\n\",\n",
	)

	if err := patcher.PrepareDOCADebianPackaging("/mem/src", source); err != nil {
		t.Fatalf("PrepareDOCADebianPackaging failed: %v", err)
	}

	gotControl := string(memFS.files["/mem/src/debian/control"])
	if !strings.Contains(gotControl, "Package: doca-openvswitch-switch") {
		t.Fatalf("debian/control not rewritten:\n%s", gotControl)
	}

	gotUtil := string(memFS.files["/mem/src/lib/util.c"])
	if !strings.Contains(gotUtil, "3.6.1000-1+mwan1") {
		t.Fatalf("lib/util.c missing patched version:\n%s", gotUtil)
	}
}

func TestInMemoryNewRejectsNilDependencies(t *testing.T) {
	t.Parallel()

	if _, err := ovspatch.New(ovspatch.Dependencies{
		Runner: nil,
		FS:     newFakeFS(),
	}); !errors.Is(err, ovspatch.ErrNilDependency) {
		t.Fatalf("New(nil runner) err = %v, want ErrNilDependency", err)
	}

	if _, err := ovspatch.New(ovspatch.Dependencies{
		Runner: &fakeRunner{},
		FS:     nil,
	}); !errors.Is(err, ovspatch.ErrNilDependency) {
		t.Fatalf("New(nil fs) err = %v, want ErrNilDependency", err)
	}
}
