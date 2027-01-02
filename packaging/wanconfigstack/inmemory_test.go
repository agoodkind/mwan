package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type recordedCommand struct {
	dir  string
	env  []string
	name string
	args []string
}

type fakeStreamRunner struct {
	calls []recordedCommand
	err   error
}

func (r *fakeStreamRunner) RunStreaming(
	_ context.Context,
	dir string,
	env []string,
	_ io.Writer,
	_ io.Writer,
	name string,
	args ...string,
) error {
	r.calls = append(
		r.calls,
		recordedCommand{
			dir:  dir,
			env:  append([]string(nil), env...),
			name: name,
			args: append([]string(nil), args...),
		},
	)

	return r.err
}

type fakeMemoryFS struct {
	files map[string][]byte
}

func (f *fakeMemoryFS) ReadFile(path string) ([]byte, error) {
	data, ok := f.files[filepath.Clean(path)]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return append([]byte(nil), data...), nil
}

func (f *fakeMemoryFS) WriteFile(path string, data []byte, _ fs.FileMode) error {
	f.files[filepath.Clean(path)] = append([]byte(nil), data...)

	return nil
}

func (f *fakeMemoryFS) MkdirAll(_ string, _ fs.FileMode) error {
	return nil
}

func (f *fakeMemoryFS) RemoveAll(_ string) error {
	return nil
}

func (f *fakeMemoryFS) Glob(pattern string) ([]string, error) {
	var matches []string

	for path := range f.files {
		matched, err := filepath.Match(pattern, path)
		if err != nil {
			return nil, err
		}

		if matched {
			matches = append(matches, path)
		}
	}

	slices.Sort(matches)

	return matches, nil
}

func newInMemoryBuilder(runner CommandRunner, memFS Filesystem) *builder {
	return &builder{
		log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		pins:          map[string]string{},
		outDir:        "/mem/out",
		arch:          "amd64",
		jobs:          1,
		sourceBaseURL: defaultSourceBaseURL,
		httpClient:    nil,
		runner:        runner,
		fs:            memFS,
		stderr:        io.Discard,
		versions:      map[string]string{},
	}
}

func TestInMemoryCommandRunnerAndFailurePropagation(t *testing.T) {
	t.Parallel()

	runner := &fakeStreamRunner{}
	b := newInMemoryBuilder(runner, &fakeMemoryFS{files: map[string][]byte{}})

	if err := b.runAll(
		context.Background(),
		cmd(programCmake, "--build", ".").in("/mem/build").with("FOO=bar"),
		cmd(programSysrepoctl, "--version"),
	); err != nil {
		t.Fatalf("runAll failed: %v", err)
	}

	if len(runner.calls) != 2 {
		t.Fatalf("recorded %d commands, want 2", len(runner.calls))
	}

	if runner.calls[0].name != cmakePath || runner.calls[0].dir != "/mem/build" {
		t.Fatalf("first command = %+v", runner.calls[0])
	}

	runner.err = errors.New("exit status 1")
	if err := b.run(context.Background(), cmd(programRousette, "--help")); err == nil {
		t.Fatal("expected error from failing runner, got nil")
	}
}

func TestInMemoryFileOwnersAndWriteBundle(t *testing.T) {
	t.Parallel()

	memFS := &fakeMemoryFS{
		files: map[string][]byte{
			"/var/lib/dpkg/info/libssl3t64:amd64.list": []byte(
				"/usr/lib/x86_64-linux-gnu/libssl.so.3\n",
			),
			"/mem/pkgs/libyang3_1.0_amd64.deb": []byte("fake-deb-payload"),
		},
	}
	b := newInMemoryBuilder(&fakeStreamRunner{}, memFS)

	owners, err := b.fileOwners(context.Background())
	if err != nil {
		t.Fatalf("fileOwners failed: %v", err)
	}

	if owners["/usr/lib/x86_64-linux-gnu/libssl.so.3"] != "libssl3t64" {
		t.Fatalf("owner = %q, want libssl3t64", owners["/usr/lib/x86_64-linux-gnu/libssl.so.3"])
	}

	members := []bundleMember{
		{
			name:    "libyang3",
			version: "1.0",
			path:    "/mem/pkgs/libyang3_1.0_amd64.deb",
			sha256:  strings.Repeat("a", 64),
		},
	}
	manifestText := manifest("amd64", members)

	var archive bytes.Buffer
	if err := b.writeBundle(context.Background(), &archive, manifestText, members); err != nil {
		t.Fatalf("writeBundle failed: %v", err)
	}

	gz, err := gzip.NewReader(&archive)
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}

	defer func() {
		_ = gz.Close()
	}()

	tr := tar.NewReader(gz)
	var names []string

	for {
		hdr, nextErr := tr.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}

		if nextErr != nil {
			t.Fatalf("tar.Next failed: %v", nextErr)
		}

		names = append(names, hdr.Name)
	}

	wantNames := []string{"manifest.txt", "debs/libyang3_1.0_amd64.deb"}
	if !slices.Equal(names, wantNames) {
		t.Fatalf("archive members = %v, want %v", names, wantNames)
	}
}
