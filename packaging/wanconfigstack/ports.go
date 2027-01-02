package main

import (
	"context"
	"io"
	"io/fs"
)

// CommandRunner executes build and verification
// programs with streaming stdout and stderr.
type CommandRunner interface {
	RunStreaming(
		ctx context.Context,
		dir string,
		env []string,
		stdout io.Writer,
		stderr io.Writer,
		name string,
		args ...string,
	) error
}

// Filesystem abstracts host file reads, writes,
// directory creation, and globbing for
// wanconfigstack planning and packaging.
type Filesystem interface {
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm fs.FileMode) error
	MkdirAll(path string, perm fs.FileMode) error
	RemoveAll(path string) error
	Glob(pattern string) ([]string, error)
}
