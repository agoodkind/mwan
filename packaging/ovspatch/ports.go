package ovspatch

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
)

// ErrNilDependency reports a missing required
// runner or filesystem dependency on New.
var ErrNilDependency = errors.New("ovspatch dependency must not be nil")

// CommandRunner executes external tools such as
// git, dpkg-deb, and tar.
type CommandRunner interface {
	Run(
		ctx context.Context,
		dir string,
		env []string,
		name string,
		args ...string,
	) ([]byte, error)
}

// Filesystem performs file and directory
// operations for manifest checks, patch trees,
// and Debian metadata preparation.
type Filesystem interface {
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm fs.FileMode) error
	MkdirAll(path string, perm fs.FileMode) error
	RemoveAll(path string) error
	MkdirTemp(dir string, pattern string) (string, error)
	ReadRootFile(rootDir string, relPath string) ([]byte, error)
	WriteRootFile(rootDir string, relPath string, data []byte, perm fs.FileMode) error
}

// Dependencies holds the command runner and
// filesystem adapters required by Patcher.
type Dependencies struct {
	Runner CommandRunner
	FS     Filesystem
}

// Patcher executes OVS-DOCA manifest checks,
// patch application, and Debian packaging updates
// through injected Runner and FS adapters.
type Patcher struct {
	runner CommandRunner
	fs     Filesystem
}

// New builds a Patcher from deps and rejects nil
// runner or filesystem dependencies.
//
// Callstack: main > [ovspatch] > apply
//
// Called by:
//
//	main (cmd/ovspatch/main.go)
//
// What it does:
//  1. Checks that deps.Runner and deps.FS are
//     non-nil.
//  2. Returns a Patcher wired to both adapters.
//
// Example:
//
//	cmd/ovspatch passes execrunner.NewRunner() and
//	osfs.New() to construct the production Patcher.
func New(deps Dependencies) (*Patcher, error) {
	if deps.Runner == nil || deps.FS == nil {
		slog.Error("missing ovspatch dependency", "err", ErrNilDependency)

		return nil, ErrNilDependency
	}

	return &Patcher{
		runner: deps.Runner,
		fs:     deps.FS,
	}, nil
}
