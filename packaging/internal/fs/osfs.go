// Package osfs provides an OS-backed filesystem
// adapter for packaging tools.
package osfs

import (
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
)

// OS implements packaging filesystem operations
// against the host operating system.
type OS struct{}

// New creates an OS-backed filesystem adapter.
//
// Callstack: start > [osfs] > packaging
//
// Called by:
//
//	main (cmd/ovspatch/main.go)
//	main (wanconfigstack/main.go)
//
// What it does:
//  1. Returns a stateless OS adapter that
//     delegates file operations to package os.
//
// Example:
//
//	ovspatch passes osfs.New() when reading real
//	manifest and patch files from disk.
func New() *OS {
	return &OS{}
}

// ReadFile reads the file at path.
//
// Callstack: packaging > [osfs] > OS
//
// Called by:
//
//	ovspatch and wanconfigstack file readers
//
// What it does:
//  1. Cleans path and reads all bytes via
//     [os.ReadFile].
//
// Example:
//
//	path: "patches/manifest.json" -> JSON bytes.
func (o *OS) ReadFile(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	data, err := os.ReadFile(clean)
	if err != nil {
		slog.Error("read file failed", "path", clean, "err", err)

		return nil, fmt.Errorf("read %s: %w", clean, err)
	}

	return data, nil
}

// WriteFile writes data to path with perm.
//
// Callstack: packaging > [osfs] > OS
//
// Called by:
//
//	ovspatch and wanconfigstack file writers
//
// What it does:
//  1. Cleans path and writes data via
//     [os.WriteFile].
//
// Example:
//
//	path: "/tmp/ovs.deb", perm: 0600 -> written.
func (o *OS) WriteFile(path string, data []byte, perm fs.FileMode) error {
	clean := filepath.Clean(path)
	if err := os.WriteFile(clean, data, perm); err != nil {
		slog.Error("write file failed", "path", clean, "err", err)

		return fmt.Errorf("write %s: %w", clean, err)
	}

	return nil
}

// MkdirAll creates path and missing parent
// directories with perm.
//
// Callstack: packaging > [osfs] > OS
//
// Called by:
//
//	ovspatch and wanconfigstack workspace setup
//
// What it does:
//  1. Calls [os.MkdirAll] on the cleaned path.
//
// Example:
//
//	path: "/tmp/work/src", perm: 0750 -> created.
func (o *OS) MkdirAll(path string, perm fs.FileMode) error {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(clean, perm); err != nil {
		slog.Error("create directory failed", "path", clean, "err", err)

		return fmt.Errorf("mkdir %s: %w", clean, err)
	}

	return nil
}

// RemoveAll deletes path and any children.
//
// Callstack: packaging > [osfs] > OS
//
// Called by:
//
//	ovspatch and wanconfigstack cleanup paths
//
// What it does:
//  1. Calls [os.RemoveAll] on the cleaned path.
//
// Example:
//
//	path: "/tmp/work/.git" -> directory deleted.
func (o *OS) RemoveAll(path string) error {
	clean := filepath.Clean(path)
	if err := os.RemoveAll(clean); err != nil {
		slog.Error("remove path failed", "path", clean, "err", err)

		return fmt.Errorf("remove %s: %w", clean, err)
	}

	return nil
}

// Glob returns paths matching pattern.
//
// Callstack: packaging > [osfs] > OS
//
// Called by:
//
//	wanconfigstack package discovery
//
// What it does:
//  1. Calls [filepath.Glob] and returns matches.
//
// Example:
//
//	pattern: "/build/pkgs/*/*.deb" -> deb paths.
func (o *OS) Glob(pattern string) ([]string, error) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		slog.Error("glob pattern failed", "pattern", pattern, "err", err)

		return nil, fmt.Errorf("glob %s: %w", pattern, err)
	}

	return matches, nil
}

// MkdirTemp creates a temporary directory under
// dir matching pattern.
//
// Callstack: packaging > [osfs] > OS
//
// Called by:
//
//	ovspatch upstream verification
//
// What it does:
//  1. Calls [os.MkdirTemp] and returns the path.
//
// Example:
//
//	pattern: "ovspatch-verify-*" -> temp dir path.
func (o *OS) MkdirTemp(dir string, pattern string) (string, error) {
	created, err := os.MkdirTemp(dir, pattern)
	if err != nil {
		slog.Error("create temp dir failed", "dir", dir, "pattern", pattern, "err", err)

		return "", fmt.Errorf("mkdir temp %s: %w", pattern, err)
	}

	return created, nil
}

// ReadRootFile reads relPath constrained inside
// rootDir using [os.OpenRoot].
//
// Callstack: ovspatch > debian > [osfs] > OS
//
// Called by:
//
//	ovspatch Debian packaging preparation
//
// What it does:
//  1. Opens rootDir as an [os.Root] boundary.
//  2. Reads relPath without allowing traversal
//     outside rootDir.
//
// Example:
//
//	rootDir: "/build/ovs", relPath: "debian/control"
func (o *OS) ReadRootFile(rootDir string, relPath string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Clean(rootDir))
	if err != nil {
		slog.Error("open root dir failed", "dir", rootDir, "err", err)

		return nil, fmt.Errorf("open root %s: %w", rootDir, err)
	}

	defer func() {
		_ = root.Close()
	}()

	data, err := root.ReadFile(relPath)
	if err != nil {
		slog.Error("read root file failed", "dir", rootDir, "path", relPath, "err", err)

		return nil, fmt.Errorf("read %s: %w", relPath, err)
	}

	return data, nil
}

// WriteRootFile writes relPath constrained inside
// rootDir using [os.OpenRoot].
//
// Callstack: ovspatch > debian > [osfs] > OS
//
// Called by:
//
//	ovspatch Debian packaging preparation
//
// What it does:
//  1. Opens rootDir as an [os.Root] boundary.
//  2. Writes data to relPath with perm.
//
// Example:
//
//	rootDir: "/build/ovs", relPath: "debian/control"
func (o *OS) WriteRootFile(rootDir string, relPath string, data []byte, perm fs.FileMode) error {
	root, err := os.OpenRoot(filepath.Clean(rootDir))
	if err != nil {
		slog.Error("open root dir failed", "dir", rootDir, "err", err)

		return fmt.Errorf("open root %s: %w", rootDir, err)
	}

	defer func() {
		_ = root.Close()
	}()

	if err := root.WriteFile(relPath, data, perm); err != nil {
		slog.Error("write root file failed", "dir", rootDir, "path", relPath, "err", err)

		return fmt.Errorf("write %s: %w", relPath, err)
	}

	return nil
}
