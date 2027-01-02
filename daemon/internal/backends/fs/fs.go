// Package fs provides host filesystem read, atomic
// write, directory listing, and boot ID operations.
package fs

import (
	"bytes"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/renameio/v2"
)

const (
	dirMode    fs.FileMode = 0o755
	bootIDPath             = "/proc/sys/kernel/random/boot_id"
)

// OS implements host filesystem access for core
// packages and daemon entrypoints.
type OS struct{}

// NewOS creates a host filesystem adapter.
//
// Callstack: start > runtime > [fs] > host disk
//
// Called by:
//
//	boot, api, and runtime wiring entrypoints.
//
// What it does:
//  1. Returns an OS value that delegates file reads,
//     writes, and directory queries to the host OS.
//
// Example:
//
//	Daemon startup creates NewOS and passes it to
//	core/udev and core/configmanifest.
func NewOS() OS {
	return OS{}
}

// ReadFile reads the full contents of path from disk.
//
// Callstack: core > [fs] > [os.ReadFile]
//
// Called by:
//   - configmanifest Read (configmanifest.go)
//   - udev WriteDir (udev.go)
//   - dnsresolver NewOwnership (dnsresolver.go)
//
// What it does:
//  1. Reads path from the host filesystem and returns
//     its raw bytes or any underlying OS error.
//
// Example:
//
//	Reading /etc/mwan/config.toml returns the raw
//	TOML bytes for SHA-256 manifest hashing.
func (OS) ReadFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("fs: read file failed", "path", path, "err", err)

		return nil, fmt.Errorf("read file %s: %w", path, err)
	}

	return data, nil
}

// WriteFile installs content at path atomically.
//
// Callstack: core > [fs] > Write
//
// Called by:
//   - udev WriteDir (udev.go)
//   - dnsresolver Ownership (dnsresolver.go)
//
// Calls:
//   - Write (fs.go)
//
// What it does:
//  1. Delegates to Write to provide atomic file
//     replacement behind a filesystem interface.
//
// Example:
//
//	Writing a generated .link file replaces it
//	atomically and returns true when bytes changed.
func (OS) WriteFile(
	path string,
	content []byte,
	mode fs.FileMode,
) (bool, error) {
	return Write(path, content, mode)
}

// ReadDir returns directory entries sorted by name.
//
// Callstack: core/udev > [fs] > [os.ReadDir]
//
// Called by:
//   - udev WriteDir (udev.go)
//   - udev ValidateDir (udev.go)
//
// What it does:
//  1. Lists entries in path using the host OS.
//
// Example:
//
//	"/etc/systemd/network" -> ["10-mwan-enwan0.link", "20-mwan-lan0.link"]
func (OS) ReadDir(path string) ([]fs.DirEntry, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		slog.Warn("fs: read directory failed", "path", path, "err", err)

		return nil, fmt.Errorf("read directory %s: %w", path, err)
	}

	return entries, nil
}

// Stat returns file metadata for path.
//
// Callstack: core/udev > [fs] > [os.Stat]
//
// Called by:
//   - udev ValidateDir (udev.go)
//
// What it does:
//  1. Queries file metadata for path on the host OS.
//
// Example:
//
//	Input:  "/etc/systemd/network"
//	Output: directory metadata with mode 0755
func (OS) Stat(path string) (fs.FileInfo, error) {
	info, err := os.Stat(path)
	if err != nil {
		slog.Warn("fs: stat failed", "path", path, "err", err)

		return nil, fmt.Errorf("stat %s: %w", path, err)
	}

	return info, nil
}

// Remove deletes the file at path.
//
// Callstack: core/udev > [fs] > [os.Remove]
//
// Called by:
//   - udev WriteDir (udev.go)
//
// What it does:
//  1. Removes path from the host filesystem.
//
// Example:
//
//	Pruning a stale mwan .link file removes it from
//	/etc/systemd/network.
func (OS) Remove(path string) error {
	if err := os.Remove(path); err != nil {
		slog.Warn("fs: remove failed", "path", path, "err", err)

		return fmt.Errorf("remove %s: %w", path, err)
	}

	return nil
}

// GlobRegular expands pattern and returns matching
// regular file paths.
//
// Callstack: core/configmanifest > [fs] > [filepath.Glob]
//
// Called by:
//   - configmanifest Read (configmanifest.go)
//
// What it does:
//  1. Expands pattern with [filepath.Glob].
//  2. Skips unreadable paths and directories and
//     returns only regular files for hashing.
//
// Example:
//
//	Expanding /etc/systemd/network/* returns each
//	managed .link file for config hashing.
func (OS) GlobRegular(pattern string) ([]string, error) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		slog.Warn("fs: glob pattern failed", "pattern", pattern, "err", err)

		return nil, fmt.Errorf("glob %s: %w", pattern, err)
	}

	regular := make([]string, 0, len(matches))
	for _, matchPath := range matches {
		info, statErr := os.Stat(matchPath)
		if statErr != nil || info.IsDir() {
			continue
		}

		regular = append(regular, matchPath)
	}

	return regular, nil
}

// BootID reads the Linux kernel boot UUID.
//
// Callstack: core/dnsresolver > [fs] > procfs
//
// Called by:
//   - dnsresolver NewOwnership (dnsresolver.go)
//
// What it does:
//  1. Reads /proc/sys/kernel/random/boot_id and trims
//     surrounding whitespace.
//
// Example:
//
//	Resolver startup compares the current boot UUID
//	against the saved journal to discard stale state.
func (OS) BootID() (string, error) {
	data, err := os.ReadFile(bootIDPath)
	if err != nil {
		slog.Warn("fs: read boot id failed", "path", bootIDPath, "err", err)

		return "", fmt.Errorf("read boot id %s: %w", bootIDPath, err)
	}

	return strings.TrimSpace(string(data)), nil
}

// Write installs content at path atomically and
// reports whether the file changed.
//
// Callstack: daemon > [fs] > renameio
//
// Called by:
//
//	OS.WriteFile (fs.go)
//	netif journal, lease store, and yangpub schema
//
// Calls:
//   - syncDirectory (fs.go)
//   - failed (fs.go)
//
// What it does:
//  1. Reads path first and returns false without
//     touching disk when bytes already match content.
//  2. Creates missing parent directories with 0755
//     and atomically replaces path via renameio.
//  3. Calls fsync on the parent directory to persist
//     the rename across power loss.
//
// Example:
//
//	Updating /etc/mwan/config.toml with new bytes
//	replaces the file atomically and returns true.
func Write(
	path string,
	content []byte,
	mode fs.FileMode,
) (bool, error) {
	existing, err := os.ReadFile(path)
	if err == nil && bytes.Equal(existing, content) {
		return false, nil
	}

	if err != nil && !os.IsNotExist(err) {
		return false, failed("read the file in place", path, err)
	}

	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, dirMode); err != nil {
		return false, failed("create the parent directory", parent, err)
	}

	if err := renameio.WriteFile(path, content, mode); err != nil {
		return false, failed("write the file", path, err)
	}

	if err := syncDirectory(parent); err != nil {
		return false, err
	}

	return true, nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return failed("open the parent directory", path, err)
	}

	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return failed("sync the parent directory", path, syncErr)
	}

	if closeErr != nil {
		return failed("close the parent directory", path, closeErr)
	}

	return nil
}

func failed(operation string, path string, err error) error {
	slog.Warn("fs: "+operation+" failed", "path", path, "err", err)

	return fmt.Errorf("%s %s: %w", operation, path, err)
}
