package fs

import (
	"fmt"
	"log/slog"
	"path/filepath"
)

// SyncDir fsyncs the parent directory of path.
//
// Callstack: fs > [SyncDir]
//
// Called by:
//
//	LeaseStore delete and directory preparation paths.
//
// Calls:
//
//	syncDirectory in this package.
//
// What it does:
//  1. Resolves the parent directory of path and
//     flushes its directory entries to disk.
//
// Example:
//
//	Deleting a lease record triggers an fsync on
//	the parent directory.
func SyncDir(path string, name string) error {
	dir := filepath.Dir(path)
	if err := syncDirectory(dir); err != nil {
		slog.Warn(name+" directory sync failed", "path", path, "err", err)

		return fmt.Errorf("sync %s directory: %w", name, err)
	}

	return nil
}
