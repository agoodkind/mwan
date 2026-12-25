// Package atomicfile writes daemon-owned files onto the host filesystem and
// reports whether the target file content changed. Every install path in the
// daemon uses this package so unit files, YANG schemas, and managed host
// files share identical atomic-replacement and change-detection semantics.
package atomicfile

import (
	"bytes"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/google/renameio/v2"
)

// dirMode is the mode Write gives a parent directory it has to create.
const dirMode fs.FileMode = 0o755

// Write installs content at path atomically and reports whether the file
// changed during daemon file-provisioning and schema-install commands.
//
// Write reads path first and returns false without touching the file when
// the on-disk bytes already match content, preserving existing timestamps
// and operator-tightened file permissions. When the file is missing or
// differs, Write creates missing parent directories with dirMode (0o755) and
// replaces path through renameio.WriteFile so concurrent readers never see
// partial content. Read, directory-creation, or rename errors log a warning
// through [slog.Warn] and return a wrapped error with the failing step.
//
// Example:
//
//	Input:  /etc/mwan/config.toml with updated bytes and mode 0640
//	Output: file atomically replaced on disk and true returned.
func Write(path string, content []byte, mode fs.FileMode) (bool, error) {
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

// failed logs one failure where it happened and returns it wrapped under the
// same words, so an operator reads the same cause in the journal and in the
// message the command prints.
func failed(operation string, path string, err error) error {
	slog.Warn("atomicfile: "+operation+" failed", "path", path, "err", err)

	return fmt.Errorf("%s %s: %w", operation, path, err)
}
