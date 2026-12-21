package networkd

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
)

var (
	errStaleGeneratedUnit = errors.New("stale generated unit")
	errExpectedRegular    = errors.New("expected a regular unit file")
	errContentDiffers     = errors.New("content differs from configured intent")
)

// VerifyDir compares the rendered systemd-networkd unit files against the
// contents of dir without modifying any file on disk.
//
// Validation commands such as check-networkd call VerifyDir with the host
// unit directory, configured connections, table IDs, and NPT preservation
// flags. It reports missing, non-regular, divergent, and stale mwan-marked
// unit files as a joined error.
//
// Example:
//
//	Running mwan-daemon check-networkd flags an edited 20-enatt0.network or
//	an orphaned mwan-marked unit file under unitDir.
func VerifyDir(
	dir string,
	connections []interfaceintent.Connection,
	tables map[connectionid.ID]int,
	preserveStatic map[connectionid.ID]bool,
) error {
	rendered, err := renderAll(connections, tables, preserveStatic)
	if err != nil {
		return err
	}

	var failures []error

	for _, name := range slices.Sorted(maps.Keys(rendered)) {
		path := filepath.Join(dir, name)
		if err := verifyExpectedUnit(path, rendered[name].content); err != nil {
			failures = append(failures, err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		slog.Error("networkd: reading unit directory failed", "dir", dir, "err", err)

		return errors.Join(append(failures, fmt.Errorf("read %s: %w", dir, err))...)
	}

	for _, entry := range entries {
		name := entry.Name()
		if _, expected := rendered[name]; expected || !entry.Type().IsRegular() {
			continue
		}

		path := filepath.Join(dir, name)
		content, err := os.ReadFile(path)
		if err != nil {
			slog.Error("networkd: reading additional unit failed", "path", path, "err", err)
			failures = append(failures, fmt.Errorf("read %s: %w", path, err))

			continue
		}

		firstLine, _, _ := strings.Cut(string(content), "\n")
		if firstLine == Marker {
			failures = append(failures, fmt.Errorf("%s: %w", path, errStaleGeneratedUnit))
		}
	}

	return errors.Join(failures...)
}

func verifyExpectedUnit(path string, expected string) error {
	info, err := os.Lstat(path)
	if err != nil {
		slog.Error("networkd: inspecting expected unit failed", "path", path, "err", err)

		return fmt.Errorf("inspect %s: %w", path, err)
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", path, errExpectedRegular)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		slog.Error("networkd: reading expected unit failed", "path", path, "err", err)

		return fmt.Errorf("read %s: %w", path, err)
	}

	if !bytes.Equal(content, []byte(expected)) {
		return fmt.Errorf("%s: %w", path, errContentDiffers)
	}

	return nil
}
