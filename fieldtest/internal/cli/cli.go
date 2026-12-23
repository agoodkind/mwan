// Package cli exposes the mwan-fieldtest command
// entrypoint.
//
// Example:
//
//	Executing mwan-fieldtest prints the stamped
//	version and commit hash.
package cli

import (
	"fmt"
	"io"
	"log/slog"

	"goodkind.io/mwan/fieldtest/internal/version"
)

// RunProcess writes build metadata for
// mwan-fieldtest to stdout and returns the
// process exit status.
//
// Callstack: start > [cli] > version
//
// Called by:
//
//	main (cmd/mwan-fieldtest/main.go)
//
// Calls:
//   - version.Current (version.go)
//
// What it does:
//  1. Creates a structured logger on stderr.
//  2. Prints the version and commit to stdout.
//
// Example:
//
//	Running mwan-fieldtest prints
//	"mwan-fieldtest dev (unknown)" on an unstamped
//	build.
func RunProcess(_ []string, stdout io.Writer, stderr io.Writer) int {
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	meta := version.Current()
	logger.Info("starting mwan-fieldtest", "version", meta.Version, "commit", meta.Commit)

	_, err := fmt.Fprintf(stdout, "mwan-fieldtest %s (%s)\n", meta.Version, meta.Commit)
	if err != nil {
		logger.Error("write version output failed", "err", err)

		return 1
	}

	return 0
}
