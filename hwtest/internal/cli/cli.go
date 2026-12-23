// Package cli executes mwan-hwtest command invocations and maps errors to
// process exit codes.
//
// Example:
//
//	Running mwan-hwtest with no arguments prints build metadata to stdout
//	and returns exit code 0.
package cli

import (
	"fmt"
	"io"

	"goodkind.io/mwan/hwtest/internal/version"
)

// RunProcess runs one mwan-hwtest invocation and
// returns its exit code.
//
// Callstack: main > cli > version
//
// Called by:
//
//	main (main.go)
//
// Calls:
//   - version.Current (version.go)
//   - [fmt.Fprintf]
//
// What it does:
//  1. Reads build metadata from package version.
//  2. Writes the version and commit to stdout.
//  3. Writes any output error to stderr and
//     returns exit code 1.
//
// Example:
//
//	An unstamped build prints "mwan-hwtest dev
//	(unknown)" and returns 0.
func RunProcess(args []string, stdout io.Writer, stderr io.Writer) int {
	_ = args
	meta := version.Current()
	_, err := fmt.Fprintf(stdout, "mwan-hwtest %s (%s)\n", meta.Version, meta.Commit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "write stdout: %v\n", err)

		return 1
	}

	return 0
}
