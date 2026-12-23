// Command mwan-fieldtest runs real-traffic tests
// against an mwan gateway and reports structured
// measurements.
//
// Example:
//
//	Running mwan-fieldtest prints the stamped
//	release version and commit hash.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/fieldtest/internal/cli"
	"goodkind.io/mwan/fieldtest/internal/version"
)

// main runs mwan-fieldtest and exits with its
// status code.
//
// Callstack: [start] > cli > version
//
// Called by:
//
//	OS exec
//
// Calls:
//   - version.Current (version.go)
//   - cli.RunProcess (cli.go)
//   - [os.Exit]
//
// What it does:
//  1. Reads build metadata for debug logging.
//  2. Passes args and streams to cli.RunProcess.
//  3. Exits the process with the returned code.
//
// Example:
//
//	An unstamped build prints "mwan-fieldtest dev
//	(unknown)" and exits with status 0.
func main() {
	meta := version.Current()
	slog.Debug("mwan-fieldtest process boundary", "version", meta.Version, "commit", meta.Commit)
	exitCode := cli.RunProcess(os.Args, os.Stdout, os.Stderr)
	os.Exit(exitCode)
}
