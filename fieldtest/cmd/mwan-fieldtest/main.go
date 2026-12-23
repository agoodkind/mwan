// Command mwan-fieldtest runs real-traffic tests
// against an mwan gateway and reports structured
// measurements.
//
// Example:
//
//	Running "mwan-fieldtest list" prints registered
//	tests and exits with status 0.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/fieldtest/internal/cli"
	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/version"
	"goodkind.io/mwan/fieldtest/tests"
)

// main runs mwan-fieldtest and exits with its
// status code.
//
// Callstack: [start] > cli > tests
//
// Called by:
//
//	OS exec
//
// Calls:
//   - version.Current (version.go)
//   - tests.All (registry.go)
//   - harness.NewExecutor (executor.go)
//   - cli.RunProcess (cli.go)
//   - [os.Exit]
//
// What it does:
//  1. Reads build metadata for debug logging.
//  2. Loads registered tests and wires the real
//     harness executor into cli.RunProcess.
//  3. Exits the process with the returned code.
//
// Example:
//
//	Running "mwan-fieldtest list" with an empty
//	registry prints "No tests registered." and
//	exits with status 0.
func main() {
	meta := version.Current()
	slog.Debug("mwan-fieldtest process boundary", "version", meta.Version, "commit", meta.Commit)
	exitCode := cli.RunProcess(os.Args, os.Stdout, os.Stderr, tests.All(), harness.NewExecutor())
	os.Exit(exitCode)
}
