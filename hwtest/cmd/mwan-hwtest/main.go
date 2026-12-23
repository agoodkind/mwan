// Command mwan-hwtest runs hardware offload tests against a BlueField-2
// card and a test server from outside the gateway daemon.
//
// Example:
//
//	Running mwan-hwtest prints its build metadata and exits with status 0
//	until the run and agent subcommands are added.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/hwtest/internal/cli"
	"goodkind.io/mwan/hwtest/internal/version"
)

// main runs mwan-hwtest and exits with its status
// code.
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
//  2. Passes args and output streams to
//     cli.RunProcess.
//  3. Exits the process with the returned code.
//
// Example:
//
//	An unstamped build prints "mwan-hwtest dev
//	(unknown)" and exits with status 0.
func main() {
	meta := version.Current()
	slog.Debug("mwan-hwtest process boundary", "version", meta.Version, "commit", meta.Commit)
	exitCode := cli.RunProcess(os.Args, os.Stdout, os.Stderr)
	os.Exit(exitCode)
}
