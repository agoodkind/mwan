// Command mwan-cli sends operator queries and control RPCs to mwan-daemon
// over its local Unix socket or a TCP endpoint. It delegates execution to
// package cli and exits with the returned process status code.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/cli/internal/cli"
	"goodkind.io/mwan/cli/internal/version"
)

// main logs the process boundary, passes [os.Args], [os.Stdout], and
// [os.Stderr] to cli.RunProcess, and terminates with the returned exit code.
func main() {
	meta := version.Current()
	slog.Debug("mwan-cli process boundary", "version", meta.Version, "commit", meta.Commit)
	exitCode := cli.RunProcess(os.Args, os.Stdout, os.Stderr)
	os.Exit(exitCode)
}
