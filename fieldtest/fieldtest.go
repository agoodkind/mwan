// Command mwan-fieldtest runs real-traffic tests
// against an mwan gateway and reports structured
// measurements.
//
// Example:
//
//	Running "mwan-fieldtest version" prints the
//	stamped release version and commit hash.
package main

import (
	"io"
	"log/slog"

	"goodkind.io/mwan/fieldtest/internal/cli"
)

// runProcess hands CLI arguments and streams to
// cli.RunProcess.
//
// Callstack: start > [entry] > cli > version
//
// Called by:
//
//	OS exec -> main (main.go)
//
// Calls:
//   - cli.RunProcess (command_tree.go)
//
// What it does:
//  1. Passes process arguments, standard streams,
//     and logger into the CLI entrypoint.
func runProcess(
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
) int {
	return cli.RunProcess(arguments, input, output, diagnostics, logger)
}
