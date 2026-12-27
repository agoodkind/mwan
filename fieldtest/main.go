package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/fieldtest/internal/cli"
)

// main starts logging, runs mwan-fieldtest, and
// exits with its status code.
//
// Callstack: [start] > cli > version
//
// Called by:
//
//	OS exec
//
// Calls:
//   - cli.NewProcessLogger (command_tree.go)
//   - runProcess (fieldtest.go)
//
// What it does:
//  1. Sets up structured logging on stderr.
//  2. Runs mwan-fieldtest with process arguments.
//  3. Exits the process with the returned code.
func main() {
	logger := cli.NewProcessLogger(os.Stderr)
	slog.SetDefault(logger)
	logger.Info("starting mwan-fieldtest")
	os.Exit(runProcess(os.Args, os.Stdin, os.Stdout, os.Stderr, logger))
}
