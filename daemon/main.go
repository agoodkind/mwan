package main

import (
	"os"

	"goodkind.io/mwan/daemon/internal/runtime"
)

// main starts logging, runs mwan-daemon, and
// exits with its status code.
//
// Callstack: [start] > cli > daemon > controller
//
// Called by:
//
//	OS exec
//
// Calls:
//   - runtime.NewProcessLogger (command_tree.go)
//   - runProcess (daemon.go)
//
// What it does:
//  1. Sets up structured logging on stderr.
//  2. Runs the daemon with its startup manifest.
//  3. Exits the process with the returned code.
func main() {
	logger, closer := runtime.NewProcessLogger(os.Stderr)
	logger.Info("starting mwan-daemon")
	os.Exit(runProcess(os.Args, os.Stdin, os.Stdout, os.Stderr, logger, closer))
}
