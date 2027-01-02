// Command mwan-cli sends operator queries and control RPCs to mwan-daemon
// over its local Unix socket or a TCP endpoint. It delegates execution to
// package cli and exits with the returned process status code.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/cli/internal/cli"
	grpcclient "goodkind.io/mwan/cli/internal/grpc"
	"goodkind.io/mwan/cli/internal/version"
)

// main runs mwan-cli and exits with its status
// code.
//
// Callstack: [start] > cli > command > gRPC
//
// Called by:
//
//	OS exec
//
// Calls:
//   - version.Current (version.go)
//   - grpcclient.NewDialer (client.go)
//   - cli.RunProcess (cli.go)
//   - [os.Exit]
//
// What it does:
//  1. Reads build metadata for debug logging.
//  2. Builds the gRPC daemon dialer.
//  3. Passes args, streams, and the dialer to
//     cli.RunProcess.
//  4. Exits the process with the returned code.
func main() {
	meta := version.Current()
	slog.Debug("mwan-cli process boundary", "version", meta.Version, "commit", meta.Commit)
	dialer := grpcclient.NewDialer()
	exitCode := cli.RunProcess(os.Args, os.Stdout, os.Stderr, dialer)
	os.Exit(exitCode)
}
