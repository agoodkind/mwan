// Command mwan-daemon runs the unified Multi-WAN gateway daemon and its
// host-local boot and validation subcommands.
package main

import (
	"os"

	"goodkind.io/mwan/daemon/internal/runtime"
)

func main() {
	logger, closer := runtime.NewProcessLogger(os.Stderr)
	logger.Info("starting mwan-daemon")
	os.Exit(runtime.RunProcess(os.Args, os.Stdin, os.Stdout, os.Stderr, logger, closer))
}
