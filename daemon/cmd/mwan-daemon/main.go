// Command mwan-daemon runs the unified Multi-WAN gateway daemon and its
// host-local boot and validation subcommands.
package main

import (
	"log/slog"
	"os"

	"goodkind.io/mwan/daemon/internal/logging"
	"goodkind.io/mwan/daemon/internal/runtime"
	"goodkind.io/mwan/daemon/version"
)

func main() {
	logger, closer := logging.New(logging.Config{
		BuildVersion: version.BuildVersionString(),
		Handlers: []slog.Handler{
			slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}),
		},
	})
	os.Exit(runtime.RunProcess(os.Args, os.Stdin, os.Stdout, os.Stderr, logger, closer))
}
