package main

import (
	"os"

	"goodkind.io/mwan/daemon/internal/runtime"
)

func main() {
	logger, closer := runtime.NewProcessLogger(os.Stderr)
	logger.Info("starting mwan-daemon")
	os.Exit(runProcess(os.Args, os.Stdin, os.Stdout, os.Stderr, logger, closer))
}
