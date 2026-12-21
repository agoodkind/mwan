// Command mwan-daemon runs the Multi-WAN gateway daemon process lifecycle.
package main

import (
	"io"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/runtime"
)

func runProcess(
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
	closer io.Closer,
) int {
	return runtime.RunProcess(arguments, input, output, diagnostics, logger, closer)
}
