// Package cli builds and executes the
// mwan-fieldtest Cobra command tree.
//
// Example:
//
//	Running "mwan-fieldtest version" prints the
//	stamped version and commit hash.
package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/fieldtest/internal/version"
)

var errProcessArgumentsMissing = errors.New("process arguments do not contain the executable path")

// NewProcessLogger creates the default structured
// text logger for mwan-fieldtest.
//
// Callstack: start > [cli] > logging
//
// Called by:
//
//	main (main.go)
//
// What it does:
//  1. Builds a text [slog.Logger] writing info
//     and higher records to writer.
//
// Example:
//
//	Starting mwan-fieldtest writes structured info
//	log records to standard error.
func NewProcessLogger(writer io.Writer) *slog.Logger {
	return slog.New(
		slog.NewTextHandler(
			writer,
			&slog.HandlerOptions{
				AddSource:   false,
				Level:       slog.LevelInfo,
				ReplaceAttr: nil,
			},
		),
	)
}

// RunProcess dispatches CLI process arguments
// and returns the process exit status.
//
// Callstack: start > entry > [cli] > version
//
// Called by:
//
//	main (main.go) -> runProcess (fieldtest.go)
//
// Calls:
//   - Run (command_tree.go)
//
// What it does:
//  1. Rejects empty processArguments with exit 1.
//  2. Strips argv[0] and dispatches subcommands
//     through Run.
//
// Example:
//
//	Running "mwan-fieldtest version" prints the
//	build version and returns exit code 0.
func RunProcess(
	processArguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
) int {
	if len(processArguments) == 0 {
		logger.Error(
			"mwan-fieldtest process arguments are missing",
			"err",
			errProcessArgumentsMissing,
		)

		return 1
	}

	return Run(processArguments[1:], input, output, diagnostics, logger)
}

// Run builds and executes the mwan-fieldtest
// command tree with the supplied arguments and
// standard streams.
//
// Callstack: start > entry > [cli] > version
//
// Called by:
//
//	RunProcess (command_tree.go)
//
// Calls:
//   - newRootCommand (command_tree.go)
//
// What it does:
//  1. Wires standard streams and arguments onto
//     the root Cobra command.
//  2. Executes the chosen subcommand.
//  3. Logs execution errors and returns exit 1.
//
// Example:
//
//	Passing ["version"] writes
//	"mwan-fieldtest dev (unknown)" and returns 0.
func Run(
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
) int {
	root := newRootCommand(logger)
	root.SetIn(input)
	root.SetOut(output)
	root.SetErr(diagnostics)
	if arguments == nil {
		arguments = []string{}
	}

	root.SetArgs(arguments)
	if err := root.Execute(); err != nil {
		logger.Error("mwan-fieldtest command failed", "err", err)

		return 1
	}

	return 0
}

// newRootCommand builds the root Cobra command
// for mwan-fieldtest.
//
// Callstack: start > entry > [cli] > version
//
// Called by:
//
//	Run (command_tree.go)
//
// Calls:
//   - newVersionCommand (command_tree.go)
//
// What it does:
//  1. Creates the root mwan-fieldtest command.
//  2. Registers subcommands on the root command.
func newRootCommand(logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{
		Use:           "mwan-fieldtest",
		Short:         "Run real-traffic tests against an mwan gateway",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newVersionCommand(logger))

	return root
}

// newVersionCommand builds the version
// subcommand.
//
// Callstack: start > entry > [cli] > version
//
// Called by:
//
//	newRootCommand (command_tree.go)
//
// Calls:
//   - version.Current (version.go)
//
// What it does:
//  1. Reads link-time build metadata.
//  2. Writes version and commit hash to stdout.
func newVersionCommand(logger *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print mwan-fieldtest build version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			meta := version.Current()
			_, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"mwan-fieldtest %s (%s)\n",
				meta.Version,
				meta.Commit,
			)
			if err != nil {
				logger.Error("write version output failed", "err", err)

				return fmt.Errorf("write version output: %w", err)
			}

			return nil
		},
	}
}
