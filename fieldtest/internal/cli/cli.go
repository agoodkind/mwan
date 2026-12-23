// Package cli defines the Cobra command tree and
// output formatting for mwan-fieldtest.
//
// Example:
//
//	Running "mwan-fieldtest list" prints every
//	registered test group, ID, required capability,
//	and plain-English summary.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/version"
)

const (
	flagConfig   = "config"
	flagJSON     = "json"
	flagMTU      = "mtu"
	flagDuration = "duration"
	flagAllow    = "allow"
)

var (
	// ErrExecutorRequired reports that run, prove, or
	// restore was invoked without an Executor wired.
	ErrExecutorRequired = errors.New("fieldtest executor is not configured")
	// ErrConfigRequired reports that --config was
	// omitted for a command that requires lab.json.
	ErrConfigRequired = errors.New("lab config path is required (--config)")
	// ErrInvalidArguments reports invalid CLI
	// positional arguments or flag values.
	ErrInvalidArguments = errors.New("invalid command arguments")
)

type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}

	return e.err.Error()
}

func (e exitError) Unwrap() error { return e.err }

// NewRootCommand builds the mwan-fieldtest Cobra
// root command and validates every registered test.
//
// Callstack: start > [cli] > harness
//
// Called by:
//
//	RunProcess (cli.go)
//	CLI unit tests (cli_test.go)
//
// Calls:
//   - harness.Validate (harness/test.go)
//   - newListCommand (commands.go)
//   - newDescribeCommand (commands.go)
//   - newRunCommand (commands.go)
//   - newProveCommand (commands.go)
//   - newRestoreCommand (commands.go)
//
// What it does:
//  1. Validates all registered tests before any
//     subcommand can execute.
//  2. Registers list, describe, run, prove, and
//     restore subcommands with stdout and stderr.
//
// Example:
//
//	NewRootCommand rejects a duplicate test ID
//	before Cobra parses command arguments.
func NewRootCommand(
	tests []harness.Test,
	executor harness.Executor,
	stdout io.Writer,
	stderr io.Writer,
) (*cobra.Command, error) {
	if err := harness.Validate(tests); err != nil {
		slog.Error("validate test registry failed", "err", err)

		return nil, fmt.Errorf("validate test registry: %w", err)
	}

	meta := version.Current()
	root := &cobra.Command{
		Use:           "mwan-fieldtest",
		Short:         "Run real-packet tests against an mwan gateway.",
		Version:       fmt.Sprintf("%s (%s)", meta.Version, meta.Commit),
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)

	root.AddCommand(
		newListCommand(tests),
		newDescribeCommand(tests),
		newRunCommand(tests, executor),
		newProveCommand(tests, executor),
		newRestoreCommand(executor),
	)

	return root, nil
}

// RunProcess executes the mwan-fieldtest CLI for
// args and returns the process exit status code.
//
// Callstack: start > [cli]
//
// Called by:
//
//	main (cmd/mwan-fieldtest/main.go)
//
// Calls:
//   - NewRootCommand (cli.go)
//
// What it does:
//  1. Builds the validated root command.
//  2. Executes Cobra with args[1:] when present.
//  3. Maps command errors and non-passing verdicts
//     to non-zero exit codes.
//
// Example:
//
//	Running "mwan-fieldtest list" returns exit code
//	0 after printing registered tests.
func RunProcess(
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	tests []harness.Test,
	executor harness.Executor,
) int {
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	root, err := NewRootCommand(tests, executor, stdout, stderr)
	if err != nil {
		logger.Error("initialize cli failed", "err", err)
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)

		return 1
	}

	if len(args) > 1 {
		root.SetArgs(args[1:])
	} else {
		root.SetArgs([]string{})
	}

	if err := root.ExecuteContext(context.Background()); err != nil {
		if coded, ok := errors.AsType[exitError](err); ok {
			if coded.err != nil {
				_, _ = fmt.Fprintf(stderr, "error: %v\n", coded.err)
			}

			return coded.code
		}

		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)

		return 1
	}

	return 0
}
