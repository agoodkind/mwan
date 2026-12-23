package cli

// Subcommand builders wire Cobra flags to lab.json loading, test selection,
// executor calls, and result formatting.
//
// Example:
//
//	"mwan-fieldtest run changes clean-restart --config lab.json" loads
//	lab.json, selects the test, calls executor.Run, and prints verdicts.

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/result"
)

const (
	maxSelectorArgs = 2
	proveArgCount   = 2
)

func newListCommand(tests []harness.Test) *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all registered fieldtest tests.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeList(cmd.OutOrStdout(), tests, asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, flagJSON, false, "Format output as JSON.")

	return cmd
}

func newDescribeCommand(tests []harness.Test) *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "describe [group] [id]",
		Short: "Describe matching fieldtest tests and their provable faults.",
		Args:  cobra.MaximumNArgs(maxSelectorArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			selected, err := harness.Select(tests, args)
			if err != nil {
				slog.Error("select tests for describe failed", "err", err)

				return fmt.Errorf("select tests: %w", err)
			}

			return writeDescribe(cmd.OutOrStdout(), selected, asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, flagJSON, false, "Format output as JSON.")

	return cmd
}

func newRunCommand(tests []harness.Test, executor harness.Executor) *cobra.Command {
	var opts harness.RunOptions

	cmd := &cobra.Command{
		Use:   "run [group] [id]",
		Short: "Run matching fieldtest tests against the real gateway in lab.json.",
		Args:  cobra.MaximumNArgs(maxSelectorArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateRunOptions(opts); err != nil {
				return err
			}

			if executor == nil {
				return ErrExecutorRequired
			}

			cfg, err := lab.Load(opts.ConfigPath)
			if err != nil {
				slog.Error("load lab config for run failed", "path", opts.ConfigPath, "err", err)

				return fmt.Errorf("load lab config: %w", err)
			}

			selected, err := harness.Select(tests, args)
			if err != nil {
				slog.Error("select tests for run failed", "err", err)

				return fmt.Errorf("select tests: %w", err)
			}

			runs, err := executor.Run(cmd.Context(), selected, cfg, opts)
			if err != nil {
				slog.Error("execute fieldtest run failed", "err", err)

				return fmt.Errorf("execute run: %w", err)
			}

			if writeErr := writeRuns(cmd.OutOrStdout(), runs, opts.JSON); writeErr != nil {
				return writeErr
			}

			if code := result.ExitCode(runs); code != 0 {
				return exitError{code: code, err: nil}
			}

			return nil
		},
	}
	bindRunFlags(cmd, &opts)

	return cmd
}

func newProveCommand(tests []harness.Test, executor harness.Executor) *cobra.Command {
	var opts harness.RunOptions

	cmd := &cobra.Command{
		Use:   "prove <group> <id>",
		Short: "Inject every fault declared in Catches and verify the test fails.",
		Args:  cobra.ExactArgs(proveArgCount),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateRunOptions(opts); err != nil {
				return err
			}

			if executor == nil {
				return ErrExecutorRequired
			}

			cfg, err := lab.Load(opts.ConfigPath)
			if err != nil {
				slog.Error("load lab config for prove failed", "path", opts.ConfigPath, "err", err)

				return fmt.Errorf("load lab config: %w", err)
			}

			selected, err := harness.Select(tests, args)
			if err != nil {
				slog.Error("select test for prove failed", "err", err)

				return fmt.Errorf("select test: %w", err)
			}

			if len(selected) != 1 {
				slog.Error(
					"prove requires one test",
					"matched",
					len(selected),
					"err",
					ErrInvalidArguments,
				)

				return fmt.Errorf(
					"%w: prove requires exactly one test, matched %d",
					ErrInvalidArguments,
					len(selected),
				)
			}

			report, err := executor.Prove(cmd.Context(), selected[0], cfg, opts)
			if err != nil {
				slog.Error("execute fieldtest prove failed", "err", err)

				return fmt.Errorf("execute prove: %w", err)
			}

			if writeErr := writeProve(cmd.OutOrStdout(), report, opts.JSON); writeErr != nil {
				return writeErr
			}

			if !report.Passed {
				return exitError{code: 1, err: nil}
			}

			return nil
		},
	}
	bindRunFlags(cmd, &opts)

	return cmd
}

func newRestoreCommand(executor harness.Executor) *cobra.Command {
	var configPath string

	cmd := &cobra.Command{
		Use:   "restore",
		Short: "Undo load-host changes recorded for the lab configuration.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(configPath) == "" {
				return ErrConfigRequired
			}

			if executor == nil {
				return ErrExecutorRequired
			}

			cfg, err := lab.Load(configPath)
			if err != nil {
				slog.Error("load lab config for restore failed", "path", configPath, "err", err)

				return fmt.Errorf("load lab config: %w", err)
			}

			if err := executor.Restore(cmd.Context(), cfg); err != nil {
				slog.Error("restore lab state failed", "err", err)

				return fmt.Errorf("restore lab: %w", err)
			}

			if _, err := fmt.Fprintln(cmd.OutOrStdout(), "restore complete"); err != nil {
				slog.Error("write restore output failed", "err", err)

				return fmt.Errorf("write restore output: %w", err)
			}

			return nil
		},
	}
	cmd.Flags().StringVar(&configPath, flagConfig, "", "Path to lab.json configuration file.")

	return cmd
}

func bindRunFlags(cmd *cobra.Command, opts *harness.RunOptions) {
	flags := cmd.Flags()
	flags.StringVar(&opts.ConfigPath, flagConfig, "", "Path to lab.json configuration file.")
	flags.IntVar(&opts.MTU, flagMTU, 0, "Override test MTU sweep with one MTU value.")
	flags.DurationVar(&opts.Duration, flagDuration, 0, "Override test traffic duration.")
	flags.StringSliceVar(&opts.Allow, flagAllow, nil, "Explicitly allow risky test actions.")
	flags.BoolVar(&opts.JSON, flagJSON, false, "Format output as JSON.")
}

func validateRunOptions(opts harness.RunOptions) error {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		return ErrConfigRequired
	}

	if opts.MTU < 0 || (opts.MTU > 0 && opts.MTU < harness.MinIPv6LinkMTU) {
		slog.Error("invalid mtu flag", "mtu", opts.MTU, "err", ErrInvalidArguments)

		return fmt.Errorf(
			"%w: --mtu must be 0 or at least %d (RFC 8200)",
			ErrInvalidArguments,
			harness.MinIPv6LinkMTU,
		)
	}

	if opts.Duration < 0 {
		slog.Error("negative duration flag", "duration", opts.Duration, "err", ErrInvalidArguments)

		return fmt.Errorf("%w: --duration must be non-negative", ErrInvalidArguments)
	}

	return nil
}
