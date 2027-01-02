package runtime

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/core/output"
)

// resolveOutputFormat reads inherited --output and --json
// flags from command and rejects conflicting settings.
//
// Callstack: cli > flags > [resolve output] > core
//
// Called by:
//
//	presenterFromCommand (output_flags.go)
//	newRunCommand (run_command.go)
//	renderHelp (cli_help_rendering.go)
//
// Calls:
//   - output.ResolveFlagValues (in core/output)
//
// What it does:
//  1. Defaults to FormatText when command is nil or
//     lacks the persistent output flags.
//  2. Reads --output and --json flag state and
//     delegates validation to output.ResolveFlagValues.
//
// Example:
//
//	Passing --json --output csv returns a conflict
//	error before executing the subcommand.
func resolveOutputFormat(command *cobra.Command) (output.Format, error) {
	if command == nil {
		return output.FormatText, nil
	}

	outputRaw := ""
	hasOutputFlag := false
	outputChanged := false
	if outputFlag := command.Flags().Lookup(output.OutputFlagName); outputFlag != nil {
		outputRaw = outputFlag.Value.String()
		hasOutputFlag = true
		outputChanged = outputFlag.Changed
	}

	jsonMode := false
	if jsonFlag := command.Flags().Lookup(output.JSONFlagName); jsonFlag != nil {
		enabled, err := command.Flags().GetBool(output.JSONFlagName)
		if err != nil {
			wrapped := fmt.Errorf("read --%s flag: %w", output.JSONFlagName, err)
			slog.Warn("runtime: read json flag failed", "err", wrapped)

			return "", wrapped
		}

		jsonMode = enabled
	}

	resolved, err := output.ResolveFlagValues(outputRaw, hasOutputFlag, outputChanged, jsonMode)
	if err != nil {
		slog.Warn("runtime: resolve output format failed", "err", err)

		return "", fmt.Errorf("resolve output format: %w", err)
	}

	return resolved, nil
}

// presenterFromCommand builds an output.Presenter from
// a Cobra command output stream and inherited flags.
//
// Callstack: cli > command > [presenter] > output
//
// Called by:
//
//	newVersionCommand (command_tree.go)
//	boot.NewCommand (boot/command.go)
//	checks.Commands (checks/command.go)
//
// Calls:
//   - resolveOutputFormat (output_flags.go)
//
// What it does:
//  1. Resolves the active output format from command.
//  2. Binds command.OutOrStdout() into an output
//     Presenter.
//
// Example:
//
//	Running mwan-daemon --output csv version builds a
//	Presenter with FormatCSV writing to stdout.
func presenterFromCommand(command *cobra.Command) (output.Presenter, error) {
	format, err := resolveOutputFormat(command)
	if err != nil {
		return output.Presenter{Out: nil, Format: ""}, err
	}

	var out io.Writer
	if command != nil {
		out = command.OutOrStdout()
	}

	return output.Presenter{
		Out:    out,
		Format: format,
	}, nil
}
