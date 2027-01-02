// Package runtime builds and executes the mwan-daemon command tree and runs
// the unified Multi-WAN gateway daemon.
package runtime

import (
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/core/output"
	"goodkind.io/mwan/core/version"
	"goodkind.io/mwan/daemon/internal/backends/sysrepo"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/logging"
)

type commandName string

const (
	commandVersion            commandName = "version"
	commandCheckOwned         commandName = "check-owned-addresses"
	commandCheckNetwork       commandName = "check-network"
	commandCheckRelease       commandName = "check-release"
	commandCheckFirewall      commandName = "check-firewall"
	commandInspectFW          commandName = "inspect-firewall"
	commandUsageExitCode                  = 2
	sysrepoVersionUnavailable             = "unavailable"
)

const fullHelpTemplate = `{{with (or .Long .Short)}}{{. | trimTrailingWhitespaces}}

{{end}}Usage:{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if .Aliases}}

Aliases:
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

Examples:
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}

Available Commands:{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

Flags:
{{.LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

Global Flags:
{{.InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}
`

var (
	errProcessArgumentsMissing = errors.New("process arguments do not contain the executable path")
	errEmptyConfigPath         = errors.New("--config requires a nonempty configuration path")
)

// Execution records the selected command, its diagnostics stream, and its
// execution outcome.
type Execution struct {
	command     *cobra.Command
	diagnostics io.Writer
	err         error
	started     bool
	explicit    bool
}

// VersionReport holds compiled build and linked libsysrepo version strings.
type VersionReport struct {
	Version    string `json:"version"`
	Build      string `json:"build"`
	Libsysrepo string `json:"libsysrepo"`
}

// NewProcessLogger creates the default structured text logger for mwan-daemon.
//
// Command startup invokes NewProcessLogger before RunProcess so process entry
// configures logging with the compiled build version on the supplied writer.
//
// Example:
//
//	Starting mwan-daemon writes structured info log records to standard error
//	with the compiled build version attached to each record.
func NewProcessLogger(writer io.Writer) (*slog.Logger, io.Closer) {
	return logging.New(logging.Config{
		BuildVersion: version.BuildVersionString(),
		Handlers: []slog.Handler{
			slog.NewTextHandler(writer, &slog.HandlerOptions{Level: slog.LevelInfo}),
		},
	})
}

// RunProcess dispatches CLI arguments with
// manifest and closes the process logger.
//
// Callstack: start > [cli] > run > daemon
//
// Called by:
//
//	main (main.go) -> runProcess (daemon.go)
//
// Calls:
//   - runWithManifest (cli.go)
//   - closer.Close
//
// What it does:
//  1. If processArguments is empty, logs an
//     error and returns exit code 1.
//  2. Otherwise passes arguments after the binary
//     name to subcommand dispatch.
//  3. Closes closer and logs any close error.
//
// Example:
//
//	Running mwan-daemon run dispatches the run
//	command and flushes stderr logs on exit.
func RunProcess(
	processArguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
	closer io.Closer,
	manifest Manifest,
) int {
	var exitCode int
	if len(processArguments) == 0 {
		logger.Error("mwan-daemon process arguments are missing", "err", errProcessArgumentsMissing)
		exitCode = 1
	} else {
		exitCode = runWithManifest(
			processArguments[1:],
			input,
			output,
			diagnostics,
			logger,
			manifest,
		)
	}

	if err := closer.Close(); err != nil {
		logger.Error("mwan-daemon logger close failed", "err", err)
	}

	return exitCode
}

// Run executes the mwan-daemon command tree with the supplied arguments and
// standard streams, returning the process exit status.
//
// RunProcess and command tests call Run after configuring logging. Run
// delegates dispatch to Execute and maps Cobra usage errors to
// command-specific exit codes.
//
// Example:
//
//	Running mwan-daemon check-network with missing arguments writes usage text
//	to standard error and returns the check usage exit status.
func Run(
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
) int {
	return runWithManifest(
		arguments,
		input,
		output,
		diagnostics,
		logger,
		Manifest{Dataplanes: nil, Services: nil},
	)
}

// runWithManifest builds the CLI tree with
// manifest, runs the chosen command, and maps
// errors to an exit code.
//
// Callstack: start > [cli] > run > daemon
//
// Called by:
//
//	RunProcess or Run (cli.go)
//
// Calls:
//   - newRootCommandWithManifest (cli.go)
//   - Execute (cli.go)
//   - Execution.ExitCode (cli.go)
//
// What it does:
//  1. Wires the root Cobra command with manifest.
//  2. Runs the selected run, boot, version, or
//     check subcommand.
//  3. Maps failures to a process exit status.
func runWithManifest(
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
	manifest Manifest,
) int {
	boundary := func(subcommand string) {
		logger.Info(
			"mwan-daemon boundary",
			"build",
			version.BuildVersionString(),
			"subcommand",
			subcommand,
		)
	}
	rootBuilder := func(started *bool, record func(string)) *cobra.Command {
		return newRootCommandWithManifest(started, record, manifest)
	}
	result, exit := Execute[checks.ExitCodeError](
		rootBuilder,
		boundary,
		arguments,
		input,
		output,
		diagnostics,
	)

	return result.ExitCode(int(exit), nil, usageExitCode)
}

// Execute builds and runs the command tree returned by rootCommand with the
// supplied streams and returns the Execution summary plus any typed error E.
//
// Run calls Execute to record whether Cobra started a subcommand before
// failing. ExitCode reads that state to omit usage text on runtime failures.
//
// Example:
//
//	When mwan-daemon link-setup fails after starting because
//	/etc/mwan/network.json is unreadable, ExitCode omits usage text.
func Execute[E error](
	rootCommand func(*bool, func(string)) *cobra.Command,
	boundary func(string),
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
) (Execution, E) {
	started := false
	root := rootCommand(&started, boundary)
	root.SetIn(input)
	root.SetOut(output)
	root.SetErr(diagnostics)
	if arguments == nil {
		arguments = []string{}
	}

	root.SetArgs(arguments)
	command, err := root.ExecuteC()
	if command == nil {
		command = root
	}

	exit, explicit := errors.AsType[E](err)

	return Execution{
		command:     command,
		diagnostics: diagnostics,
		err:         err,
		started:     started,
		explicit:    explicit,
	}, exit
}

// ExitCode converts a command execution result into a process exit status.
//
// It writes error text and optional usage text to diagnostics, suppressing
// usage text when a subcommand started executing and silenced usage output.
//
// Example:
//
//	When check-network exits after reading a malformed JSON file, ExitCode
//	writes the error message to standard error without printing help text and
//	returns exit status 1.
func (result Execution) ExitCode(code int, cause error, usageCode func(*cobra.Command) int) int {
	if result.err == nil {
		return 0
	}

	showUsage := !result.started || !result.command.SilenceUsage
	if result.explicit {
		if cause != nil {
			fmt.Fprintf(result.diagnostics, "%s: %v\n", result.command.CommandPath(), cause)
		}

		if showUsage {
			fmt.Fprint(result.diagnostics, result.command.UsageString())
		}

		return code
	}

	fmt.Fprintf(result.diagnostics, "%s: %v\n", result.command.CommandPath(), result.err)
	if !showUsage {
		return 1
	}

	fmt.Fprint(result.diagnostics, result.command.UsageString())

	return usageCode(result.command)
}

func newRootCommand(started *bool, boundary func(string)) *cobra.Command {
	return newRootCommandWithManifest(
		started,
		boundary,
		Manifest{Dataplanes: nil, Services: nil},
	)
}

// newRootCommandWithManifest builds the Cobra
// command tree and passes manifest to run.
//
// Callstack: start > [cli] > run > daemon
//
// Called by:
//
//	runWithManifest -> Execute (cli.go)
//
// Calls:
//   - newRunCommand (start.go)
//   - boot.NewCommand (boot/command.go)
//   - newVersionCommand (cli.go)
//   - checks.Commands (checks/command.go)
//
// What it does:
//  1. Creates the root mwan-daemon command.
//  2. Registers run, boot, version, and check
//     subcommands.
//  3. Installs custom help rendering and
//     boundary logging hooks.
func newRootCommandWithManifest(
	started *bool,
	boundary func(string),
	manifest Manifest,
) *cobra.Command {
	root := &cobra.Command{
		Use:   "mwan-daemon",
		Short: "Run the Multi-WAN gateway daemon and host validation checks.",
		Long: "Use mwan-daemon to run the unified Multi-WAN gateway daemon, " +
			"render early-boot link files, and run host validation checks. " +
			"Run mwan-daemon without a command to list available commands.",
		SilenceErrors: true,
		SilenceUsage:  true,
		Args:          cobra.NoArgs,
	}
	root.Example = "  mwan-daemon run --role wan --config /etc/mwan/config.toml\n" +
		"  mwan-daemon check-network /etc/mwan/network.json /usr/local/share/wanconfig/yang"
	root.RunE = func(command *cobra.Command, _ []string) error { return command.Help() }
	root.CompletionOptions.DisableDefaultCmd = true
	root.PersistentFlags().String(
		output.OutputFlagName,
		string(output.FormatText),
		"Output format: text, json, csv, or tsv.",
	)
	root.PersistentFlags().Bool(output.JSONFlagName, false, "Shorthand for --output json.")
	root.AddCommand(
		newRunCommand(manifest),
		boot.NewCommand(presenterFromCommand),
		newVersionCommand(),
	)
	root.AddCommand(checks.Commands(presenterFromCommand)...)
	addHelpCommand(root)
	installHelpRendering(root, started, boundary)
	root.SilenceUsage = true

	return root
}

func addHelpCommand(root *cobra.Command) {
	root.InitDefaultHelpCmd()

	for _, command := range root.Commands() {
		if command.Name() == "help" {
			command.Long = "Print help for a command path. Omit the path to print the root help."
			command.Example = "  mwan-daemon help run\n  mwan-daemon help check-network"

			return
		}
	}
}

func installHelpRendering(command *cobra.Command, started *bool, boundary func(string)) {
	command.SetUsageTemplate(fullHelpTemplate)
	command.SetHelpTemplate(`{{.UsageString}}`)
	command.SilenceUsage = false
	validate := command.PreRunE

	command.PreRunE = func(current *cobra.Command, arguments []string) error {
		if option := current.Flags().Lookup("config"); option != nil && option.Changed &&
			option.Value.String() == "" {
			return errEmptyConfigPath
		}

		if _, err := resolveOutputFormat(current); err != nil {
			slog.Warn("cli: resolve output format failed", "err", err)

			return fmt.Errorf("resolve output format: %w", err)
		}

		if validate != nil {
			return validate(current, arguments)
		}

		return nil
	}
	for _, child := range command.Commands() {
		installHelpRendering(child, started, boundary)
	}

	if command.RunE != nil {
		execute := command.RunE
		command.RunE = func(current *cobra.Command, arguments []string) error {
			*started = true
			current.SilenceUsage = true
			if current.Parent() != nil && !current.HasSubCommands() {
				top := current
				for top.Parent() != nil && top.Parent().Parent() != nil {
					top = top.Parent()
				}

				verbose := current.Flags().Lookup("verbose")
				if verbose == nil || verbose.Value.String() == "true" {
					boundary(top.Name())
				}
			}

			return execute(current, arguments)
		}
	}
}

// resolveOutputFormat reads inherited --output and --json
// flags from command and rejects conflicting settings.
//
// Callstack: cli > flags > [resolve output] > core
//
// Called by:
//
//	presenterFromCommand (cli.go)
//	newRunCommand (start.go)
//	installHelpRendering (cli.go)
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
//	newVersionCommand (cli.go)
//	boot.NewCommand (boot/command.go)
//	checks.Commands (checks/command.go)
//
// Calls:
//   - resolveOutputFormat (cli.go)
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

func newVersionCommand() *cobra.Command {
	command := &cobra.Command{
		Use:     "version",
		Short:   "Print the compiled build and linked library versions.",
		Long:    "Print the compiled build and linked library versions.",
		Example: "  mwan-daemon version",
		Args:    cobra.NoArgs,
	}
	command.RunE = func(current *cobra.Command, _ []string) error {
		presenter, err := presenterFromCommand(current)
		if err != nil {
			slog.Warn("version: resolve presenter failed", "err", err)

			return fmt.Errorf("version presenter: %w", err)
		}

		if err := presenter.Present(collectVersionReport()); err != nil {
			slog.Warn("version: present report failed", "err", err)

			return fmt.Errorf("present version report: %w", err)
		}

		return nil
	}

	return command
}

// WriteText writes the version summary line to output.
//
// Example:
//
//	Writing VersionReport{Version: "1.0.0", Build: "commit=abc", Libsysrepo: "7.0.0"}
//	emits "version=1.0.0 commit=abc libsysrepo=7.0.0\n".
func (report VersionReport) WriteText(output io.Writer) error {
	if _, err := fmt.Fprintf(
		output,
		"version=%s %s libsysrepo=%s\n",
		report.Version,
		report.Build,
		report.Libsysrepo,
	); err != nil {
		slog.Warn("version: write text output failed", "err", err)

		return fmt.Errorf("write version summary: %w", err)
	}

	return nil
}

// TableHeaders returns CSV and TSV column names for VersionReport.
//
// Example:
//
//	["version", "build", "libsysrepo"]
func (VersionReport) TableHeaders() []string {
	return []string{"version", "build", "libsysrepo"}
}

// TableRows returns one tabular row containing the compiled version fields.
//
// Example:
//
//	[["1.0.0", "commit=abc", "7.0.0"]]
func (report VersionReport) TableRows() [][]string {
	return [][]string{{report.Version, report.Build, report.Libsysrepo}}
}

func collectVersionReport() VersionReport {
	return VersionReport{
		Version:    version.BuildVersion(),
		Build:      version.BuildVersionString(),
		Libsysrepo: linkedSysrepoVersion(),
	}
}

func linkedSysrepoVersion() string {
	sysrepoVersion, err := sysrepo.Version()
	if err != nil {
		return sysrepoVersionUnavailable
	}

	return sysrepoVersion
}

func usageExitCode(command *cobra.Command) int {
	for current := command; current != nil; current = current.Parent() {
		switch commandName(current.Name()) {
		case commandCheckOwned,
			commandCheckNetwork,
			commandCheckRelease,
			commandCheckFirewall,
			commandInspectFW:
			return checks.ExitCheckUsage
		case commandVersion:
			return commandUsageExitCode
		}
	}

	return 1
}
