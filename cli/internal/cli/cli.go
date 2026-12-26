// Package cli implements the cobra command tree, gRPC transport wiring, and
// text or JSON rendering for the mwan-cli operator binary. Every subcommand
// except version opens a gRPC channel to mwan-daemon over a Unix domain
// socket or TCP address and writes formatted output to the command output
// writer.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

// Transport constants configure default mwan-daemon socket discovery and unary
// RPC deadlines for mwan-cli.
const (
	DefaultSocketPath = "/run/mwan-daemon.sock"
	DefaultTimeout    = 10 * time.Second
	unixTargetPrefix  = "unix://"
)

// Sentinel errors classify input validation failures and daemon-reported
// operation failures before callers exit.
var (
	ErrInvalidOutputFormat     = errors.New("invalid output format")
	ErrConflictingOutputFlags  = errors.New("conflicting output format flags")
	ErrUnsupportedOutputFormat = errors.New("output format not supported for this command")
	ErrInvalidTimeout          = errors.New("timeout must be positive")
	ErrEmptySocketPath         = errors.New("socket path must not be empty")
	ErrEmptyPingTarget         = errors.New("ping target must not be empty")
	ErrInvalidPingCount        = errors.New("ping count must not be negative")
	ErrInvalidPingTimeout      = errors.New("ping timeout must not be negative")
	ErrRemoteOperationFailed   = errors.New("daemon reported operation failure")
)

// Options supplies optional I/O writers and gRPC dial options for the root
// cobra command. Zero-value writers fall back to cobra's standard streams, and
// empty DialOptions connects with insecure credentials.
type Options struct {
	Stdout      io.Writer
	Stderr      io.Writer
	DialOptions []grpc.DialOption
}

// globalFlags stores persistent root flag values parsed by cobra before any
// subcommand action runs.
type globalFlags struct {
	socket         string
	addr           string
	timeout        time.Duration
	output         string
	jsonOutput     bool
	resolvedFormat OutputFormat

	presentOverride      func(io.Writer, OutputFormat, Result) error
	presentEventOverride func(io.Writer, OutputFormat, StreamEvent) error
}

// presentResult routes result through the single Presenter chokepoint (or a
// test observer when installed).
func (f *globalFlags) presentResult(writer io.Writer, result Result) error {
	if f.presentOverride != nil {
		return f.presentOverride(writer, f.resolvedFormat, result)
	}

	presenter := Presenter{
		Format: f.resolvedFormat,
		Out:    writer,
	}

	return presenter.Present(result)
}

// presentStreamEvent routes event through the single Presenter chokepoint (or
// a test observer when installed).
func (f *globalFlags) presentStreamEvent(writer io.Writer, event StreamEvent) error {
	if f.presentEventOverride != nil {
		return f.presentEventOverride(writer, f.resolvedFormat, event)
	}

	presenter := Presenter{
		Format: f.resolvedFormat,
		Out:    writer,
	}

	return presenter.PresentEvent(event)
}

// RunProcess runs mwan-cli with signal handling
// and returns a process exit code.
//
// Callstack: start > [cli] > command > gRPC
//
// Called by:
//
//	main (main.go)
//
// Calls:
//   - [signal.NotifyContext]
//   - Execute (cli.go)
//
// What it does:
//  1. Cancels execution on interrupt or SIGTERM.
//  2. Drops the binary name from argv when
//     present.
//  3. Runs Execute and returns 0 on success or
//     1 after logging a failure.
//
// Example:
//
//	Running mwan-cli status in JSON mode writes
//	JSON status to stdout and returns exit code 0.
func RunProcess(argv []string, stdout io.Writer, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var cmdArgs []string
	if len(argv) > 1 {
		cmdArgs = argv[1:]
	}

	opts := Options{
		Stdout:      stdout,
		Stderr:      stderr,
		DialOptions: nil,
	}

	if err := Execute(ctx, cmdArgs, opts); err != nil {
		slog.Error("mwan-cli command failed", "err", err)

		return 1
	}

	return 0
}

// Execute builds the root command and runs the
// chosen subcommand in process.
//
// Callstack: start > [cli] > command > gRPC
//
// Called by:
//
//	RunProcess (cli.go)
//
// Calls:
//   - executeWithBuilder (cli.go)
//   - newRootCommand (cli.go, builder)
//
// What it does:
//  1. Builds the root cobra command with opts.
//  2. Runs the selected subcommand under ctx.
//  3. Returns flag or RPC errors directly without
//     calling [os.Exit].
//
// Example:
//
//	Passing a non-positive --timeout returns
//	ErrInvalidTimeout and keeps the caller running.
func Execute(ctx context.Context, args []string, opts Options) error {
	return executeWithBuilder(ctx, newRootCommand, args, opts)
}

func executeWithBuilder(
	ctx context.Context,
	build func(Options) *cobra.Command,
	args []string,
	opts Options,
) error {
	rootCmd := build(opts)
	rootCmd.SetArgs(args)

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		slog.Error("CLI command execution failed", "args", args, "err", err)

		return fmt.Errorf("execute command: %w", err)
	}

	return nil
}

// newRootCommand builds the mwan-cli command
// tree and binds persistent flags.
//
// Callstack: start > [cli] > command > gRPC
//
// Called by:
//
//	Execute -> executeWithBuilder (cli.go)
//
// Calls:
//   - validateGlobalFlags (cli.go, pre-run)
//   - newStatusCommand, newForwardingCommand,
//     newOVSRulesCommand, newBGPCommand,
//     newPingCommand, newWatchCommand,
//     newConfigStateCommand,
//     newSystemInfoCommand,
//     newVersionCommand (commands.go)
//
// What it does:
//  1. Binds socket, addr, timeout, output, and
//     json flags on the root command.
//  2. Checks global flags before any subcommand
//     runs.
//  3. Registers all operator subcommands.
func newRootCommand(opts Options) *cobra.Command {
	flags := &globalFlags{
		socket:               DefaultSocketPath,
		addr:                 "",
		timeout:              DefaultTimeout,
		output:               string(FormatText),
		jsonOutput:           false,
		resolvedFormat:       FormatText,
		presentOverride:      nil,
		presentEventOverride: nil,
	}

	return newRootCommandWithFlags(opts, flags)
}

func newRootCommandWithFlags(opts Options, flags *globalFlags) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "mwan-cli",
		Short:         "Operator CLI for mwan-daemon",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return validateGlobalFlags(cmd, flags)
		},
	}

	if opts.Stdout != nil {
		rootCmd.SetOut(opts.Stdout)
	}

	if opts.Stderr != nil {
		rootCmd.SetErr(opts.Stderr)
	}

	persistent := rootCmd.PersistentFlags()
	persistent.StringVar(
		&flags.socket,
		"socket",
		DefaultSocketPath,
		"Unix domain socket path for mwan-daemon",
	)
	persistent.StringVar(
		&flags.addr,
		"addr",
		"",
		"TCP host:port address for mwan-daemon (overrides --socket)",
	)
	persistent.DurationVar(&flags.timeout, "timeout", DefaultTimeout, "RPC request timeout")
	persistent.StringVar(
		&flags.output,
		"output",
		string(FormatText),
		"Output format: text, json, csv, or tsv",
	)
	persistent.BoolVar(
		&flags.jsonOutput,
		"json",
		false,
		"Render output as JSON (shorthand for --output json)",
	)

	rootCmd.AddCommand(
		newStatusCommand(opts, flags),
		newForwardingCommand(opts, flags),
		newOVSRulesCommand(opts, flags),
		newCardMetricsCommand(opts, flags),
		newBGPCommand(opts, flags),
		newPingCommand(opts, flags),
		newWatchCommand(opts, flags),
		newConfigStateCommand(opts, flags),
		newSystemInfoCommand(opts, flags),
		newVersionCommand(flags),
	)

	return rootCmd
}

// resolveOutputFormat validates --output and --json together and returns the
// single OutputFormat used by Presenter.
func resolveOutputFormat(cmd *cobra.Command, flags *globalFlags) (OutputFormat, error) {
	parsed := OutputFormat(flags.output)
	switch parsed {
	case FormatText, FormatJSON, FormatCSV, FormatTSV:
	default:
		err := fmt.Errorf(
			"%w: %q (expected text, json, csv, or tsv)",
			ErrInvalidOutputFormat,
			flags.output,
		)
		slog.Error("invalid output format flag", "output", flags.output, "err", err)

		return "", err
	}

	outputChanged := cmd.Flags().Changed("output")
	if flags.jsonOutput {
		if outputChanged && parsed != FormatJSON {
			err := fmt.Errorf(
				"%w: --json cannot be combined with --output %s",
				ErrConflictingOutputFlags,
				parsed,
			)
			slog.Error("conflicting output format flags", "output", parsed, "err", err)

			return "", err
		}

		return FormatJSON, nil
	}

	return parsed, nil
}

// validateGlobalFlags checks persistent root flags after cobra parses them
// and before any subcommand runs. It resolves output format flags and rejects
// invalid formats, conflicting flags, non-positive timeouts, and empty socket
// paths when --addr is unset.
func validateGlobalFlags(cmd *cobra.Command, flags *globalFlags) error {
	format, err := resolveOutputFormat(cmd, flags)
	if err != nil {
		return err
	}

	flags.resolvedFormat = format

	if flags.timeout <= 0 {
		timeoutErr := fmt.Errorf("%w: %s", ErrInvalidTimeout, flags.timeout)
		slog.Error("non-positive timeout flag", "timeout", flags.timeout, "err", timeoutErr)

		return timeoutErr
	}

	if strings.TrimSpace(flags.addr) == "" && strings.TrimSpace(flags.socket) == "" {
		slog.Error("empty daemon socket path", "err", ErrEmptySocketPath)

		return ErrEmptySocketPath
	}

	return nil
}

// resolveTarget converts the parsed --addr and --socket flags into a gRPC
// target string. A non-empty --addr takes precedence over --socket; Unix
// paths receive the unix:// prefix unless already present.
func resolveTarget(flags *globalFlags) string {
	addr := strings.TrimSpace(flags.addr)
	if addr != "" {
		return addr
	}

	socket := strings.TrimSpace(flags.socket)
	if strings.HasPrefix(socket, unixTargetPrefix) {
		return socket
	}

	return unixTargetPrefix + socket
}

// withClient dials mwan-daemon over Unix socket
// or TCP and runs callback.
//
// Callstack: start > cli > command > [gRPC]
//
// Called by:
//
//	subcommand RunE handlers (commands.go)
//
// Calls:
//   - resolveTarget (cli.go)
//   - grpc.NewClient
//   - mwanv1.NewMwanDaemonClient
//   - callback
//
// What it does:
//  1. Resolves the target address from flags.
//  2. Opens a gRPC client and closes it on exit.
//  3. Adds a deadline when timeout is positive
//     and runs callback.
func withClient(
	cmd *cobra.Command,
	opts Options,
	flags *globalFlags,
	timeout time.Duration,
	callback func(context.Context, mwanv1.MwanDaemonClient) error,
) error {
	target := resolveTarget(flags)

	dialOpts := opts.DialOptions
	if len(dialOpts) == 0 {
		dialOpts = []grpc.DialOption{
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		}
	}

	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		slog.Error("failed to dial mwan-daemon", "target", target, "err", err)

		return fmt.Errorf("dial mwan-daemon %s: %w", target, err)
	}

	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.Warn("failed to close gRPC connection", "target", target, "err", closeErr)
		}
	}()

	rpcCtx := cmd.Context()
	if timeout > 0 {
		var cancel context.CancelFunc
		rpcCtx, cancel = context.WithTimeout(rpcCtx, timeout)
		defer cancel()
	}

	return callback(rpcCtx, mwanv1.NewMwanDaemonClient(conn))
}
