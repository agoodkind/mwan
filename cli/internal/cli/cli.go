// Package cli implements the cobra command tree, gRPC transport wiring, and
// text or JSON rendering for the mwan-cli operator binary. Every subcommand
// except version opens an insecure gRPC channel to mwan-daemon over a Unix
// domain socket or TCP address and writes formatted output to Options.Stdout.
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

// Transport and formatting constants configure default mwan-daemon socket
// discovery, unary RPC deadlines, and supported output modes for mwan-cli.
const (
	DefaultSocketPath = "/run/mwan-daemon.sock"
	DefaultTimeout    = 10 * time.Second
	FormatText        = "text"
	FormatJSON        = "json"
	unixTargetPrefix  = "unix://"
)

// Sentinel errors classify input validation failures, missing runtime
// dependencies, and daemon-reported operation failures before callers exit.
var (
	ErrInvalidOutputFormat   = errors.New("invalid output format")
	ErrInvalidTimeout        = errors.New("timeout must be positive")
	ErrEmptySocketPath       = errors.New("socket path must not be empty")
	ErrNilDialer             = errors.New("gRPC dialer must not be nil")
	ErrNilOutput             = errors.New("stdout and stderr writers must not be nil")
	ErrEmptyPingTarget       = errors.New("ping target must not be empty")
	ErrInvalidPingCount      = errors.New("ping count must not be negative")
	ErrInvalidPingTimeout    = errors.New("ping timeout must not be negative")
	ErrRemoteOperationFailed = errors.New("daemon reported operation failure")
)

// DialFunc opens a gRPC client connection to target for one CLI invocation.
// Callers own closing the returned connection after the RPC finishes.
type DialFunc func(target string) (*grpc.ClientConn, error)

// Options supplies I/O streams and the gRPC connection factory used by the
// root cobra command and every subcommand. All three fields are required.
type Options struct {
	Stdout io.Writer
	Stderr io.Writer
	Dial   DialFunc
}

// globalFlags stores persistent root flag values parsed by cobra before any
// subcommand action runs.
type globalFlags struct {
	socket       string
	addr         string
	timeout      time.Duration
	outputFormat string
}

// RunProcess executes mwan-cli from the process entry point with OS signal
// cancellation, caller-provided I/O streams, and DialDefault.
//
// The first element of argv is treated as the binary name and stripped when
// present. Execution failures are logged via slog and return exit code 1;
// successful commands return exit code 0.
//
// Example:
//
//	Input: mwan-cli status --output json
//	Output: writes JSON status to stdout and returns exit code 0.
func RunProcess(argv []string, stdout io.Writer, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var cmdArgs []string
	if len(argv) > 1 {
		cmdArgs = argv[1:]
	}

	opts := Options{
		Stdout: stdout,
		Stderr: stderr,
		Dial:   DialDefault,
	}

	if err := Execute(ctx, cmdArgs, opts); err != nil {
		slog.Error("mwan-cli command failed", "err", err)

		return 1
	}

	return 0
}

// DialDefault opens an insecure gRPC client channel to target using
// grpc.NewClient.
//
// Production runs pass this function in Options.Dial so local Unix sockets
// and operator-specified TCP endpoints connect without TLS. Returns an error
// when grpc.NewClient rejects target.
//
// Example:
//
//	Local Unix socket: unix:///run/mwan-daemon.sock
//	Remote TCP target: 127.0.0.1:50051
func DialDefault(target string) (*grpc.ClientConn, error) {
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		slog.Error("failed to create gRPC client", "target", target, "err", err)

		return nil, fmt.Errorf("create gRPC client for %s: %w", target, err)
	}

	return conn, nil
}

// Execute builds the root command from opts, assigns args, and runs the
// selected subcommand under ctx.
//
// Validation errors and RPC errors return directly to the caller without
// invoking [os.Exit], making CLI invocations testable in-process.
//
// Example:
//
//	Input: --output invalid
//	Output: returns ErrInvalidOutputFormat and leaves the calling process running.
func Execute(ctx context.Context, args []string, opts Options) error {
	rootCmd, err := newRootCommand(ctx, opts)
	if err != nil {
		return err
	}

	rootCmd.SetArgs(args)

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		slog.Error("CLI command execution failed", "args", args, "err", err)

		return fmt.Errorf("execute command: %w", err)
	}

	return nil
}

// newRootCommand constructs the mwan-cli cobra command tree with persistent
// transport and output flags and registers every operator subcommand. It
// returns an error when opts omits Stdout, Stderr, or Dial.
func newRootCommand(ctx context.Context, opts Options) (*cobra.Command, error) {
	if opts.Stdout == nil || opts.Stderr == nil {
		slog.Error("missing CLI output writer", "err", ErrNilOutput)

		return nil, ErrNilOutput
	}

	if opts.Dial == nil {
		slog.Error("missing CLI gRPC dialer", "err", ErrNilDialer)

		return nil, ErrNilDialer
	}

	flags := &globalFlags{
		socket:       DefaultSocketPath,
		addr:         "",
		timeout:      DefaultTimeout,
		outputFormat: FormatText,
	}

	rootCmd := &cobra.Command{
		Use:           "mwan-cli",
		Short:         "Operator CLI for mwan-daemon",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			return validateGlobalFlags(flags)
		},
	}

	rootCmd.SetOut(opts.Stdout)
	rootCmd.SetErr(opts.Stderr)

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
		&flags.outputFormat,
		"output-format",
		FormatText,
		"Output format: text or json",
	)

	rootCmd.AddCommand(
		newStatusCommand(ctx, opts, flags),
		newForwardingCommand(ctx, opts, flags),
		newOVSRulesCommand(ctx, opts, flags),
		newBGPCommand(ctx, opts, flags),
		newPingCommand(ctx, opts, flags),
		newWatchCommand(ctx, opts, flags),
		newConfigStateCommand(ctx, opts, flags),
		newSystemInfoCommand(ctx, opts, flags),
		newVersionCommand(opts, flags),
	)

	return rootCmd, nil
}

// validateGlobalFlags checks persistent root flags after cobra parses them
// and before any subcommand runs. It rejects unsupported output formats,
// non-positive timeouts, and empty socket paths when --addr is unset.
func validateGlobalFlags(flags *globalFlags) error {
	if flags.outputFormat != FormatText && flags.outputFormat != FormatJSON {
		err := fmt.Errorf(
			"%w: %q (expected %q or %q)",
			ErrInvalidOutputFormat,
			flags.outputFormat,
			FormatText,
			FormatJSON,
		)
		slog.Error("invalid output format flag", "output_format", flags.outputFormat, "err", err)

		return err
	}

	if flags.timeout <= 0 {
		err := fmt.Errorf("%w: %s", ErrInvalidTimeout, flags.timeout)
		slog.Error("non-positive timeout flag", "timeout", flags.timeout, "err", err)

		return err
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

// withUnaryClient opens a gRPC channel for one unary subcommand, derives a
// deadline context from flags.timeout, invokes callback, and closes the
// connection before returning. Close errors are logged as warnings so the
// primary RPC error is preserved.
func withUnaryClient(
	ctx context.Context,
	opts Options,
	flags *globalFlags,
	callback func(context.Context, mwanv1.MwanDaemonClient) error,
) error {
	target := resolveTarget(flags)

	conn, err := opts.Dial(target)
	if err != nil {
		slog.Error("failed to dial mwan-daemon", "target", target, "err", err)

		return fmt.Errorf("dial mwan-daemon %s: %w", target, err)
	}

	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.Warn("failed to close gRPC connection", "target", target, "err", closeErr)
		}
	}()

	rpcCtx, cancel := context.WithTimeout(ctx, flags.timeout)
	defer cancel()

	return callback(rpcCtx, mwanv1.NewMwanDaemonClient(conn))
}

// withStreamClient opens a gRPC channel for a streaming subcommand without
// applying the unary timeout, invokes callback under ctx, and closes the
// connection when the stream ends or ctx is cancelled.
func withStreamClient(
	ctx context.Context,
	opts Options,
	flags *globalFlags,
	callback func(context.Context, mwanv1.MwanDaemonClient) error,
) error {
	target := resolveTarget(flags)

	conn, err := opts.Dial(target)
	if err != nil {
		slog.Error("failed to dial mwan-daemon", "target", target, "err", err)

		return fmt.Errorf("dial mwan-daemon %s: %w", target, err)
	}

	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.Warn("failed to close gRPC connection", "target", target, "err", closeErr)
		}
	}()

	return callback(ctx, mwanv1.NewMwanDaemonClient(conn))
}
