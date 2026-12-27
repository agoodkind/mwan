// Package cli builds and executes the
// mwan-fieldtest Cobra command tree.
//
// Example:
//
//	Running "mwan-fieldtest list" prints the
//	available gateway hardware tests.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/fieldtest/internal/gateway"
	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/runner"
	"goodkind.io/mwan/fieldtest/internal/tests"
	"goodkind.io/mwan/fieldtest/internal/version"
)

const (
	defaultGRPCPort = 50051
	defaultSSHPort  = 22
)

var (
	errProcessArgumentsMissing = errors.New("process arguments do not contain the executable path")
	errUnknownTest             = errors.New("unknown test id")
	errTestFailed              = errors.New("one or more test runs did not pass")
)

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

func newJSONProcessLogger(writer io.Writer) *slog.Logger {
	return slog.New(
		slog.NewJSONHandler(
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
// Callstack: start > entry > [cli] > runner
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
//	Running "mwan-fieldtest list" prints test IDs
//	and returns exit code 0.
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
// Callstack: start > entry > [cli] > runner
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
//	Passing ["list"] writes "bf2-clean-restart"
//	and returns 0.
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

type testExecutor func(
	ctx context.Context,
	testCase runner.Test,
	flags runFlags,
	logger *slog.Logger,
) ([]runner.Result, error)

func newRootCommand(logger *slog.Logger) *cobra.Command {
	return newRootCommandWithExecutor(logger, runAgainstGateway)
}

func newRootCommandWithExecutor(
	logger *slog.Logger,
	executor testExecutor,
) *cobra.Command {
	rawOutput := string(FormatText)
	asJSON := false
	runLogger := logger
	presenter := newPresenter(FormatText, logger)

	root := &cobra.Command{
		Use:           binaryName,
		Short:         "Run real-traffic tests against an mwan gateway",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			format, err := resolveOutputFormat(
				rawOutput,
				cmd.Flags().Changed("output"),
				asJSON,
				logger,
			)
			if err != nil {
				return err
			}

			if format == FormatJSON {
				runLogger = newJSONProcessLogger(cmd.ErrOrStderr())
				slog.SetDefault(runLogger)
			}

			presenter.setFormat(format)

			return nil
		},
	}
	root.PersistentFlags().StringVar(
		&rawOutput,
		"output",
		string(FormatText),
		"output format: text, json, csv, or tsv",
	)
	root.PersistentFlags().BoolVar(&asJSON, "json", false, "shorthand for --output json")
	root.AddCommand(
		newVersionCommand(presenter),
		newListCommand(presenter),
		newRunCommand(presenter, func() *slog.Logger { return runLogger }, executor),
	)

	return root
}

func newVersionCommand(presenter *Presenter) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print mwan-fieldtest build version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			meta := version.Current()
			info := VersionInfo{
				Binary:  binaryName,
				Version: meta.Version,
				Commit:  meta.Commit,
			}

			return presenter.Present(cmd.OutOrStdout(), info)
		},
	}
}

func newListCommand(presenter *Presenter) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List available gateway tests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return presenter.Present(cmd.OutOrStdout(), newTestList(tests.All()))
		},
	}
}

type runFlags struct {
	gatewayHost   string
	grpcPort      int
	sshUser       string
	sshPort       int
	sshKey        string
	sshKnownHosts string
	mtuOverride   int
}

func newRunCommand(
	presenter *Presenter,
	getLogger func() *slog.Logger,
	executor testExecutor,
) *cobra.Command {
	flags := runFlags{
		gatewayHost:   "",
		grpcPort:      defaultGRPCPort,
		sshUser:       "",
		sshPort:       defaultSSHPort,
		sshKey:        "",
		sshKnownHosts: "",
		mtuOverride:   0,
	}

	cmd := &cobra.Command{
		Use:   "run <test-id>",
		Short: "Run one gateway hardware test",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeRun(cmd, args[0], flags, presenter, getLogger(), executor)
		},
	}

	cmd.Flags().StringVar(&flags.gatewayHost, "gateway-host", "", "gateway management host or IP")
	cmd.Flags().IntVar(&flags.grpcPort, "grpc-port", defaultGRPCPort, "mwan-daemon gRPC TCP port")
	cmd.Flags().StringVar(&flags.sshUser, "ssh-user", "", "gateway SSH username")
	cmd.Flags().IntVar(&flags.sshPort, "ssh-port", defaultSSHPort, "gateway SSH TCP port")
	cmd.Flags().StringVar(
		&flags.sshKey,
		"ssh-key",
		"",
		"SSH private key path (uses SSH_AUTH_SOCK when empty)",
	)
	cmd.Flags().StringVar(
		&flags.sshKnownHosts,
		"ssh-known-hosts",
		"",
		"SSH known_hosts path (defaults to ~/.ssh/known_hosts)",
	)
	cmd.Flags().IntVar(&flags.mtuOverride, "mtu", 0, "override MTU for a single run")
	_ = cmd.MarkFlagRequired("gateway-host")
	_ = cmd.MarkFlagRequired("ssh-user")

	return cmd
}

func executeRun(
	cmd *cobra.Command,
	testID string,
	flags runFlags,
	presenter *Presenter,
	logger *slog.Logger,
	executor testExecutor,
) error {
	testCase, ok := tests.Find(testID)
	if !ok {
		logger.Error("unknown test id", "id", testID, "err", errUnknownTest)

		return fmt.Errorf("%w: %s", errUnknownTest, testID)
	}

	// SIGHUP arrives when an operator SSH session
	// disconnects. Catching SIGHUP triggers cleanup.
	ctx, stopSig := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
		syscall.SIGHUP,
	)
	defer stopSig()

	results, err := executor(ctx, testCase, flags, logger)
	if err != nil {
		return err
	}

	if err := presenter.Present(cmd.OutOrStdout(), RunResults{Results: results}); err != nil {
		return err
	}

	if !allPassed(results) {
		logger.Error("fieldtest run did not pass", "test", testCase.ID, "err", errTestFailed)

		return errTestFailed
	}

	return nil
}

func runAgainstGateway(
	ctx context.Context,
	testCase runner.Test,
	flags runFlags,
	logger *slog.Logger,
) ([]runner.Result, error) {
	grpcAddr := net.JoinHostPort(flags.gatewayHost, strconv.Itoa(flags.grpcPort))
	sshCfg := gateway.SSHConfig{
		Host:           flags.gatewayHost,
		Port:           flags.sshPort,
		User:           flags.sshUser,
		KeyPath:        flags.sshKey,
		KnownHostsPath: flags.sshKnownHosts,
	}

	client, err := gateway.New(grpcAddr, sshCfg, logger)
	if err != nil {
		logger.Error("connect gateway failed", "addr", grpcAddr, "err", err)

		return nil, fmt.Errorf("connect gateway: %w", err)
	}

	defer func() {
		_ = client.Close()
	}()

	opts := runner.RunOptions{
		GatewayHost: flags.gatewayHost,
		MTUOverride: flags.mtuOverride,
		Settle:      0,
	}

	return runner.Run(ctx, testCase, opts, host.New(logger), client, logger), nil
}
