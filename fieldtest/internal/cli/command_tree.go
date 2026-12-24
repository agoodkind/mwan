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

func newRootCommand(logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{
		Use:           "mwan-fieldtest",
		Short:         "Run real-traffic tests against an mwan gateway",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newVersionCommand(logger), newListCommand(logger), newRunCommand(logger))

	return root
}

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

func newListCommand(logger *slog.Logger) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List available gateway tests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			for _, tc := range tests.All() {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", tc.ID, tc.Summary)
				if err != nil {
					logger.Error("write test list failed", "err", err)

					return fmt.Errorf("write test list: %w", err)
				}
			}

			return nil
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
	asJSON        bool
}

func newRunCommand(logger *slog.Logger) *cobra.Command {
	flags := runFlags{
		gatewayHost:   "",
		grpcPort:      defaultGRPCPort,
		sshUser:       "",
		sshPort:       defaultSSHPort,
		sshKey:        "",
		sshKnownHosts: "",
		mtuOverride:   0,
		asJSON:        false,
	}

	cmd := &cobra.Command{
		Use:   "run <test-id>",
		Short: "Run one gateway hardware test",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeRun(cmd, args[0], flags, logger)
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
	cmd.Flags().BoolVar(&flags.asJSON, "json", false, "emit JSON output")
	_ = cmd.MarkFlagRequired("gateway-host")
	_ = cmd.MarkFlagRequired("ssh-user")

	return cmd
}

func executeRun(
	cmd *cobra.Command,
	testID string,
	flags runFlags,
	logger *slog.Logger,
) error {
	testCase, ok := tests.Find(testID)
	if !ok {
		logger.Error("unknown test id", "id", testID, "err", errUnknownTest)

		return fmt.Errorf("%w: %s", errUnknownTest, testID)
	}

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

		return fmt.Errorf("connect gateway: %w", err)
	}

	defer func() {
		_ = client.Close()
	}()

	// SIGHUP arrives when an operator SSH session
	// disconnects. Catching SIGHUP triggers cleanup.
	ctx, stopSig := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
		syscall.SIGHUP,
	)
	defer stopSig()

	opts := runner.RunOptions{
		GatewayHost: flags.gatewayHost,
		MTUOverride: flags.mtuOverride,
		Settle:      0,
	}

	results := runner.Run(ctx, testCase, opts, host.New(logger), client, logger)
	if err := writeResults(cmd.OutOrStdout(), results, flags.asJSON, logger); err != nil {
		return err
	}

	if !allPassed(results) {
		logger.Error("fieldtest run did not pass", "test", testCase.ID, "err", errTestFailed)

		return errTestFailed
	}

	return nil
}
