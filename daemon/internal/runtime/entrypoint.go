// Package runtime builds and executes the mwan-daemon command tree and runs
// the unified Multi-WAN gateway daemon.
package runtime

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/logging"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/version"
)

type commandName string

const (
	commandVersion       commandName = "version"
	commandSelftest      commandName = "wanconfig-selftest"
	commandCheckOwned    commandName = "check-owned-addresses"
	commandCheckNetwork  commandName = "check-network"
	commandCheckNetworkd commandName = "check-networkd"
	commandCheckRelease  commandName = "check-release"
	commandCheckFirewall commandName = "check-firewall"
	commandInspectFW     commandName = "inspect-firewall"
	commandUsageExitCode             = 2
)

var errProcessArgumentsMissing = errors.New("process arguments do not contain the executable path")

// Run executes the mwan-daemon command tree with the supplied arguments
// and standard streams, returning the process exit status.
//
// RunProcess and CLI integration tests call Run after configuring logging.
// Run delegates dispatch to Execute and maps Cobra usage errors to
// command-specific exit codes.
//
// Example:
//
//	Invoking mwan-daemon check-network with missing arguments writes usage
//	text to diagnostics and returns exit status checks.ExitCheckUsage.
func Run(
	arguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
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
	result, exit := Execute[checks.ExitCodeError](
		newRootCommand,
		boundary,
		arguments,
		input,
		output,
		diagnostics,
	)

	return result.ExitCode(int(exit), nil, usageExitCode)
}

// NewProcessLogger creates the default text logger for mwan-daemon.
//
// main calls NewProcessLogger before invoking RunProcess so command entry
// remains focused on startup logging and delegation.
//
// Example:
//
//	Starting mwan-daemon with os.Stderr writes structured info logs to stderr
//	and attaches the compiled build version to each record.
func NewProcessLogger(writer io.Writer) (*slog.Logger, io.Closer) {
	return logging.New(logging.Config{
		BuildVersion: version.BuildVersionString(),
		Handlers: []slog.Handler{
			slog.NewTextHandler(writer, &slog.HandlerOptions{Level: slog.LevelInfo}),
		},
	})
}

// RunProcess executes mwan-daemon with processArguments and closes closer.
//
// It logs an error and returns status 1 when processArguments is empty.
// Otherwise it delegates arguments after the executable name to Run and
// logs any error returned by closer.Close.
//
// Example:
//
//	Calling RunProcess from main passes os.Args, executes the selected
//	subcommand, and flushes log handlers before exiting.
func RunProcess(
	processArguments []string,
	input io.Reader,
	output io.Writer,
	diagnostics io.Writer,
	logger *slog.Logger,
	closer io.Closer,
) int {
	var exitCode int
	if len(processArguments) == 0 {
		logger.Error("mwan-daemon process arguments are missing", "err", errProcessArgumentsMissing)
		exitCode = 1
	} else {
		exitCode = Run(processArguments[1:], input, output, diagnostics, logger)
	}

	if err := closer.Close(); err != nil {
		logger.Error("mwan-daemon logger close failed", "err", err)
	}

	return exitCode
}

func usageExitCode(command *cobra.Command) int {
	for current := command; current != nil; current = current.Parent() {
		switch commandName(current.Name()) {
		case commandCheckOwned,
			commandCheckNetwork,
			commandCheckNetworkd,
			commandCheckRelease,
			commandCheckFirewall,
			commandInspectFW:
			return checks.ExitCheckUsage
		case commandVersion, commandSelftest:
			return commandUsageExitCode
		}
	}

	return 1
}

func selftestSurface() checks.SelftestSurface {
	return checks.SelftestSurface{
		PublishedModules: publishedModules,
		NewReplacer: func(pub yangpub.Publisher) wanconfig.Publisher {
			return runningReplacer{pub: pub}
		},
		RegisterLiveStateProviders: registerLiveStateProviders,
		StartNotifications: func(
			ctx context.Context,
			log *slog.Logger,
			pub yangpub.Publisher,
			store *wanstate.Store,
			gateway wanconfig.Gateway,
		) func() {
			notifier := newSurfaceNotifier(log, gateway)
			unobserve := store.Observe(notifier)
			notifierCtx, stopNotifier := context.WithCancel(ctx)
			senderDone := startNotifierSender(notifierCtx, log, notifier, pub)

			return func() {
				stopNotifier()
				<-senderDone
				unobserve()
			}
		},
	}
}

func newRootCommand(started *bool, boundary func(string)) *cobra.Command {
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
	root.AddCommand(newRunCommand(bootstrapWANFirewall), boot.NewCommand(), newVersionCommand())
	root.AddCommand(checks.Commands(selftestSurface())...)
	addHelpCommand(root)
	installHelpRendering(root, started, boundary)
	root.SilenceUsage = true

	return root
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
		return checks.Result(runVersion(current.OutOrStdout()))
	}

	return command
}
