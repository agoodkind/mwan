// Package checks implements host-local validation and self-test subcommands
// for mwan-daemon.
package checks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
	"goodkind.io/mwan/daemon/networkjson"
)

const (
	checkNetworkArgumentCount    = 2
	checkNetworkdArgumentCount   = 3
	checkReleaseArgumentCount    = 2
	checkFirewallArgumentCount   = 2
	inspectFirewallArgumentCount = 2

	configFlagDescription = "Read TOML from this path. The default is " +
		"MWAN_CONFIG or /etc/mwan/config.toml. The first --config value takes precedence."

	selftestLong = "Check the WANCONFIG datastore and notifications. " +
		"The command uses the active sysrepo repository by default. " +
		"Provide both --repository and --models-dir to use a private repository. " +
		"The repository directory must be empty or must not exist. " +
		"The models directory must contain the required WANCONFIG YANG models."
)

// ExitCodeError carries a requested nonzero process exit status through Cobra.
type ExitCodeError int

// Error formats the nonzero exit status for Cobra error reporting.
//
// It implements the standard error interface so callers can distinguish
// explicit exit codes from unexpected failures using [errors.AsType].
//
// Example:
//
//	An ExitCodeError with value 2 formats as "command exited with status 2"
//	when logged or inspected during CLI execution.
func (code ExitCodeError) Error() string {
	return fmt.Sprintf("command exited with status %d", int(code))
}

// Result converts an exit status into nil or an ExitCodeError.
//
// Subcommand RunE handlers wrap integer helper return values with Result so
// Cobra exits with the helper's status without printing usage text.
//
// Example:
//
//	When check-network finds an invalid prefix in network.json, Result wraps
//	exit status 1 so mwan-daemon exits 1 cleanly.
func Result(code int) error {
	if code == 0 {
		return nil
	}

	return ExitCodeError(code)
}

var (
	errEmptyArgument               = errors.New("must not be empty")
	errEmptyConnectionID           = errors.New("connection ID is empty")
	errInvalidPreviousOwner        = errors.New("previous owner must be networkd or mwan")
	errRepositoryAndModelsTogether = errors.New(
		"--repository and --models-dir must be supplied together",
	)
)

// SelftestOptions supplies optional private repository paths for
// wanconfig-selftest.
type SelftestOptions struct {
	Repository string
	ModelsDir  string
}

// SelftestSurface injects runtime datastore publication and live provider
// wiring into wanconfig-selftest without introducing a package cycle.
type SelftestSurface struct {
	PublishedModules           []string
	NewReplacer                func(pub yangpub.Publisher) wanconfig.Publisher
	RegisterLiveStateProviders func(
		ctx context.Context,
		log *slog.Logger,
		pub yangpub.Publisher,
		store *wanstate.Store,
		gateway wanconfig.Gateway,
		rejections []networkjson.Rejection,
	) error
	StartNotifications func(
		ctx context.Context,
		log *slog.Logger,
		pub yangpub.Publisher,
		store *wanstate.Store,
		gateway wanconfig.Gateway,
	) func()
}

// Commands constructs top-level validation and self-test subcommands.
//
// Each returned cobra.Command wires flag parsing and RunE handlers to
// surface so mwan-daemon can register all check commands under its root.
//
// Example:
//
//	Building the CLI root calls Commands with the live datastore publisher
//	factory to attach check-network, check-firewall, and wanconfig-selftest.
func Commands(surface SelftestSurface) []*cobra.Command {
	return []*cobra.Command{
		newCheckNetworkCommand(),
		newCheckFirewallCommand(),
		newInspectFirewallCommand(),
		newCheckOwnedCommand(),
		newCheckNetworkdCommand(),
		newCheckReleaseCommand(),
		newSelftestCommand(surface),
	}
}

func newLeaf(use, description, example string, args cobra.PositionalArgs) *cobra.Command {
	return &cobra.Command{
		Use:     use,
		Short:   description,
		Long:    description,
		Example: example,
		Args:    args,
	}
}

func requiredArguments(count int) cobra.PositionalArgs {
	return func(command *cobra.Command, arguments []string) error {
		if err := cobra.ExactArgs(count)(command, arguments); err != nil {
			return err
		}

		for index, argument := range arguments {
			if argument == "" {
				slog.Warn("invalid command argument", "index", index+1, "err", errEmptyArgument)

				return fmt.Errorf("argument %d %w", index+1, errEmptyArgument)
			}
		}

		return nil
	}
}

func addConfigFlag(flags *pflag.FlagSet, path *string) {
	flags.Var(&firstPath{path: path, set: false}, "config", configFlagDescription)
}

type firstPath struct {
	path *string
	set  bool
}

func (value *firstPath) String() string { return *value.path }
func (value *firstPath) Type() string   { return "string" }

func (value *firstPath) Set(path string) error {
	if !value.set {
		*value.path = path
		value.set = true
	}

	return nil
}

func newCheckOwnedCommand() *cobra.Command {
	command := newLeaf(
		"check-owned-addresses",
		"Check mapped addresses on gateway interfaces.",
		"  mwan-daemon check-owned-addresses",
		cobra.NoArgs,
	)
	command.Long = "Check the addresses listed in " + networkjson.DefaultPath +
		" against gateway interfaces. The command requires the YANG models in " +
		networkjson.DefaultSchemaDir + "."
	command.RunE = func(current *cobra.Command, _ []string) error {
		return Result(runCheckOwnedAddresses(current.Context(), current.OutOrStdout()))
	}

	return command
}

func newCheckNetworkCommand() *cobra.Command {
	command := newLeaf(
		"check-network <network_json> <schema_dir>",
		"Validate network intent and provider configuration.",
		"  mwan-daemon check-network /etc/mwan/network.json /usr/local/share/wanconfig/yang",
		cobra.ExactArgs(checkNetworkArgumentCount),
	)
	command.Long = "Validate the WANCONFIG JSON file at network_json against the YANG models " +
		"in schema_dir."
	command.RunE = func(current *cobra.Command, arguments []string) error {
		return Result(runCheckNetwork(arguments[0], arguments[1], current.OutOrStdout()))
	}

	return command
}

func newCheckNetworkdCommand() *cobra.Command {
	command := newLeaf(
		"check-networkd <network_json> <schema_dir> <unit_dir>",
		"Compare networkd units with configured network intent.",
		"  mwan-daemon check-networkd /etc/mwan/network.json /usr/local/share/wanconfig/yang /etc/systemd/network",
		cobra.ExactArgs(checkNetworkdArgumentCount),
	)
	command.Long = "Compare the networkd units in unit_dir with the WANCONFIG JSON file at " +
		"network_json. Validate network_json against the YANG models in schema_dir."
	command.RunE = func(current *cobra.Command, arguments []string) error {
		return Result(
			checkNetworkd(arguments[0], arguments[1], arguments[2], current.OutOrStdout()),
		)
	}

	return command
}

func newCheckReleaseCommand() *cobra.Command {
	command := newLeaf(
		"check-release <connection_id> <previous_owner>",
		"Verify release from networkd or mwan ownership.",
		"  mwan-daemon check-release provider-1 networkd --config /etc/mwan/config.toml",
		requiredArguments(checkReleaseArgumentCount),
	)
	command.Long = "Verify that the previous owner released the WAN connection identified by " +
		"connection_id. Use networkd or mwan for previous_owner."
	var path string
	var connectionID connectionid.ID
	var previous interfaceintent.Owner
	addConfigFlag(command.Flags(), &path)
	command.PreRunE = func(_ *cobra.Command, arguments []string) error {
		connectionID, previous = connectionid.ID(arguments[0]), interfaceintent.Owner(arguments[1])
		if connectionID == "" {
			return errEmptyConnectionID
		}

		if previous != interfaceintent.OwnerNetworkd && previous != interfaceintent.OwnerMWAN {
			return errInvalidPreviousOwner
		}

		return nil
	}
	command.RunE = func(current *cobra.Command, _ []string) error {
		return Result(
			runCheckRelease(current.Context(), current.OutOrStdout(), path, connectionID, previous),
		)
	}

	return command
}

func newCheckFirewallCommand() *cobra.Command {
	command := newLeaf(
		"check-firewall <network_json> <schema_dir>",
		"Apply and inspect firewall rules in a separate network namespace.",
		"  mwan-daemon check-firewall /etc/mwan/network.json /usr/local/share/wanconfig/yang",
		cobra.ExactArgs(checkFirewallArgumentCount),
	)
	command.Long = "Apply and inspect firewall rules from network_json in an isolated network " +
		"namespace. Validate the file against the YANG models in schema_dir."
	var isolated bool
	command.Flags().BoolVar(
		&isolated,
		"isolated",
		false,
		"Use the current network namespace. File descriptor 3 must identify a different caller network namespace.",
	)
	command.RunE = func(current *cobra.Command, arguments []string) error {
		return Result(
			checkFirewall(
				arguments[0],
				arguments[1],
				isolated,
				current.OutOrStdout(),
				current.ErrOrStderr(),
			),
		)
	}

	return command
}

func newInspectFirewallCommand() *cobra.Command {
	command := newLeaf(
		"inspect-firewall <network_json> <schema_dir>",
		"Inspect current firewall rules against network intent.",
		"  mwan-daemon inspect-firewall /etc/mwan/network.json /usr/local/share/wanconfig/yang",
		cobra.ExactArgs(inspectFirewallArgumentCount),
	)
	command.Long = "Compare the current firewall with the WANCONFIG JSON file at network_json. " +
		"Validate the file against the YANG models in schema_dir."
	command.RunE = func(current *cobra.Command, arguments []string) error {
		return Result(
			inspectFirewall(
				arguments[0],
				arguments[1],
				current.OutOrStdout(),
				current.ErrOrStderr(),
			),
		)
	}

	return command
}

func newSelftestCommand(surface SelftestSurface) *cobra.Command {
	command := newLeaf(
		"wanconfig-selftest",
		"Exercise the WANCONFIG datastore and notifications.",
		"  mwan-daemon wanconfig-selftest --repository /tmp/mwan-selftest --models-dir /usr/local/share/wanconfig/yang",
		cobra.NoArgs,
	)
	command.Long = selftestLong
	var options SelftestOptions
	command.Flags().StringVar(
		&options.Repository,
		"repository",
		"",
		"Create a private sysrepo repository in this empty or missing directory.",
	)
	command.Flags().StringVar(
		&options.ModelsDir,
		"models-dir",
		"",
		"Install YANG models from this directory in the private repository.",
	)
	command.PreRunE = func(_ *cobra.Command, _ []string) error {
		if (options.Repository == "") != (options.ModelsDir == "") {
			return errRepositoryAndModelsTogether
		}

		return nil
	}
	command.RunE = func(current *cobra.Command, _ []string) error {
		return Result(runWanconfigSelftestOptions(surface, options, current.ErrOrStderr()))
	}

	return command
}
