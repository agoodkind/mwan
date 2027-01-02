// Package checks implements host-local validation subcommands for mwan-daemon.
package checks

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/networkjson"
	"goodkind.io/mwan/core/output"
)

const (
	checkNetworkArgumentCount    = 2
	checkReleaseArgumentCount    = 2
	checkFirewallArgumentCount   = 2
	inspectFirewallArgumentCount = 2

	configFlagDescription = "Read TOML from this path. The default is " +
		"MWAN_CONFIG or /etc/mwan/config.toml. The first --config value takes precedence."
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
	errEmptyArgument        = errors.New("must not be empty")
	errEmptyConnectionID    = errors.New("connection ID is empty")
	errInvalidPreviousOwner = errors.New("previous owner must be mwan")
)

// Commands builds all host-local validation
// subcommands for mwan-daemon.
//
// Callstack: start > cli > [checks]
//
// Called by:
//
//	newRootCommandWithManifest (command_tree.go)
//
// Calls:
//   - newCheckNetworkCommand (command.go)
//   - newCheckFirewallCommand (command.go)
//   - newInspectFirewallCommand (command.go)
//   - newCheckOwnedCommand (command.go)
//   - newCheckReleaseCommand (command.go)
//
// What it does:
//  1. Builds the five check and inspect Cobra
//     subcommands with their flag and argument
//     validators.
//
// Example:
//
//	CLI root setup attaches check-network,
//	check-firewall, inspect-firewall, and other
//	host checks.
func Commands(presenterFor func(*cobra.Command) (output.Presenter, error)) []*cobra.Command {
	return []*cobra.Command{
		newCheckNetworkCommand(presenterFor),
		newCheckFirewallCommand(presenterFor),
		newInspectFirewallCommand(presenterFor),
		newCheckOwnedCommand(presenterFor),
		newCheckReleaseCommand(presenterFor),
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

func presentCommandResult(
	command *cobra.Command,
	presenterFor func(*cobra.Command) (output.Presenter, error),
	report output.Renderable,
	code int,
) error {
	presenter, err := presenterFor(command)
	if err != nil {
		slog.Warn("checks: resolve presenter failed", "err", err)

		return fmt.Errorf("check presenter: %w", err)
	}

	if err := presenter.Present(report); err != nil {
		slog.Warn("checks: present report failed", "err", err)

		return fmt.Errorf("present check report: %w", err)
	}

	return Result(code)
}

func newCheckOwnedCommand(
	presenterFor func(*cobra.Command) (output.Presenter, error),
) *cobra.Command {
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
		report, code := runCheckOwnedAddresses(current.Context())

		return presentCommandResult(current, presenterFor, report, code)
	}

	return command
}

func newCheckNetworkCommand(
	presenterFor func(*cobra.Command) (output.Presenter, error),
) *cobra.Command {
	command := newLeaf(
		"check-network <network_json> <schema_dir>",
		"Validate network intent and provider configuration.",
		"  mwan-daemon check-network /etc/mwan/network.json /usr/local/share/wanconfig/yang",
		cobra.ExactArgs(checkNetworkArgumentCount),
	)
	command.Long = "Validate the WANCONFIG JSON file at network_json against the YANG models " +
		"in schema_dir."
	command.RunE = func(current *cobra.Command, arguments []string) error {
		report, code := runCheckNetwork(current.Context(), arguments[0], arguments[1])

		return presentCommandResult(current, presenterFor, report, code)
	}

	return command
}

func newCheckReleaseCommand(
	presenterFor func(*cobra.Command) (output.Presenter, error),
) *cobra.Command {
	command := newLeaf(
		"check-release <connection_id> <previous_owner>",
		"Verify release from mwan ownership.",
		"  mwan-daemon check-release provider-1 mwan --config /etc/mwan/config.toml",
		requiredArguments(checkReleaseArgumentCount),
	)
	command.Long = "Verify that the previous owner released the WAN connection identified by " +
		"connection_id. Use mwan for previous_owner."
	var path string
	var connectionID connectionid.ID
	var previous interfaceintent.Owner
	addConfigFlag(command.Flags(), &path)
	command.PreRunE = func(_ *cobra.Command, arguments []string) error {
		connectionID, previous = connectionid.ID(arguments[0]), interfaceintent.Owner(arguments[1])
		if connectionID == "" {
			return errEmptyConnectionID
		}

		if previous != interfaceintent.OwnerMWAN {
			return errInvalidPreviousOwner
		}

		return nil
	}
	command.RunE = func(current *cobra.Command, _ []string) error {
		report, code := runCheckRelease(path, connectionID, previous)

		return presentCommandResult(current, presenterFor, report, code)
	}

	return command
}

func newCheckFirewallCommand(
	presenterFor func(*cobra.Command) (output.Presenter, error),
) *cobra.Command {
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
		report, code := checkFirewall(arguments[0], arguments[1], isolated)

		return presentCommandResult(current, presenterFor, report, code)
	}

	return command
}

func newInspectFirewallCommand(
	presenterFor func(*cobra.Command) (output.Presenter, error),
) *cobra.Command {
	command := newLeaf(
		"inspect-firewall <network_json> <schema_dir>",
		"Inspect current firewall rules against network intent.",
		"  mwan-daemon inspect-firewall /etc/mwan/network.json /usr/local/share/wanconfig/yang",
		cobra.ExactArgs(inspectFirewallArgumentCount),
	)
	command.Long = "Compare the current firewall with the WANCONFIG JSON file at network_json. " +
		"Validate the file against the YANG models in schema_dir."
	command.RunE = func(current *cobra.Command, arguments []string) error {
		report, code := inspectFirewall(arguments[0], arguments[1])

		return presentCommandResult(current, presenterFor, report, code)
	}

	return command
}
