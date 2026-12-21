package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/addresses"
	"goodkind.io/mwan/daemon/networkjson"
)

const configFlagDescription = "Read TOML from this path. The default is " +
	"MWAN_CONFIG or /etc/mwan/config.toml. The first --config value takes precedence."

var errUnknownDaemonRole = errors.New("unknown daemon role")

// RunOptions holds the command-line flags and optional test hooks for
// RunDaemon.
type RunOptions struct {
	Role          string
	NetworkPath   string
	SchemaDir     string
	Debug         bool
	DryRun        bool
	DHCPv4Starter addresses.DHCPv4Starter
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

func addConfigFlag(flags *pflag.FlagSet, path *string) {
	flags.Var(&firstPath{path: path, set: false}, "config", configFlagDescription)
}

func newRunCommand(bootstrapFirewall func(context.Context, string) error) *cobra.Command {
	command := &cobra.Command{
		Use:     "run",
		Short:   "Run the unified Multi-WAN gateway daemon.",
		Example: "  mwan-daemon run --role wan --config /etc/mwan/config.toml",
		Args:    cobra.NoArgs,
	}
	command.Long = strings.Join(
		[]string{
			"Manage local gateway interfaces, WAN forwarding, embedded BGP, and the gRPC API.",
			"Set daemon.role in TOML or pass --role.",
			"The WAN role reads WANCONFIG from " + networkjson.DefaultPath +
				" and requires the YANG models in " + networkjson.DefaultSchemaDir + ".",
		},
		" ",
	)
	var path string
	var options RunOptions
	addConfigFlag(command.Flags(), &path)
	flags := command.Flags()
	flags.StringVar(
		&options.NetworkPath,
		"network",
		networkjson.DefaultPath,
		"WANCONFIG JSON document.",
	)
	flags.StringVar(
		&options.SchemaDir,
		"schema-dir",
		networkjson.DefaultSchemaDir,
		"Directory containing YANG models.",
	)
	roles := controller.KnownRoles()
	slices.Sort(roles)
	flags.StringVar(
		&options.Role,
		"role",
		"",
		"Override daemon.role from TOML. Choose "+strings.Join(roles, ", ")+".",
	)
	flags.BoolVar(
		&options.Debug,
		"debug",
		false,
		"Enable DEBUG logs on standard output. The command also accepts daemon.debug from TOML.",
	)
	flags.BoolVar(
		&options.DryRun,
		"dry-run",
		false,
		"Record the dry run setting in the startup log. The daemon still performs network operations.",
	)
	command.PreRunE = func(_ *cobra.Command, _ []string) error {
		if options.Role != "" && !slices.Contains(roles, options.Role) {
			err := fmt.Errorf(
				"%w %q; choose %s",
				errUnknownDaemonRole,
				options.Role,
				strings.Join(roles, ", "),
			)
			slog.Warn("daemon: role validation failed", "role", options.Role, "err", err)

			return err
		}

		return nil
	}
	command.RunE = func(current *cobra.Command, _ []string) error {
		return runFromCLI(
			current.Context(),
			current.CommandPath(),
			path,
			options,
			current.OutOrStdout(),
			bootstrapFirewall,
		)
	}

	return command
}

func runFromCLI(
	ctx context.Context,
	commandPath string,
	path string,
	options RunOptions,
	output io.Writer,
	bootstrapFirewall func(context.Context, string) error,
) error {
	reloadSignals, stopReloadSignals := subscribeDaemonReload()
	defer stopReloadSignals()

	firewallBootstrapped := false
	if options.Role == daemonWANRole {
		if options.NetworkPath == "" {
			options.NetworkPath = networkjson.DefaultPath
		}

		if err := bootstrapFirewall(ctx, options.NetworkPath); err != nil {
			slog.Error("daemon firewall bootstrap failed", "err", err)

			return fmt.Errorf("daemon: %w", err)
		}

		firewallBootstrapped = true
	}

	cfg, err := config.LoadPath(path)
	if err != nil {
		slog.Error("load configuration failed", "err", err)

		return fmt.Errorf("load configuration: %w", err)
	}

	if err := runDaemonWithBootstrap(
		ctx,
		cfg,
		options,
		output,
		reloadSignals,
		firewallBootstrapped,
	); err != nil {
		slog.Error("command failed", "command", commandPath, "err", err)

		return err
	}

	return nil
}
