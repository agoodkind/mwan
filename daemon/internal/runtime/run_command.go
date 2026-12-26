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
	"goodkind.io/mwan/daemon/internal/present"
	"goodkind.io/mwan/daemon/networkjson"
)

const configFlagDescription = "Read TOML from this path. The default is " +
	"MWAN_CONFIG or /etc/mwan/config.toml. The first --config value takes precedence."

var errUnknownDaemonRole = errors.New("unknown daemon role")

// RunOptions stores CLI flags and the startup
// manifest for RunDaemon.
type RunOptions struct {
	Role        string
	NetworkPath string
	SchemaDir   string
	Debug       bool
	DryRun      bool
	TextLogs    bool
	Manifest    Manifest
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

// newRunCommand builds the run subcommand, binds
// CLI flags with manifest, and wires runFromCLI.
//
// Callstack: start > cli > [run] > daemon
//
// Called by:
//
//	runWithManifest -> newRootCommandWithManifest
//	(command_tree.go)
//
// Calls:
//   - controller.KnownRoles (roles.go)
//   - runFromCLI (run_command.go, in RunE)
//
// What it does:
//  1. Binds --config, --network, --schema-dir,
//     --role, --debug, and --dry-run flags.
//  2. Validates --role in PreRunE against known
//     controller roles.
//  3. Runs daemon startup in RunE.
func newRunCommand(manifest Manifest) *cobra.Command {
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
	options.Manifest = manifest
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
	command.PreRunE = func(current *cobra.Command, _ []string) error {
		format, err := present.ResolveFormat(current)
		if err != nil {
			slog.Warn("daemon: resolve output format failed", "err", err)

			return fmt.Errorf("resolve run output format: %w", err)
		}

		if err := present.ValidateLogFormat(format); err != nil {
			slog.Warn("daemon: validate output format failed", "format", format, "err", err)

			return fmt.Errorf("validate run output format: %w", err)
		}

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
		format, err := present.ResolveFormat(current)
		if err != nil {
			slog.Warn("daemon: resolve output format failed", "err", err)

			return fmt.Errorf("resolve run output format: %w", err)
		}

		options.TextLogs = runUsesTextLogs(current, format)

		return runFromCLI(
			current.Context(),
			current.CommandPath(),
			path,
			options,
			current.OutOrStdout(),
		)
	}

	return command
}

func runUsesTextLogs(command *cobra.Command, format present.Format) bool {
	return format == present.FormatText &&
		command != nil &&
		command.Flags().Changed(present.OutputFlagName)
}

// runFromCLI prepares reload signals, applies the
// WAN firewall baseline, loads TOML config, and
// starts the daemon.
//
// Callstack: start > cli > [run] > daemon
//
// Called by:
//
//	newRunCommand RunE (run_command.go)
//
// Calls:
//   - subscribeDaemonReload (service.go)
//   - applyWANFirewallBaseline (reload.go)
//   - config.LoadPath (config)
//   - daemonRole (daemon_start.go)
//   - runDaemon (daemon_start.go)
//
// What it does:
//  1. Subscribes to SIGHUP reload signals.
//  2. Applies baseline firewall rules early when
//     --role or config role is "wan".
//  3. Loads TOML config and resolves the role.
//  4. Starts the daemon runtime.
func runFromCLI(
	ctx context.Context,
	commandPath string,
	path string,
	options RunOptions,
	output io.Writer,
) error {
	reloadSignals, stopReloadSignals := subscribeDaemonReload()
	defer stopReloadSignals()

	options = defaultRunOptions(options)
	if options.Role == daemonWANRole {
		if err := applyWANFirewallBaseline(ctx, options.NetworkPath); err != nil {
			slog.Error("daemon firewall bootstrap failed", "err", err)

			return fmt.Errorf("daemon: %w", err)
		}
	}

	cfg, err := config.LoadPath(path)
	if err != nil {
		slog.Error("load configuration failed", "err", err)

		return fmt.Errorf("load configuration: %w", err)
	}

	role, err := daemonRole(cfg, options)
	if err != nil {
		slog.Error("resolve daemon role failed", "err", err)

		return err
	}

	if options.Role != daemonWANRole && role == daemonWANRole {
		if err := applyWANFirewallBaseline(ctx, options.NetworkPath); err != nil {
			slog.Error("daemon firewall bootstrap failed", "err", err)

			return fmt.Errorf("daemon: %w", err)
		}
	}

	if err := runDaemon(ctx, cfg, role, options, output, reloadSignals); err != nil {
		slog.Error("command failed", "command", commandPath, "err", err)

		return err
	}

	return nil
}
