package runtime

// Daemon startup resolves the role and options, loads WANCONFIG and module
// settings, prepares the controller, optionally starts GoBGP, builds the gRPC
// API server, configures document reload, and runs the service until canceled
// or signaled.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"goodkind.io/gklog/correlation"
	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/networkjson"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/output"
	"goodkind.io/mwan/core/version"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/logging"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	daemonWANRole         = "wan"
	configFlagDescription = "Read TOML from this path. The default is " +
		"MWAN_CONFIG or /etc/mwan/config.toml. The first --config value takes precedence."
)

var (
	errDaemonRoleRequired = errors.New(
		"daemon: role required (set [daemon].role in config or pass --role)",
	)
	errUnknownDaemonRole = errors.New("unknown daemon role")
)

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

type startupState struct {
	store     *networkload.Store
	loaded    *networkjson.Config
	applied   config.Config
	settings  controller.Config
	dataplane dataplane.Dataplane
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
//	(cli.go)
//
// Calls:
//   - controller.KnownRoles (roles.go)
//   - runFromCLI (start.go, in RunE)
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
		format, err := resolveOutputFormat(current)
		if err != nil {
			slog.Warn("daemon: resolve output format failed", "err", err)

			return fmt.Errorf("resolve run output format: %w", err)
		}

		if err := output.ValidateLogFormat(format); err != nil {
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
		format, err := resolveOutputFormat(current)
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

func runUsesTextLogs(command *cobra.Command, format output.Format) bool {
	return format == output.FormatText &&
		command != nil &&
		command.Flags().Changed(output.OutputFlagName)
}

// runFromCLI prepares reload signals, applies the
// WAN firewall baseline, loads TOML config, and
// starts the daemon.
//
// Callstack: start > cli > [run] > daemon
//
// Called by:
//
//	newRunCommand RunE (start.go)
//
// Calls:
//   - subscribeDaemonReload (services.go)
//   - applyWANFirewallBaseline (reload.go)
//   - config.LoadPath (config)
//   - daemonRole (start.go)
//   - runDaemon (start.go)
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

// RunDaemon starts the gateway daemon from a
// loaded config.
//
// Callstack: start > cli > [daemon] > controller
//
// Called by:
//
//	direct callers and integration tests
//
// Calls:
//   - subscribeDaemonReload (services.go)
//   - daemonRole (start.go)
//   - applyWANFirewallBaseline (reload.go)
//   - runDaemon (start.go)
//
// What it does:
//  1. Subscribes to SIGHUP when reloadSignals
//     is nil.
//  2. Resolves the daemon role and applies the
//     baseline firewall for "wan".
//  3. Hands off to the main startup path.
//
// Example:
//
//	Starting the wan role loads network.json,
//	applies the baseline nftables ruleset, and
//	serves the gRPC API until SIGTERM stops it.
func RunDaemon(
	parent context.Context,
	cfg *config.Config,
	flags RunOptions,
	output io.Writer,
	reloadSignals <-chan os.Signal,
) error {
	if reloadSignals == nil {
		signals, stop := subscribeDaemonReload()
		defer stop()
		reloadSignals = signals
	}

	role, err := daemonRole(cfg, flags)
	if err != nil {
		return err
	}

	flags = defaultRunOptions(flags)
	if role == daemonWANRole {
		if err := applyWANFirewallBaseline(parent, flags.NetworkPath); err != nil {
			return err
		}
	}

	return runDaemon(parent, cfg, role, flags, output, reloadSignals)
}

// runDaemon wires logging, dataplane state, the
// controller, and document reload, then runs the
// declared services until shutdown.
//
// Callstack: start > cli > [daemon] > controller
//
// Called by:
//
//	runFromCLI (start.go)
//	RunDaemon (start.go)
//
// Calls:
//   - initDaemonLogger (start.go)
//   - loadStartupState (start.go)
//   - prepareController (start.go)
//   - newDocumentReloader (reload.go)
//   - runService (services.go)
//
// What it does:
//  1. Starts structured logging.
//  2. Loads network.json and picks the dataplane.
//  3. Builds the controller and interface files.
//  4. Wires SIGHUP reload and runs the manifest
//     services until shutdown.
func runDaemon(
	parent context.Context,
	cfg *config.Config,
	role string,
	flags RunOptions,
	output io.Writer,
	reloadSignals <-chan os.Signal,
) error {
	flags = defaultRunOptions(flags)

	logger, closer, runID := initDaemonLogger(cfg, flags, role, output)
	defer closer.Close()

	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	baseConfig := *cfg
	state, err := loadStartupState(ctx, logger, role, flags, baseConfig)
	if err != nil {
		return err
	}

	cfg = &state.applied
	var emptyConfig controller.Config
	app := &App{
		cfg:           cfg,
		store:         state.store,
		networkPath:   flags.NetworkPath,
		role:          role,
		backend:       state.dataplane,
		logger:        logger,
		ctrl:          nil,
		daemonConfig:  emptyConfig,
		rejections:    nil,
		signals:       reloadSignals,
		reload:        nil,
		sdNotify:      nil,
		services:      flags.Manifest.Services,
		cancelService: nil,
	}
	state.settings.OnForwardingStatus = func(status forwarding.FamilyStatus) {
		app.updateForwardingStatus(ctx, status)
	}
	state.settings.HealthStartupPending = app.healthStartupPending

	ctrl, daemonConfig, rejections, err := prepareController(
		ctx,
		cfg,
		logger,
		runID,
		state.loaded,
		state.settings,
	)
	if err != nil {
		return err
	}

	app.ctrl = ctrl
	app.daemonConfig = daemonConfig
	app.rejections = rejections
	app.reload = newDocumentReloader(
		state.store,
		baseConfig,
		role,
		flags,
		state.dataplane,
		flags.Manifest.Dataplanes,
		logger,
		ctrl,
		daemonConfig.LiveState,
	)

	return runService(ctx, app)
}

func daemonRole(cfg *config.Config, flags RunOptions) (string, error) {
	role := cfg.Daemon.Role
	if flags.Role != "" {
		role = flags.Role
	}

	if role == "" {
		return "", errDaemonRoleRequired
	}

	return role, nil
}

func defaultRunOptions(flags RunOptions) RunOptions {
	if flags.NetworkPath == "" {
		flags.NetworkPath = networkjson.DefaultPath
	}

	if flags.SchemaDir == "" {
		flags.SchemaDir = networkjson.DefaultSchemaDir
	}

	return flags
}

func initDaemonLogger(
	cfg *config.Config,
	flags RunOptions,
	role string,
	output io.Writer,
) (*slog.Logger, io.Closer, string) {
	logger, closer := buildDaemonLogger(cfg, flags.Debug, !flags.TextLogs, output)
	runID := string(correlation.NewSpanID())
	logger = logger.With(slog.String("run_id", runID), slog.String("component", "daemon"))
	logger.Info(
		"daemon: starting",
		"build",
		version.BuildVersionString(),
		"role",
		role,
		"dry_run",
		flags.DryRun,
		"known_roles",
		controller.KnownRoles(),
	)

	return logger, closer, runID
}

func buildDaemonLogger(
	cfg *config.Config,
	debug bool,
	jsonOutput bool,
	output io.Writer,
) (*slog.Logger, io.Closer) {
	debugEnabled := debug || cfg.Daemon.Debug
	// rsyslog copies standard output to the system log. The default level excludes debug
	// records from that log.
	stdoutLevel := slog.LevelInfo
	if debugEnabled {
		stdoutLevel = slog.LevelDebug
	}

	var stdoutHandler slog.Handler
	if jsonOutput {
		stdoutHandler = slog.NewJSONHandler(output, &slog.HandlerOptions{Level: stdoutLevel})
	} else {
		stdoutHandler = slog.NewTextHandler(output, &slog.HandlerOptions{Level: stdoutLevel})
	}

	handlers := []slog.Handler{stdoutHandler}
	if p := cfg.Daemon.LogFile; p != "" {
		handlers = append(handlers, logging.FileText(p, "[mwan-daemon]"))
	}

	if p := cfg.Daemon.JSONLogFile; p != "" {
		handlers = append(handlers, logging.FileJSON(p))
	}

	logger, closer := logging.New(logging.Config{
		BuildVersion: version.BuildVersionString(),
		Handlers:     handlers,
	})
	logger.Info(
		"daemon: standard output debug logging",
		"enabled",
		debugEnabled,
		"stdout_level",
		stdoutLevel.String(),
	)

	return logger, closer
}

// loadStartupState loads network.json, builds
// module settings, and picks the dataplane.
//
// Callstack: start > daemon > [dataplane] > loop
//
// Called by:
//
//	runFromCLI / RunDaemon -> runDaemon (start.go)
//
// Calls:
//   - parseNetworkConfig (reload.go)
//   - buildModuleSettings (reload.go)
//   - selectDataplane (services.go)
//
// What it does:
//  1. Parses network.json for provider-steering
//     roles.
//  2. Builds controller module settings.
//  3. Instantiates the active dataplane from the
//     manifest ("ovs" or "kernel").
func loadStartupState(
	ctx context.Context,
	logger *slog.Logger,
	role string,
	flags RunOptions,
	baseConfig config.Config,
) (startupState, error) {
	store, err := parseNetworkConfig(ctx, logger, role, flags)
	if err != nil {
		return startupState{}, err
	}

	var loaded *networkjson.Config
	if store != nil {
		loaded = store.Current()
	}

	choice, err := selectDataplane(ctx, logger, loaded, store, flags.Manifest.Dataplanes)
	if err != nil {
		return startupState{}, err
	}

	applied, settings, err := buildModuleSettings(baseConfig, loaded, store, role, choice.backend)
	if err != nil {
		return startupState{}, err
	}

	settings.Dataplane = choice.backend

	return startupState{
		store:     store,
		loaded:    loaded,
		applied:   applied,
		settings:  settings,
		dataplane: choice.backend,
	}, nil
}

// prepareController creates alerts, live state,
// the controller, and udev link files.
//
// Callstack: start > daemon > [controller] > loop
//
// Called by:
//
//	runFromCLI / RunDaemon -> runDaemon (start.go)
//
// Calls:
//   - notify.FromConfig (notify)
//   - wanstate.New (wanstate)
//   - controller.New (loop.go)
//   - boot.WriteInterfaceConfig (boot/setup.go)
//
// What it does:
//  1. Builds the alert notifier and live WAN
//     state store.
//  2. Constructs the controller and picks its
//     modules.
//  3. Writes udev .link files.
func prepareController(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
	runID string,
	loaded *networkjson.Config,
	dcfg controller.Config,
) (*controller.Controller, controller.Config, []networkjson.Rejection, error) {
	dcfg.Notifier = notify.FromConfig(cfg.NotifyConfig(), logger, nil)
	dcfg.LiveState = wanstate.New()
	dcfg.LiveState.SetTransitionLogger(runID, logger)
	wireControllerBackends(&dcfg)

	ctrl, err := controller.New(logger, dcfg)
	if err != nil {
		logger.Warn("daemon: new controller failed", "err", err)

		return nil, controller.Config{}, nil, fmt.Errorf("new controller: %w", err)
	}

	rejections, err := boot.WriteInterfaceConfig(ctx, logger, loaded)
	if err != nil {
		return nil, controller.Config{}, nil, fmt.Errorf("write interface config: %w", err)
	}

	return ctrl, dcfg, rejections, nil
}
