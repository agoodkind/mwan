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
	"syscall"

	"goodkind.io/gklog/correlation"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/logging"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
	"goodkind.io/mwan/daemon/version"

	// Each imported module registers with controller at initialization.
	_ "goodkind.io/mwan/daemon/internal/controller/modules/addresses"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/autoconfiguration"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/firewall"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/links"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/npt"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/resolver"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/steering"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/wanroutes"
)

const daemonWANRole = "wan"

var errDaemonRoleRequired = errors.New(
	"daemon: role required (set [daemon].role in config or pass --role)",
)

type startupState struct {
	store     *networkload.Store
	loaded    *networkjson.Config
	applied   config.Config
	settings  controller.Config
	dataplane dataplane.Dataplane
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
//   - subscribeDaemonReload (service.go)
//   - daemonRole (daemon_start.go)
//   - applyWANFirewallBaseline (reload.go)
//   - runDaemon (daemon_start.go)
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
//	runFromCLI (run_command.go)
//	RunDaemon (daemon_start.go)
//
// Calls:
//   - initDaemonLogger (daemon_start.go)
//   - loadStartupState (daemon_start.go)
//   - prepareController (daemon_start.go)
//   - newDocumentReloader (reload.go)
//   - runService (service.go)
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

	if state.store != nil {
		defer func() {
			if closeErr := state.store.Close(); closeErr != nil {
				logger.WarnContext(ctx, "daemon: close network store failed", "err", closeErr)
			}
		}()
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
//	runFromCLI / RunDaemon -> runDaemon
//	(daemon_start.go)
//
// Calls:
//   - parseNetworkConfig (reload.go)
//   - buildModuleSettings (reload.go)
//   - selectDataplane (manifest.go)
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
	store, err := parseNetworkConfig(ctx, logger, role, flags, baseConfig.NetworkStore)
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
//	runFromCLI / RunDaemon -> runDaemon
//	(daemon_start.go)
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
