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

	"goodkind.io/mwan/daemon/internal/api"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/logging"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/tracing"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
	"goodkind.io/mwan/daemon/version"

	// Each imported module registers with controller at initialization.
	"goodkind.io/mwan/daemon/internal/controller/modules/addresses"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/autoconfiguration"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/firewall"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/health"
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

// RunDaemon starts the unified gateway daemon for a loaded configuration.
//
// Integration tests and direct callers invoke RunDaemon after loading the TOML
// configuration. When reloadSignals is nil, RunDaemon subscribes to SIGHUP
// before initialization so reload signals sent during startup are buffered.
// When the effective role is wan, RunDaemon applies the baseline firewall
// ruleset before loading WANCONFIG.
//
// Example:
//
//	Starting the daemon with the wan role loads /etc/mwan/network.json,
//	applies the baseline nftables ruleset once, and serves the gRPC API until
//	SIGTERM stops the process.
func RunDaemon(
	parent context.Context,
	cfg *config.Config,
	flags RunOptions,
	output io.Writer,
	reloadSignals <-chan os.Signal,
) error {
	return runDaemonWithBootstrap(parent, cfg, flags, output, reloadSignals, false)
}

func runDaemonWithBootstrap(
	parent context.Context,
	cfg *config.Config,
	flags RunOptions,
	output io.Writer,
	reloadSignals <-chan os.Signal,
	firewallBootstrapped bool,
) error {
	if reloadSignals == nil {
		signals, stop := subscribeDaemonReload()
		defer stop()
		reloadSignals = signals
	}

	role, flags, startDHCPv4, err := resolveRoleAndOptions(cfg, flags)
	if err != nil {
		return err
	}

	logger, closer, runID := initDaemonLogger(cfg, flags, role, output)
	defer closer.Close()

	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	baseConfig := *cfg
	state, err := loadStartupState(
		ctx,
		logger,
		role,
		flags,
		baseConfig,
		startDHCPv4,
		firewallBootstrapped,
	)
	if err != nil {
		return err
	}

	cfg = &state.applied
	var apiServer *api.Server
	state.settings.OnForwardingStatus = func(status forwarding.FamilyStatus) {
		if apiServer != nil {
			apiServer.UpdateForwardingStatus(ctx, status)
		}
	}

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

	bgpSpeaker, stopBGP, err := startOptionalBGP(ctx, cfg, logger, flags)
	if err != nil {
		return err
	}
	defer stopBGP()

	apiServer = buildDaemonAPIServer(
		logger,
		cfg,
		role,
		state.dataplane,
		bgpSpeaker,
		daemonConfig,
		ctrl,
	)
	reload := newDocumentReloader(
		state.store,
		baseConfig,
		role,
		flags,
		state.dataplane,
		startDHCPv4,
		logger,
		ctrl,
	)

	return runService(
		ctx,
		cfg,
		role,
		logger,
		ctrl,
		daemonConfig,
		apiServer,
		bgpSpeaker != nil,
		rejections,
		reloadSignals,
		reload,
	)
}

func resolveRoleAndOptions(
	cfg *config.Config,
	flags RunOptions,
) (string, RunOptions, addresses.DHCPv4Starter, error) {
	role, err := daemonRole(cfg, flags)
	if err != nil {
		return "", RunOptions{}, nil, err
	}

	flags = defaultRunOptions(flags)
	startDHCPv4 := resolveDHCPv4Starter(flags.DHCPv4Starter)

	return role, flags, startDHCPv4, nil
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

func resolveDHCPv4Starter(starter addresses.DHCPv4Starter) addresses.DHCPv4Starter {
	if starter != nil {
		return starter
	}

	return netif.StartDHCPClient
}

func initDaemonLogger(
	cfg *config.Config,
	flags RunOptions,
	role string,
	output io.Writer,
) (*slog.Logger, io.Closer, string) {
	logger, closer := buildDaemonLogger(cfg, flags.Debug, output)
	runID := tracing.NewID()
	logger = logger.With(slog.String("run_id", runID), slog.String(tracing.ComponentKey, "daemon"))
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

func buildDaemonLogger(cfg *config.Config, debug bool, output io.Writer) (*slog.Logger, io.Closer) {
	debugEnabled := debug || cfg.Daemon.Debug
	// rsyslog copies standard output to the system log. The default level excludes debug
	// records from that log.
	stdoutLevel := slog.LevelInfo
	if debugEnabled {
		stdoutLevel = slog.LevelDebug
	}

	handlers := []slog.Handler{
		slog.NewJSONHandler(output, &slog.HandlerOptions{Level: stdoutLevel}),
	}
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

func loadStartupState(
	ctx context.Context,
	logger *slog.Logger,
	role string,
	flags RunOptions,
	baseConfig config.Config,
	startDHCPv4 addresses.DHCPv4Starter,
	firewallBootstrapped bool,
) (startupState, error) {
	if role == daemonWANRole && !firewallBootstrapped {
		if err := bootstrapWANFirewall(ctx, flags.NetworkPath); err != nil {
			return startupState{}, err
		}
	}

	store, err := parseNetworkConfig(ctx, logger, role, flags)
	if err != nil {
		return startupState{}, err
	}

	var loaded *networkjson.Config
	if store != nil {
		loaded = store.Current()
	}

	applied, settings, err := buildModuleSettings(baseConfig, loaded, store, role, startDHCPv4)
	if err != nil {
		return startupState{}, err
	}

	choice := selectDataplane(loaded, store)
	settings.Dataplane = choice.backend

	return startupState{
		store:     store,
		loaded:    loaded,
		applied:   applied,
		settings:  settings,
		dataplane: choice.backend,
	}, nil
}

func prepareController(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
	runID string,
	loaded *networkjson.Config,
	dcfg controller.Config,
) (*controller.Controller, controller.Config, []networkjson.Rejection, error) {
	dcfg.Notifier = notify.FromConfig(cfg.Email, cfg.NotifyConfig(), logger, "mwan-daemon")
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
