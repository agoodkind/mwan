package runtime

// Daemon startup loads application settings and WANCONFIG, initializes the
// controller, embedded GoBGP speaker, and gRPC API server, and serves until
// canceled or signaled. With an explicit WAN role, runDaemonPath calls
// bootstrapFirewall with options.NetworkPath before loading TOML settings.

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
	"time"

	systemddaemon "github.com/coreos/go-systemd/v22/daemon"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/api"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/logging"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/ovsreport"
	"goodkind.io/mwan/daemon/internal/tracing"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
	"goodkind.io/mwan/daemon/version"

	// Each imported module registers with controller at initialization.
	"goodkind.io/mwan/daemon/internal/controller/modules/addresses"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/autoconfiguration"
	"goodkind.io/mwan/daemon/internal/controller/modules/bgpsessions"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/firewall"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/health"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/links"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/npt"
	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/resolver"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/steering"
	_ "goodkind.io/mwan/daemon/internal/controller/modules/wanroutes"
)

const (
	daemonWANRole                  = "wan"
	defaultDaemonReconcileInterval = 60 * time.Second
	configFlagDescription          = "Read TOML from this path. The default is " +
		"MWAN_CONFIG or /etc/mwan/config.toml. The first --config value takes precedence."
)

var (
	errDaemonRoleRequired = errors.New(
		"daemon: role required (set [daemon].role in config or pass --role)",
	)
	errUnknownDaemonRole       = errors.New("unknown daemon role")
	errWANFirewallPolicyAbsent = errors.New("WAN firewall policy is absent")
	errDataplaneRestart        = errors.New("a dataplane change requires a restart of mwan-daemon")
	errOVSNotConfigured        = errors.New("set dataplane to ovs")
	errReconcileInterval       = errors.New("daemon.reconcile_interval must be positive")
	errAPIServerPanicked       = errors.New("gRPC API server panicked")
)

// RunOptions holds the flags and optional test hooks for RunDaemon.
type RunOptions struct {
	Role          string
	NetworkPath   string
	SchemaDir     string
	Debug         bool
	DryRun        bool
	DHCPv4Starter addresses.DHCPv4Starter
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
		return runDaemonPath(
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

func runDaemonPath(
	ctx context.Context,
	commandPath string,
	path string,
	options RunOptions,
	output io.Writer,
	bootstrapFirewall func(context.Context, string) error,
) error {
	reloadSignals, stopReloadSignals := subscribeDaemonReload()
	defer stopReloadSignals()

	if options.Role == daemonWANRole {
		if options.NetworkPath == "" {
			options.NetworkPath = networkjson.DefaultPath
		}

		if err := bootstrapFirewall(ctx, options.NetworkPath); err != nil {
			slog.Error("daemon firewall bootstrap failed", "err", err)

			return fmt.Errorf("daemon: %w", err)
		}
	}

	cfg, err := config.LoadPath(path)
	if err != nil {
		slog.Error("load configuration failed", "err", err)

		return fmt.Errorf("load configuration: %w", err)
	}

	if err := RunDaemon(ctx, cfg, options, output, reloadSignals); err != nil {
		slog.Error("command failed", "command", commandPath, "err", err)

		return err
	}

	return nil
}

// RunDaemon starts the unified gateway daemon for a loaded configuration.
//
// The run subcommand and integration tests call RunDaemon after loading the
// TOML config. When reloadSignals is nil, RunDaemon subscribes to SIGHUP
// before initialization so reload requests are not missed during startup.
//
// Example:
//
//	Running mwan-daemon run --role wan loads /etc/mwan/network.json,
//	applies the baseline nftables ruleset, and serves the gRPC API until
//	SIGTERM stops the process.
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
	startDHCPv4 := resolveDHCPv4Starter(flags.DHCPv4Starter)
	logger, closer, runID := initDaemonLogger(cfg, flags, role, output)
	defer closer.Close()

	ctx, cancel := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	store, err := prepareDaemonStore(ctx, logger, role, flags)
	if err != nil {
		return err
	}

	var loaded *networkjson.Config
	if store != nil {
		loaded = store.Current()
	}

	baseConfig := *cfg
	applied, settings, err := buildModuleSettings(baseConfig, loaded, store, role, startDHCPv4)
	if err != nil {
		return err
	}

	cfg = &applied
	_, startupOVS := settings.ModuleConfigs["ovs"]
	var apiServer *api.Server
	settings.OnForwardingStatus = func(status forwarding.FamilyStatus) {
		if apiServer != nil {
			apiServer.UpdateForwardingStatus(ctx, status)
		}
	}

	ctrl, daemonConfig, rejections, err := prepareController(
		ctx,
		cfg,
		logger,
		runID,
		loaded,
		settings,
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
		startupOVS,
		bgpSpeaker,
		daemonConfig,
		ctrl,
		store,
	)
	reload := documentReload(store, baseConfig, role, flags, startupOVS, startDHCPv4, logger, ctrl)

	return runDaemonService(
		ctx,
		cfg,
		role,
		logger,
		ctrl,
		daemonConfig,
		apiServer,
		rejections,
		reloadSignals,
		reload,
	)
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

func prepareDaemonStore(
	ctx context.Context,
	logger *slog.Logger,
	role string,
	flags RunOptions,
) (*networkload.Store, error) {
	if role == daemonWANRole {
		if err := bootstrapWANFirewall(ctx, flags.NetworkPath); err != nil {
			return nil, err
		}
	}

	return parseNetworkConfig(ctx, logger, role, flags)
}

func buildDaemonAPIServer(
	logger *slog.Logger,
	cfg *config.Config,
	role string,
	startupOVS bool,
	bgpSpeaker *bgp.Speaker,
	daemonConfig controller.Config,
	ctrl *controller.Controller,
	store *networkload.Store,
) *api.Server {
	dataplane := "kernel"
	if startupOVS {
		dataplane = "ovs"
	}

	var bgpCtrl api.BGPController
	if bgpSpeaker != nil {
		bgpCtrl = bgpSpeaker
	}

	return api.NewServer(
		logger,
		api.Dependencies{
			BGP:                bgpCtrl,
			LiveState:          daemonConfig.LiveState,
			ForwardingStatus:   ctrl.ForwardingStatus,
			OVSRules:           newOVSRulesReader(store),
			Role:               role,
			Dataplane:          dataplane,
			ConfigPath:         cfg.Path,
			AnnounceIPv4:       len(cfg.BGP.Announce.IPv4) > 0,
			AnnounceIPv6:       len(cfg.BGP.Announce.IPv6) > 0,
			RequireAllFamilies: true,
		},
	)
}

func startOptionalBGP(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
	flags RunOptions,
) (*bgp.Speaker, func(), error) {
	if !cfg.BGP.Enabled {
		return nil, func() {}, nil
	}

	bgpSpeaker, err := api.NewBGPSpeaker(ctx, cfg, logger, flags.NetworkPath, flags.SchemaDir)
	if err != nil {
		logger.ErrorContext(ctx, "daemon: start BGP speaker failed", "err", err)

		return nil, nil, fmt.Errorf("start BGP speaker: %w", err)
	}

	return bgpSpeaker, newBGPStopFunc(ctx, cfg, bgpSpeaker, logger), nil
}

func newBGPStopFunc(
	ctx context.Context,
	cfg *config.Config,
	bgpSpeaker *bgp.Speaker,
	logger *slog.Logger,
) func() {
	return func() {
		if !cfg.BGP.GracefulRestart.Enabled {
			if withdrawErr := bgpSpeaker.WithdrawDefault(); withdrawErr != nil {
				logger.ErrorContext(
					ctx,
					"withdraw BGP defaults on shutdown failed",
					"err",
					withdrawErr,
				)
			}
		}

		stopCtx := context.WithoutCancel(ctx)
		if stopErr := bgpSpeaker.Stop(stopCtx); stopErr != nil {
			logger.ErrorContext(stopCtx, "stop BGP speaker failed", "err", stopErr)
		}
	}
}

func newOVSRulesReader(
	store *networkload.Store,
) func(context.Context) (bool, string, []ovsreport.Rule, error) {
	return func(ctx context.Context) (bool, string, []ovsreport.Rule, error) {
		if store == nil {
			return false, "", nil, nil
		}

		current := store.Current()
		if current == nil || current.OVS == nil {
			return false, "", nil, nil
		}

		settings := *current.OVS
		ctlPath, err := ovs.ControlSocketPath(ctx, settings)
		if err != nil {
			slog.WarnContext(ctx, "daemon: resolve OVS control socket failed", "err", err)

			return true, settings.Bridge, nil, fmt.Errorf("OVS control socket path: %w", err)
		}

		timeout := time.Duration(settings.TimeoutMillis) * time.Millisecond
		if timeout <= 0 {
			timeout = time.Duration(ovsconfig.DefaultUpdateTimeoutMillis) * time.Millisecond
		}

		readCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		rules, err := ovsreport.Read(readCtx, ctlPath, settings)
		if err != nil {
			slog.WarnContext(
				ctx,
				"daemon: read OVS rules failed",
				"bridge",
				settings.Bridge,
				"err",
				err,
			)

			return true, settings.Bridge, nil, fmt.Errorf("read OVS rules: %w", err)
		}

		return true, settings.Bridge, rules, nil
	}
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

func subscribeDaemonReload() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)

	return signals, func() { signal.Stop(signals) }
}

type publishReload func(*config.Config, controller.ModuleConfigSet, []networkjson.Rejection)

func documentReload(
	store *networkload.Store,
	baseConfig config.Config,
	role string,
	flags RunOptions,
	startupOVS bool,
	startDHCPv4 addresses.DHCPv4Starter,
	logger *slog.Logger,
	ctrl *controller.Controller,
) func(context.Context, publishReload) error {
	return func(
		ctx context.Context,
		publish publishReload,
	) error {
		if store == nil {
			return nil
		}

		previous := store.Current()
		if _, err := store.Reload(); err != nil {
			logger.WarnContext(ctx, "document reload failed", "err", err)

			return fmt.Errorf("reload network document: %w", err)
		}

		loaded := store.Current()
		applied, settings, err := buildModuleSettings(baseConfig, loaded, store, role, startDHCPv4)
		if err != nil {
			store.Restore(previous)

			return err
		}

		_, nextOVS := settings.ModuleConfigs["ovs"]
		if nextOVS != startupOVS {
			store.Restore(previous)

			return errDataplaneRestart
		}

		var rejected []networkjson.Rejection
		err = ctrl.Reconfigure(
			ctx,
			settings,
			func() error {
				var applyErr error
				rejected, applyErr = boot.WriteInterfaceConfig(ctx, logger, loaded)
				if applyErr == nil && role == daemonWANRole && !ctrl.ModuleRunning("firewall") {
					applyErr = bootstrapWANFirewall(ctx, flags.NetworkPath)
				}

				if applyErr == nil {
					return nil
				}

				_, restoreErr := boot.WriteInterfaceConfig(
					context.WithoutCancel(ctx),
					logger,
					previous,
				)

				return errors.Join(applyErr, restoreErr)
			},
		)
		if err != nil {
			store.Restore(previous)
			logger.WarnContext(ctx, "module reconfiguration failed", "err", err)

			return fmt.Errorf("apply new module settings: %w", err)
		}

		publish(&applied, settings.ModuleConfigs, rejected)

		return nil
	}
}

func buildModuleSettings(
	cfg config.Config,
	loaded *networkjson.Config,
	store *networkload.Store,
	role string,
	startDHCPv4 addresses.DHCPv4Starter,
) (config.Config, controller.Config, error) {
	if loaded != nil {
		loaded.Apply(&cfg)
	}

	dcfg, err := buildControllerConfig(&cfg, role, cfg.Daemon.NetworkdTimeout())
	if err != nil {
		return cfg, dcfg, err
	}

	if loaded != nil && loaded.OVS != nil && store != nil {
		dcfg.ModuleConfigs["ovs"] = ovs.Loader(func() (ovsconfig.Config, error) {
			current := store.Current()
			if current == nil || current.OVS == nil {
				return ovsconfig.Config{}, errOVSNotConfigured
			}

			return *current.OVS, nil
		})
	}

	if settings, found := dcfg.ModuleConfigs["addresses"].(addresses.Config); found {
		settings.StartDHCPv4 = startDHCPv4
		dcfg.ModuleConfigs["addresses"] = settings
	}

	return cfg, dcfg, nil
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

func runDaemonService(
	ctx context.Context,
	cfg *config.Config,
	role string,
	logger *slog.Logger,
	ctrl *controller.Controller,
	daemonConfig controller.Config,
	apiServer *api.Server,
	rejections []networkjson.Rejection,
	signals <-chan os.Signal,
	reload func(context.Context, publishReload) error,
) error {
	ctx, cancelService := context.WithCancelCause(ctx)
	defer cancelService(nil)

	replaceObservers, stopObservers := manageOwnershipObservers(
		ctx,
		logger,
		daemonConfig.LiveState,
		daemonConfig.Connections,
		cancelService,
	)
	defer stopObservers()

	// Forwarding readiness uses the live store when management publication is unavailable.
	surface := startWanconfigSurface(
		ctx,
		logger,
		cfg,
		daemonConfig.ModuleConfigs,
		rejections,
		daemonConfig.LiveState,
	)
	defer func() {
		if surface != nil {
			surface.Close()
		}
	}()

	apiDone := startAPIServerLoop(ctx, cfg.API, apiServer, logger, cancelService)

	ctrl.SetReloadHandler(
		signals,
		func(reloadCtx context.Context) error {
			return reload(
				reloadCtx,
				func(
					applied *config.Config,
					settings controller.ModuleConfigSet,
					rejected []networkjson.Rejection,
				) {
					replaceObservers(applied.Daemon.Connections)
					if surface != nil {
						surface.Close()
					}

					surface = startWanconfigSurface(
						ctx,
						logger,
						applied,
						settings,
						rejected,
						daemonConfig.LiveState,
					)
				},
			)
		},
	)

	if err := notifyDaemonReady(ctx, role, logger, cancelService, apiDone); err != nil {
		return err
	}

	ctrlErr := ctrl.Run(ctx)
	cancelService(ctrlErr)
	apiErr := <-apiDone

	if ctrlErr != nil {
		logger.WarnContext(ctx, "daemon: controller run failed", "err", ctrlErr)

		return fmt.Errorf("daemon controller: %w", ctrlErr)
	}

	if apiErr != nil {
		return fmt.Errorf("daemon api: %w", apiErr)
	}

	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return fmt.Errorf("daemon: %w", cause)
	}

	logShutdownReason(ctx, logger)

	return nil
}

func notifyDaemonReady(
	ctx context.Context,
	role string,
	logger *slog.Logger,
	cancelService context.CancelCauseFunc,
	apiDone <-chan error,
) error {
	if role != daemonWANRole {
		return nil
	}

	if _, err := systemddaemon.SdNotify(false, systemddaemon.SdNotifyReady); err != nil {
		cancelService(err)
		if apiErr := <-apiDone; apiErr != nil {
			logger.WarnContext(ctx, "daemon: API server exited after notify error", "err", apiErr)
		}

		return fmt.Errorf("notify systemd readiness: %w", err)
	}

	return nil
}

func startAPIServerLoop(
	ctx context.Context,
	apiCfg config.APISection,
	apiServer *api.Server,
	logger *slog.Logger,
	cancelService context.CancelCauseFunc,
) <-chan error {
	apiDone := make(chan error, 1)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				err := fmt.Errorf("%w: %v", errAPIServerPanicked, recovered)
				logger.ErrorContext(ctx, "daemon: gRPC API server panicked", "err", err)
				cancelService(err)
				apiDone <- err
			}
		}()

		err := api.Serve(ctx, apiCfg, apiServer, logger)
		if err != nil {
			cancelService(err)
		}

		apiDone <- err
	}()

	return apiDone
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

func logShutdownReason(ctx context.Context, log *slog.Logger) {
	if err := ctx.Err(); err != nil {
		log.InfoContext(ctx, "daemon: shutdown", "reason", err.Error())
	}
}

func buildControllerConfig(
	cfg *config.Config,
	role string,
	timeout time.Duration,
) (controller.Config, error) {
	logger := slog.Default().With("component", "daemon")

	interval, err := daemonReconcileInterval(cfg.Daemon.ReconcileInterval)
	if err != nil {
		return controller.Config{}, err
	}

	moduleConfigs, err := buildDaemonModuleConfigs(cfg.Daemon, role)
	if err != nil {
		logger.Warn("daemon: build module configs failed", "role", role, "err", err)

		return controller.Config{}, err
	}

	if settings, found := moduleConfigs["addresses"].(addresses.Config); found {
		settings.NetworkdTimeout = timeout
		moduleConfigs["addresses"] = settings
	}

	if settings, found := moduleConfigs["bgp_sessions"].(bgpsessions.Config); found {
		settings, err = withSessionRouterID(settings, cfg.BGP.RouterID, logger)
		if err != nil {
			return controller.Config{}, err
		}

		moduleConfigs["bgp_sessions"] = settings
	}

	return controller.Config{
		Role:               role,
		Connections:        cfg.Daemon.Connections,
		ReconcileInterval:  interval,
		Notifier:           nil,
		ModuleConfigs:      moduleConfigs,
		LiveState:          nil,
		OnForwardingStatus: nil,
	}, nil
}

func daemonReconcileInterval(value string) (time.Duration, error) {
	if value == "" {
		return defaultDaemonReconcileInterval, nil
	}

	interval, err := time.ParseDuration(value)
	if err != nil {
		slog.Warn("invalid daemon reconcile interval", "value", value, "err", err)

		return 0, fmt.Errorf("daemon.reconcile_interval: %w", err)
	}

	if interval <= 0 {
		return 0, errReconcileInterval
	}

	return interval, nil
}

// Provider settings must validate before the function writes networkd files.
func parseNetworkConfig(
	ctx context.Context,
	log *slog.Logger,
	role string,
	flags RunOptions,
) (*networkload.Store, error) {
	steers, err := roleSteersProviders(role)
	if err != nil {
		return nil, err
	}

	if !steers {
		return nil, nil
	}

	loaded, err := networkload.NewStore(flags.NetworkPath, flags.SchemaDir)
	if err != nil {
		log.ErrorContext(
			ctx,
			"daemon: load network configuration failed",
			"path",
			flags.NetworkPath,
			"role",
			role,
			"err",
			err,
		)

		return nil, fmt.Errorf("load network configuration: %w", err)
	}

	for _, rejected := range loaded.Current().Rejected {
		log.ErrorContext(
			ctx,
			"daemon: provider entry rejected; steering the remaining providers",
			"path",
			flags.NetworkPath,
			"interface",
			rejected.Interface,
			"provider",
			rejected.Provider,
			"err",
			rejected.Err,
		)
	}

	return loaded, nil
}

func bootstrapWANFirewall(ctx context.Context, path string) error {
	baseline, err := networkjson.LoadBaseline(path)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"daemon: load protective firewall baseline failed",
			"path",
			path,
			"err",
			err,
		)

		return fmt.Errorf("load protective firewall baseline: %w", err)
	}

	if baseline == nil {
		return fmt.Errorf("%w in %s", errWANFirewallPolicyAbsent, path)
	}

	desired, err := firewall.CompileBaseline(*baseline)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"daemon: compile protective firewall baseline failed",
			"path",
			path,
			"err",
			err,
		)

		return fmt.Errorf("compile protective firewall baseline: %w", err)
	}

	if err := firewall.Apply(ctx, desired); err != nil {
		slog.ErrorContext(
			ctx,
			"daemon: apply protective firewall baseline failed",
			"path",
			path,
			"err",
			err,
		)

		return fmt.Errorf("apply protective firewall baseline: %w", err)
	}

	if _, err := firewall.Inspect(ctx, desired); err != nil {
		slog.ErrorContext(
			ctx,
			"daemon: inspect protective firewall baseline failed",
			"path",
			path,
			"err",
			err,
		)

		return fmt.Errorf("inspect protective firewall baseline: %w", err)
	}

	return nil
}

// The WAN role loads WANCONFIG when its module list includes wan.routes.
func roleSteersProviders(role string) (bool, error) {
	logger := slog.Default().With("component", "daemon")
	names, err := controller.ModulesForRole(role)
	if err != nil {
		logger.Warn("daemon: modules for role failed", "role", role, "err", err)

		return false, fmt.Errorf("ModulesForRole(%q): %w", role, err)
	}

	return slices.Contains(names, "wan.routes"), nil
}
