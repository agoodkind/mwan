package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/firewall"
	"goodkind.io/mwan/core/networkjson"
	coreovs "goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/nftables"
	"goodkind.io/mwan/daemon/internal/bgp/ebgp"
	"goodkind.io/mwan/daemon/internal/boot"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs"
	"goodkind.io/mwan/daemon/networkload"
)

const defaultDaemonReconcileInterval = 60 * time.Second

var (
	errWANFirewallPolicyAbsent = errors.New("WAN firewall policy is absent")
	errDataplaneRestart        = errors.New("a dataplane change requires a restart of mwan-daemon")
	errOVSNotConfigured        = errors.New("set dataplane to ovs")
	errReconcileInterval       = errors.New("daemon.reconcile_interval must be positive")
)

type checkReload func(context.Context, ReloadUpdate) error

type publishReload func(*config.Config, controller.ModuleConfigSet, []networkjson.Rejection)

func readNetworkDocument(
	ctx context.Context,
	store *networkload.Store,
	logger *slog.Logger,
) (networkload.Snapshot, error) {
	next, err := store.Read()
	if err != nil {
		logger.WarnContext(ctx, "document reload failed", "err", err)

		return networkload.Snapshot{Config: nil, Hash: ""}, fmt.Errorf(
			"reload network document: %w",
			err,
		)
	}

	return next, nil
}

func applyNetworkDocument(
	ctx context.Context,
	store *networkload.Store,
	next networkload.Snapshot,
	baseConfig config.Config,
	role string,
	activeDataplane dataplane.Dataplane,
	dataplanes map[string]DataplaneFactory,
	logger *slog.Logger,
	ctrl *controller.Controller,
	liveState *wanstate.Store,
	check checkReload,
	publish publishReload,
) error {
	previous := store.Snapshot()
	applied, settings, err := validateReloadedDocument(
		ctx,
		baseConfig,
		next.Config,
		store,
		role,
		activeDataplane,
		dataplanes,
		logger,
	)
	if err != nil {
		return err
	}

	if check != nil {
		update := ReloadUpdate{
			Applied:  &applied,
			Settings: settings.ModuleConfigs,
			Rejected: nil,
		}
		if err := check(ctx, update); err != nil {
			logger.WarnContext(ctx, "service reload validation failed", "err", err)

			return err
		}
	}

	store.Commit(next.Config, next.Hash)

	var rejected []networkjson.Rejection
	err = ctrl.Reconfigure(
		ctx,
		settings,
		func() error {
			var applyErr error
			rejected, applyErr = writeInterfaceConfig(ctx, logger, next.Config)
			if applyErr == nil && role == daemonWANRole && !ctrl.ModuleRunning("firewall") {
				applyErr = applyWANFirewallBaselineConfig(ctx, next.Config)
			}

			if applyErr == nil {
				return nil
			}

			_, restoreErr := writeInterfaceConfig(
				context.WithoutCancel(ctx),
				logger,
				previous.Config,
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
	if liveState != nil {
		liveState.PublishConfigChanged(previous.Hash, next.Hash)
	}

	return nil
}

func newDocumentReloader(
	store *networkload.Store,
	baseConfig config.Config,
	role string,
	_ RunOptions,
	activeDataplane dataplane.Dataplane,
	dataplanes map[string]DataplaneFactory,
	logger *slog.Logger,
	ctrl *controller.Controller,
	liveState *wanstate.Store,
) func(context.Context, checkReload, publishReload) error {
	return func(
		ctx context.Context,
		check checkReload,
		publish publishReload,
	) error {
		if store == nil {
			return nil
		}

		next, err := readNetworkDocument(ctx, store, logger)
		if err != nil {
			return err
		}

		return applyNetworkDocument(
			ctx,
			store,
			next,
			baseConfig,
			role,
			activeDataplane,
			dataplanes,
			logger,
			ctrl,
			liveState,
			check,
			publish,
		)
	}
}

func validateReloadedDocument(
	ctx context.Context,
	baseConfig config.Config,
	loaded *networkjson.Config,
	store *networkload.Store,
	role string,
	activeDataplane dataplane.Dataplane,
	dataplanes map[string]DataplaneFactory,
	logger *slog.Logger,
) (config.Config, controller.Config, error) {
	if loaded != nil && loaded.OVS != nil {
		if err := ovs.ValidateConfig(ctx, *loaded.OVS); err != nil {
			logger.WarnContext(ctx, "OpenFlow rule validation failed on reload", "err", err)

			wrappedErr := fmt.Errorf("validate OpenFlow rules: %w", err)

			return config.Config{}, controller.Config{}, wrappedErr
		}
	}

	nextDataplane, err := selectDataplane(ctx, logger, loaded, store, dataplanes)
	if err != nil {
		return config.Config{}, controller.Config{}, err
	}

	if nextDataplane.backend.Name() != activeDataplane.Name() {
		return config.Config{}, controller.Config{}, errDataplaneRestart
	}

	applied, settings, err := buildModuleSettings(baseConfig, loaded, store, role, activeDataplane)
	if err != nil {
		return config.Config{}, controller.Config{}, err
	}

	settings.Dataplane = activeDataplane

	return applied, settings, nil
}

func buildModuleSettings(
	cfg config.Config,
	loaded *networkjson.Config,
	store *networkload.Store,
	role string,
	backend dataplane.Dataplane,
) (config.Config, controller.Config, error) {
	if loaded != nil {
		loaded.Apply(&cfg)
	}

	dcfg, err := buildControllerConfig(&cfg, role, backend)
	if err != nil {
		return cfg, dcfg, err
	}

	if loaded != nil && loaded.OVS != nil && store != nil {
		dcfg.ModuleConfigs["ovs"] = coreovs.Loader(func() (ovsconfig.Config, error) {
			current := store.Current()
			if current == nil || current.OVS == nil {
				return ovsconfig.Config{}, errOVSNotConfigured
			}

			return *current.OVS, nil
		})
	}

	return cfg, dcfg, nil
}

func buildControllerConfig(
	cfg *config.Config,
	role string,
	backend dataplane.Dataplane,
) (controller.Config, error) {
	logger := slog.Default().With("component", "daemon")

	interval, err := daemonReconcileInterval(cfg.Daemon.ReconcileInterval)
	if err != nil {
		return controller.Config{}, err
	}

	moduleConfigs, err := buildDaemonModuleConfigs(cfg.Daemon, role, backend)
	if err != nil {
		logger.Warn("daemon: build module configs failed", "role", role, "err", err)

		return controller.Config{}, err
	}

	if settings, found := moduleConfigs["bgp_sessions"].(ebgp.Config); found {
		settings, err = withSessionRouterID(settings, cfg.BGP.RouterID, logger)
		if err != nil {
			return controller.Config{}, err
		}

		moduleConfigs["bgp_sessions"] = settings
	}

	dcfg := controller.Config{
		Role:                 role,
		Connections:          cfg.Daemon.Connections,
		ReconcileInterval:    interval,
		Dataplane:            nil,
		Notifier:             nil,
		ModuleConfigs:        moduleConfigs,
		LiveState:            nil,
		OnForwardingStatus:   nil,
		HealthStartupPending: nil,
		MonitorFactory:       nil,
		Sysctl:               nil,
		NftWatcher:           nil,
		Clock:                nil,
		StartSpan:            nil,
	}
	wireControllerBackends(&dcfg)

	return dcfg, nil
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

// Provider settings must validate before the function writes link files.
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

	current := loaded.Current()
	if current != nil && current.OVS != nil {
		if err := ovs.ValidateConfig(ctx, *current.OVS); err != nil {
			log.ErrorContext(
				ctx,
				"daemon: OpenFlow rule validation failed",
				"path",
				flags.NetworkPath,
				"role",
				role,
				"err",
				err,
			)

			return nil, fmt.Errorf("validate OpenFlow rules: %w", err)
		}
	}

	for _, rejected := range current.Rejected {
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

var (
	applyWANFirewallBaseline       = bootstrapWANFirewall
	applyWANFirewallBaselineConfig = bootstrapWANFirewallConfig
	writeInterfaceConfig           = boot.WriteInterfaceConfig
)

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

	return applyBaselineFirewall(ctx, *baseline, path)
}

func bootstrapWANFirewallConfig(ctx context.Context, loaded *networkjson.Config) error {
	var baseline *firewall.BaselineConfig
	if loaded != nil {
		baseline = loaded.FirewallBaseline
		if baseline == nil {
			baseline = loaded.Firewall.HostBaseline
		}
	}

	if baseline == nil {
		return errWANFirewallPolicyAbsent
	}

	return applyBaselineFirewall(ctx, *baseline, "loaded network configuration")
}

func applyBaselineFirewall(
	ctx context.Context,
	baseline firewall.BaselineConfig,
	source string,
) error {
	desired, err := firewall.CompileBaseline(baseline)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"daemon: compile protective firewall baseline failed",
			"source",
			source,
			"err",
			err,
		)

		return fmt.Errorf("compile protective firewall baseline: %w", err)
	}

	if err := nftables.Apply(ctx, desired); err != nil {
		slog.ErrorContext(
			ctx,
			"daemon: apply protective firewall baseline failed",
			"source",
			source,
			"err",
			err,
		)

		return fmt.Errorf("apply protective firewall baseline: %w", err)
	}

	if _, err := nftables.Inspect(ctx, desired); err != nil {
		slog.ErrorContext(
			ctx,
			"daemon: inspect protective firewall baseline failed",
			"source",
			source,
			"err",
			err,
		)

		return fmt.Errorf("inspect protective firewall baseline: %w", err)
	}

	return nil
}

// The WAN role loads network.json to steer provider connections.
func roleSteersProviders(role string) (bool, error) {
	logger := slog.Default().With("component", "daemon")
	if _, err := controller.ModulesForRole(role); err != nil {
		logger.Warn("daemon: modules for role failed", "role", role, "err", err)

		return false, fmt.Errorf("ModulesForRole(%q): %w", role, err)
	}

	return role == daemonWANRole, nil
}
