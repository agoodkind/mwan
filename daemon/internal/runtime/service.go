package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	systemddaemon "github.com/coreos/go-systemd/v22/daemon"

	"goodkind.io/mwan/daemon/internal/api"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/ovsreport"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

var errAPIServerPanicked = errors.New("gRPC API server panicked")

func runService(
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

	apiDone := startAPIServer(ctx, cfg.API, apiServer, logger, cancelService)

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

func startAPIServer(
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

func subscribeDaemonReload() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)

	return signals, func() { signal.Stop(signals) }
}

func logShutdownReason(ctx context.Context, log *slog.Logger) {
	if err := ctx.Err(); err != nil {
		log.InfoContext(ctx, "daemon: shutdown", "reason", err.Error())
	}
}
