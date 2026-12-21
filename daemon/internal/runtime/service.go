package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	systemddaemon "github.com/coreos/go-systemd/v22/daemon"

	"goodkind.io/mwan/daemon/internal/api"
	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/restconf"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/watch"
	"goodkind.io/mwan/daemon/networkjson"
)

type namedService string

func (n namedService) Name() string { return string(n) }

var errAPIServerPanicked = errors.New("gRPC API server panicked")

func runService(
	ctx context.Context,
	cfg *config.Config,
	role string,
	logger *slog.Logger,
	ctrl *controller.Controller,
	daemonConfig controller.Config,
	apiServer *api.Server,
	bgpSpeaker *ibgp.Speaker,
	metricsRunner *cardMetricsRunner,
	rejections []networkjson.Rejection,
	signals <-chan os.Signal,
	reload func(context.Context, publishReload) error,
) error {
	ctx, cancelService := context.WithCancelCause(ctx)
	defer cancelService(nil)

	watcher := watch.New(logger, daemonConfig.LiveState)
	publisher := restconf.New(logger, daemonConfig.LiveState, bgpPeerReader(logger, bgpSpeaker))

	var speaker Service
	if bgpSpeaker != nil {
		speaker = namedService("bgp")
	}

	manifest := daemonServices(
		watcher,
		publisher,
		metricsRunner,
		speaker,
		namedService("api"),
		namedService("controller"),
	)

	names := make([]string, 0, len(manifest))
	for _, svc := range manifest {
		names = append(names, svc.Name())
	}

	logger.InfoContext(ctx, "daemon: starting services", "services", names)

	watcher.Start(ctx, daemonConfig.Connections, cancelService)
	defer watcher.Stop()

	// Forwarding readiness uses the live store when management publication is unavailable.
	publisher.Start(ctx, cfg, daemonConfig.ModuleConfigs, rejections)
	defer publisher.Stop()

	if metricsRunner != nil {
		metricsRunner.Start(ctx)
		defer metricsRunner.Stop()
	}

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
					watcher.Replace(ctx, applied.Daemon.Connections)
					publisher.Start(ctx, applied, settings, rejected)
					if metricsRunner != nil {
						metricsRunner.Start(ctx)
					}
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

func bgpPeerReader(logger *slog.Logger, speaker *ibgp.Speaker) restconf.BGPPeerReader {
	if speaker == nil {
		return nil
	}

	return func(ctx context.Context) ([]wanstate.BGPPeer, error) {
		states, err := speaker.Peers(ctx)
		if err != nil {
			logger.WarnContext(ctx, "daemon: read internal BGP peers failed", "err", err)

			return nil, fmt.Errorf("read internal BGP peers: %w", err)
		}

		peers := make([]wanstate.BGPPeer, len(states))
		for index, state := range states {
			peers[index] = wanstate.BGPPeer{
				Address:     state.Address,
				Established: state.Established,
			}
		}

		return peers, nil
	}
}

func buildDaemonAPIServer(
	logger *slog.Logger,
	cfg *config.Config,
	networkPath string,
	role string,
	backend dataplane.Dataplane,
	bgpSpeaker *ibgp.Speaker,
	daemonConfig controller.Config,
	ctrl *controller.Controller,
	cardMetricsConfigured func() bool,
) *api.Server {
	var bgpCtrl api.BGPController
	if bgpSpeaker != nil {
		bgpCtrl = bgpSpeaker
	}

	return api.NewServer(
		logger,
		api.Dependencies{
			BGP:                   bgpCtrl,
			LiveState:             daemonConfig.LiveState,
			ForwardingStatus:      ctrl.ForwardingStatus,
			OVSRules:              backend.ReadOVSRules,
			CardMetricsConfigured: cardMetricsConfigured,
			Role:                  role,
			Dataplane:             backend.Name(),
			ConfigPath:            cfg.Path,
			NetworkPath:           networkPath,
			AnnounceIPv4:          len(cfg.BGP.Announce.IPv4) > 0,
			AnnounceIPv6:          len(cfg.BGP.Announce.IPv6) > 0,
			RequireAllFamilies:    true,
		},
	)
}

func startOptionalBGP(
	ctx context.Context,
	cfg *config.Config,
	logger *slog.Logger,
) (*ibgp.Speaker, func(), error) {
	bgpSpeaker, err := api.NewBGPSpeaker(ctx, cfg, logger)
	if err != nil {
		logger.ErrorContext(ctx, "daemon: start BGP speaker failed", "err", err)

		return nil, nil, fmt.Errorf("start BGP speaker: %w", err)
	}

	if bgpSpeaker == nil {
		return nil, func() {}, nil
	}

	return bgpSpeaker, newBGPStopFunc(ctx, cfg, bgpSpeaker, logger), nil
}

func newBGPStopFunc(
	ctx context.Context,
	cfg *config.Config,
	bgpSpeaker *ibgp.Speaker,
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
