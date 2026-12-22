package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"sync/atomic"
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

const (
	serviceNameWatch       = "watch"
	serviceNameRestconf    = "restconf"
	serviceNameBGP         = "bgp"
	serviceNameCardMetrics = "card-metrics"
	serviceNameAPI         = "api"
	serviceNameController  = "controller"
)

var errAPIServerPanicked = errors.New("gRPC API server panicked")

// WatchService defines lifecycle hooks for the
// kernel link and address watcher.
//
// Callstack: start > daemon > [watch] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - watch.New, watcher.Start (watch)
//   - watcher.Replace, watcher.Stop (watch)
//
// What it does:
//  1. On Start, watches links and writes changes
//     to LiveState.
//  2. On SIGHUP Reload, swaps watched links.
//  3. On Stop, shuts down the watcher.
//
// Example:
//
//	WatchService tracks link and address changes
//	for connections in network.json.
func WatchService() ServiceSpec {
	return ServiceSpec{
		name: serviceNameWatch,
		start: func(ctx context.Context, app *App) error {
			app.watcher = watch.New(app.logger, app.daemonConfig.LiveState)
			app.watcher.Start(ctx, app.daemonConfig.Connections, app.cancelService)

			return nil
		},
		reload: func(
			ctx context.Context,
			app *App,
			applied *config.Config,
			_ controller.ModuleConfigSet,
			_ []networkjson.Rejection,
		) {
			if app.watcher != nil {
				app.watcher.Replace(ctx, applied.Daemon.Connections)
			}
		},
		run: nil,
		stop: func(_ context.Context, app *App) {
			if app.watcher != nil {
				app.watcher.Stop()
			}
		},
	}
}

// RestconfService defines lifecycle hooks for the
// RESTCONF operational state publisher.
//
// Callstack: start > daemon > [restconf] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - restconf.New, publisher.Start (in restconf)
//   - publisher.Stop (in restconf)
//   - atomicBGPPeerReader (service.go)
//
// What it does:
//  1. On Start, publishes live WAN and BGP state.
//  2. On SIGHUP Reload, republishes with updated
//     settings.
//  3. On Stop, shuts down publication.
//
// Example:
//
//	RestconfService publishes operational state
//	and updates it after SIGHUP reloads.
func RestconfService() ServiceSpec {
	return ServiceSpec{
		name: serviceNameRestconf,
		start: func(ctx context.Context, app *App) error {
			app.publisher = restconf.New(
				app.logger,
				app.daemonConfig.LiveState,
				atomicBGPPeerReader(app.logger, &app.bgpSpeaker),
			)
			// Forwarding reads LiveState
			// if RESTCONF is unavailable.
			app.publisher.Start(ctx, app.cfg, app.daemonConfig.ModuleConfigs, app.rejections)

			return nil
		},
		reload: func(
			ctx context.Context,
			app *App,
			applied *config.Config,
			settings controller.ModuleConfigSet,
			rejected []networkjson.Rejection,
		) {
			if app.publisher != nil {
				app.publisher.Start(ctx, applied, settings, rejected)
			}
		},
		run: nil,
		stop: func(_ context.Context, app *App) {
			if app.publisher != nil {
				app.publisher.Stop()
			}
		},
	}
}

// BGPService defines lifecycle hooks for the
// optional embedded GoBGP speaker.
//
// Callstack: start > daemon > [bgp] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - startOptionalBGP (service.go)
//   - newBGPStopFunc closure (service.go)
//
// What it does:
//  1. On Start, launches GoBGP if enabled in
//     config.
//  2. On Stop, withdraws default routes unless
//     graceful restart is enabled, then stops
//     the speaker.
//
// Example:
//
//	When BGP is enabled in config.toml, Start
//	launches GoBGP and Stop shuts it down.
func BGPService() ServiceSpec {
	return ServiceSpec{
		name: serviceNameBGP,
		start: func(ctx context.Context, app *App) error {
			bgpSpeaker, stopBGP, err := startOptionalBGP(ctx, app.cfg, app.logger)
			if err != nil {
				return err
			}

			app.bgpSpeaker.Store(bgpSpeaker)
			app.stopBGP = stopBGP

			return nil
		},
		reload: nil,
		run:    nil,
		stop: func(_ context.Context, app *App) {
			if app.stopBGP != nil {
				app.stopBGP()
				app.stopBGP = nil
			}

			app.bgpSpeaker.Store(nil)
		},
	}
}

// CardMetricsService defines lifecycle hooks for
// the native OVS card metrics polling runner.
//
// Callstack: start > daemon > [card-metrics]
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - newCardMetricsRunner (in cardmetrics.go)
//   - currentOVSConfig (in cardmetrics.go)
//   - metricsRunner.Start (in cardmetrics.go)
//   - metricsRunner.Stop (in cardmetrics.go)
//
// What it does:
//  1. On Start, builds the runner using live
//     state, alerts, and optional BGP, then starts
//     polling when OVS metrics are configured.
//  2. On SIGHUP Reload, restarts polling with the
//     latest OVS config.
//  3. On Stop, stops the polling goroutine.
//
// Example:
//
//	When network.json sets OVS metrics polling,
//	Start polls card counters into wanstate.
func CardMetricsService() ServiceSpec {
	return ServiceSpec{
		name: serviceNameCardMetrics,
		start: func(ctx context.Context, app *App) error {
			app.metricsRunner = newCardMetricsRunner(
				app.logger,
				app.daemonConfig.LiveState,
				app.daemonConfig.Notifier,
				app.bgpSpeaker.Load(),
				currentOVSConfig(app.store),
			)
			app.metricsRunner.Start(ctx)

			return nil
		},
		reload: func(
			ctx context.Context,
			app *App,
			_ *config.Config,
			_ controller.ModuleConfigSet,
			_ []networkjson.Rejection,
		) {
			if app.metricsRunner != nil {
				app.metricsRunner.Start(ctx)
			}
		},
		run: nil,
		stop: func(_ context.Context, app *App) {
			if app.metricsRunner != nil {
				app.metricsRunner.Stop()
			}
		},
	}
}

// APIService defines lifecycle hooks for the
// gRPC API server.
//
// Callstack: start > daemon > [api] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - buildDaemonAPIServer (service.go)
//   - startAPIServer -> api.Serve (api)
//
// What it does:
//  1. On Start, builds the gRPC server wired to
//     the active dataplane, BGP, and card metrics.
//  2. Launches the listener goroutine.
//  3. On Stop, waits for apiDone to drain and
//     saves any server exit error.
//
// Example:
//
//	APIService starts after BGPService so status
//	and BGP RPCs use the running speaker.
func APIService() ServiceSpec {
	return ServiceSpec{
		name: serviceNameAPI,
		start: func(ctx context.Context, app *App) error {
			var cardMetricsConfigured func() bool
			if app.metricsRunner != nil {
				cardMetricsConfigured = app.metricsRunner.Configured
			}

			server := buildDaemonAPIServer(
				app.logger,
				app.cfg,
				app.networkPath,
				app.role,
				app.backend,
				app.bgpSpeaker.Load(),
				app.daemonConfig,
				app.ctrl,
				cardMetricsConfigured,
			)
			app.apiServer.Store(server)
			app.apiDone = startAPIServer(ctx, app.cfg.API, server, app.logger, app.cancelService)

			return nil
		},
		reload: nil,
		run:    nil,
		stop: func(_ context.Context, app *App) {
			if app.apiDone != nil && !app.apiDrained {
				app.apiErr = <-app.apiDone
				app.apiDrained = true
			}
		},
	}
}

// ControllerService defines the blocking
// controller reconciliation loop.
//
// Callstack: start > daemon > [controller] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - Controller.SetReloadHandler (loop.go)
//   - notifyDaemonReady (service.go)
//   - Controller.Run (loop.go)
//
// What it does:
//  1. Registers the SIGHUP handler so reloads
//     fan out to every declared service.
//  2. Sends READY=1 to systemd for the wan role.
//  3. Blocks in the controller loop until
//     shutdown cancels ctx.
//
// Example:
//
//	ControllerService wires SIGHUP reload fan-out,
//	notifies systemd on wan, and runs the loop.
func ControllerService() ServiceSpec {
	return ServiceSpec{
		name:   serviceNameController,
		start:  nil,
		reload: nil,
		run: func(ctx context.Context, app *App) error {
			app.ctrl.SetReloadHandler(
				app.signals,
				func(reloadCtx context.Context) error {
					return app.reload(
						reloadCtx,
						func(
							applied *config.Config,
							settings controller.ModuleConfigSet,
							rejected []networkjson.Rejection,
						) {
							for _, svc := range app.services {
								svc.Reload(ctx, app, applied, settings, rejected)
							}
						},
					)
				},
			)

			if err := notifyDaemonReady(
				ctx,
				app.role,
				app.logger,
				app.cancelService,
				app.apiDone,
			); err != nil {
				app.apiDrained = true

				return err
			}

			return app.ctrl.Run(ctx)
		},
		stop: nil,
	}
}

// runService starts background services in order,
// runs the blocking service, and stops everything
// in reverse order on exit.
//
// Callstack: start > daemon > [services] > loop
//
// Called by:
//
//	runFromCLI / RunDaemon -> runDaemon
//	(daemon_start.go)
//
// Calls:
//   - Service.Start (manifest.go)
//   - Service.Run (manifest.go)
//   - stopServices (service.go)
//
// What it does:
//  1. Rejects an empty service list or more than
//     one blocking service.
//  2. Starts non-blocking services in order; on
//     failure, stops started ones in reverse.
//  3. Runs the single blocking service.
//  4. Stops background services in reverse order
//     and logs the shutdown reason.
func runService(
	ctx context.Context,
	app *App,
) error {
	if len(app.services) == 0 {
		app.logger.ErrorContext(
			ctx,
			"daemon: manifest declares no services",
			"err",
			errManifestRequired,
		)

		return fmt.Errorf("%w: services slice is empty", errManifestRequired)
	}

	ctx, cancelService := context.WithCancelCause(ctx)
	defer cancelService(nil)
	app.cancelService = cancelService

	names := make([]string, 0, len(app.services))
	var blocking Service

	for _, svc := range app.services {
		names = append(names, svc.Name())
		if svc.Blocks() {
			if blocking != nil {
				app.logger.ErrorContext(
					ctx,
					"daemon: manifest declares multiple blocking services",
					"first",
					blocking.Name(),
					"second",
					svc.Name(),
					"err",
					errMultipleBlockingServices,
				)

				return fmt.Errorf(
					"%w: %s and %s",
					errMultipleBlockingServices,
					blocking.Name(),
					svc.Name(),
				)
			}

			blocking = svc
		}
	}

	app.logger.InfoContext(ctx, "daemon: starting services", "services", names)

	started := make([]Service, 0, len(app.services))
	for _, svc := range app.services {
		if svc.Blocks() {
			continue
		}

		if err := svc.Start(ctx, app); err != nil {
			cancelService(err)
			stopServices(ctx, app, started)

			return fmt.Errorf("start service %s: %w", svc.Name(), err)
		}

		started = append(started, svc)
	}

	var runErr error
	if blocking != nil {
		runErr = blocking.Run(ctx, app)
	}

	cancelService(runErr)
	stopServices(ctx, app, started)

	if runErr != nil {
		app.logger.WarnContext(ctx, "daemon: controller run failed", "err", runErr)

		return fmt.Errorf("daemon controller: %w", runErr)
	}

	if app.apiErr != nil {
		return fmt.Errorf("daemon api: %w", app.apiErr)
	}

	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return fmt.Errorf("daemon: %w", cause)
	}

	logShutdownReason(ctx, app.logger)

	return nil
}

// stopServices stops started background services
// in reverse startup order.
func stopServices(ctx context.Context, app *App, started []Service) {
	for _, svc := range slices.Backward(started) {
		svc.Stop(ctx, app)
	}
}

// notifyDaemonReady sends READY=1 to systemd for
// the wan role and cancels service ctx on error.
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
		if apiDone != nil {
			if apiErr := <-apiDone; apiErr != nil {
				logger.WarnContext(
					ctx,
					"daemon: API server exited after notify error",
					"err",
					apiErr,
				)
			}
		}

		return fmt.Errorf("notify systemd readiness: %w", err)
	}

	return nil
}

// startAPIServer runs api.Serve in a goroutine
// and cancels cancelService on panic or error.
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

// atomicBGPPeerReader reads BGP peer states for
// RESTCONF once the speaker starts.
func atomicBGPPeerReader(
	logger *slog.Logger,
	speakerPtr *atomic.Pointer[ibgp.Speaker],
) restconf.BGPPeerReader {
	return func(ctx context.Context) ([]wanstate.BGPPeer, error) {
		speaker := speakerPtr.Load()
		if speaker == nil {
			return nil, nil
		}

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

// buildDaemonAPIServer builds api.Server wired to
// the active dataplane, state store, controller,
// and optional BGP speaker.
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

// startOptionalBGP starts GoBGP via
// api.NewBGPSpeaker when enabled in cfg.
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

// newBGPStopFunc returns a shutdown hook that
// withdraws defaults unless graceful restart is
// enabled, then stops GoBGP.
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

// subscribeDaemonReload listens for SIGHUP on a
// buffered channel and returns a stop function.
func subscribeDaemonReload() (<-chan os.Signal, func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)

	return signals, func() { signal.Stop(signals) }
}

// logShutdownReason logs why ctx was canceled
// when the daemon exits.
func logShutdownReason(ctx context.Context, log *slog.Logger) {
	if err := ctx.Err(); err != nil {
		log.InfoContext(ctx, "daemon: shutdown", "reason", err.Error())
	}
}
