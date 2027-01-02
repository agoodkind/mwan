package runtime

// HealthService runs WAN health probing and recurring observations as a
// first-class top-level daemon service outside Controller.Run. Verdicts are
// written to wanstate.Store and transitions wake Controller reconciliation
// asynchronously without blocking kernel link or address events.
//
// Example:
//
//	Input:  unresponsive upstream target on enwan0 during daemon startup
//	Output: Controller processes link events immediately while HealthService
//	        probes in the background and requests reconciliation on transition

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/health"
	"goodkind.io/mwan/core/observation"
	netlinkbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	probebackend "goodkind.io/mwan/daemon/internal/backends/probe"
)

// HealthRunner manages the standalone WAN health probing service.
type HealthRunner struct {
	mod  atomic.Pointer[health.Module]
	stop context.CancelFunc
}

// HealthService returns the standalone WAN health probing service.
//
// Callstack: start > daemon > [health] > probes
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - health.New, Module.InitWithDependencies (in health)
//   - Module.TriggerStartupProbe (in health)
//   - Module.Reconfigure, Module.Wait (in health)
//
// What it does:
//  1. On Start, initializes the health prober,
//     writes initial state to LiveState, and
//     triggers an async startup probe cycle.
//  2. On SIGHUP Reload, reconfigures WAN probe
//     policies in place without blocking the
//     controller loop.
//  3. On Stop, cancels probes and waits for all
//     probe and observation workers to exit.
//
// Example:
//
//	HealthService probes WAN targets in its own
//	loop, commits verdicts to wanstate.Store, and
//	requests controller reconciliation on change.
func HealthService() *HealthRunner {
	return &HealthRunner{mod: atomic.Pointer[health.Module]{}, stop: nil}
}

// Name returns the health service identifier.
//
// Startup logs and reload error messages use this value to identify the
// standalone WAN health probing service.
//
// Example:
//
//	Calling Name on HealthRunner returns "health" for startup logs.
func (*HealthRunner) Name() string {
	return serviceNameHealth
}

// StartupProbePending reports whether an initial health probe is running.
//
// Callers inspect this state to tell whether the first WAN probe cycle
// finished after startup.
//
// Example:
//
//	Before Start initializes the module, StartupProbePending returns false.
func (s *HealthRunner) StartupProbePending() bool {
	if mod := s.mod.Load(); mod != nil {
		return mod.StartupProbePending()
	}

	return false
}

// Start initializes the health module and triggers the startup probe.
//
// Start reads health.Config from app.daemonConfig.ModuleConfigs and skips
// activation when the module is absent.
//
// Example:
//
//	On daemon startup, Start launches background probing against WANs.
func (s *HealthRunner) Start(ctx context.Context, app *App) error {
	rawCfg, found := app.daemonConfig.ModuleConfigs["health"]
	if !found {
		return nil
	}

	healthCfg, ok := rawCfg.(health.Config)
	if !ok {
		return nil
	}

	return s.startModule(ctx, app, healthCfg)
}

// ValidateReload checks reloaded health settings before ApplyReload runs.
//
// ValidateReload delegates to Module.ValidateReload when the module is
// running so restart-only changes abort the entire SIGHUP reload.
//
// Example:
//
//	Changing health observations on SIGHUP returns an error and rolls back.
func (s *HealthRunner) ValidateReload(
	ctx context.Context,
	app *App,
	update ReloadUpdate,
) error {
	rawCfg, found := update.Settings["health"]
	if !found {
		return nil
	}

	healthCfg, ok := rawCfg.(health.Config)
	if !ok {
		err := fmt.Errorf("%w: health received %T", controller.ErrReloadSettings, rawCfg)
		if app != nil && app.logger != nil {
			app.logger.ErrorContext(
				ctx,
				"health: invalid reload settings type",
				"type",
				fmt.Sprintf("%T", rawCfg),
				"err",
				err,
			)
		}

		return err
	}

	if mod := s.mod.Load(); mod != nil {
		return validateRunningHealthReload(ctx, app, mod, healthCfg)
	}

	if _, err := health.New(healthCfg); err != nil {
		if app != nil && app.logger != nil {
			app.logger.ErrorContext(ctx, "health: invalid service config", "err", err)
		}

		return fmt.Errorf("validate health service config: %w", err)
	}

	return nil
}

func validateRunningHealthReload(
	ctx context.Context,
	app *App,
	mod *health.Module,
	healthCfg health.Config,
) error {
	err := mod.ValidateReload(ctx, healthCfg)
	if err == nil {
		return nil
	}

	if app != nil && app.logger != nil {
		app.logger.ErrorContext(ctx, "health: reload validation failed", "err", err)
	}

	if errors.Is(err, health.ErrReloadSettings) {
		return fmt.Errorf("%w: %w", controller.ErrReloadSettings, err)
	}

	return fmt.Errorf("validate health reload: %w", err)
}

// ApplyReload applies validated health settings to the running service.
//
// If Start initialized the module, ApplyReload reconfigures probes in
// place; otherwise it starts the module with the new configuration.
//
// Example:
//
//	After ValidateReload passes on SIGHUP, ApplyReload updates probes.
func (s *HealthRunner) ApplyReload(ctx context.Context, app *App, update ReloadUpdate) {
	rawCfg, found := update.Settings["health"]
	if !found {
		return
	}

	healthCfg, ok := rawCfg.(health.Config)
	if !ok {
		return
	}

	if mod := s.mod.Load(); mod != nil {
		if err := mod.Reconfigure(ctx, healthCfg); err != nil {
			app.logger.WarnContext(ctx, "health: reload failed", "err", err)

			return
		}

		mod.TriggerProbeIfPending()

		return
	}

	if err := s.startModule(ctx, app, healthCfg); err != nil {
		app.logger.WarnContext(ctx, "health: start on reload failed", "err", err)
	}
}

// Stop cancels active health probes and waits for workers to exit.
//
// Stop clears the atomic module pointer before waiting so concurrent
// callers observe the shutdown state.
//
// Example:
//
//	On daemon exit, Stop drains background health probe goroutines.
func (s *HealthRunner) Stop(_ context.Context, _ *App) {
	if s.stop != nil {
		s.stop()
		s.stop = nil
	}

	if mod := s.mod.Swap(nil); mod != nil {
		mod.Wait()
	}
}

func (s *HealthRunner) startModule(
	ctx context.Context,
	app *App,
	healthCfg health.Config,
) error {
	mod, err := health.New(healthCfg)
	if err != nil {
		app.logger.WarnContext(ctx, "health: construct service failed", "err", err)

		return fmt.Errorf("construct health service: %w", err)
	}

	healthCtx, cancelHealth := context.WithCancel(ctx)

	var onTransition func(string)
	if app.ctrl != nil {
		onTransition = app.ctrl.RequestReconcile
	}

	deps := health.Dependencies{
		Connections:  app.daemonConfig.Connections,
		Log:          app.logger,
		Alerts:       app.daemonConfig.Notifier,
		LiveState:    app.daemonConfig.LiveState,
		OnTransition: onTransition,
		Prober:       probebackend.NewHealthClient(),
		LinkState:    netlinkbackend.NewLinkReader(),
		Clock:        nil,
		ObservationBackend: probebackend.NewObservationBackend(
			func(
				ctx context.Context,
				log *slog.Logger,
				family string,
				dest string,
				source string,
				mark uint32,
			) (observation.RouteResult, bool, error) {
				result, found, err := netlinkbackend.RouteLookup(
					ctx,
					log,
					family,
					dest,
					source,
					mark,
				)
				if err != nil {
					log.WarnContext(ctx, "health: route lookup failed", "dest", dest, "err", err)

					return observation.RouteResult{}, false, fmt.Errorf(
						"route lookup %s: %w",
						dest,
						err,
					)
				}

				return observation.RouteResult{
					OIF:     result.OIF,
					Gateway: result.Gateway,
				}, found, nil
			},
		),
	}

	if err := mod.InitWithDependencies(healthCtx, deps); err != nil {
		cancelHealth()
		if errors.Is(err, health.ErrModuleDisabled) {
			return nil
		}

		app.logger.WarnContext(ctx, "health: start service failed", "err", err)

		return fmt.Errorf("start health service: %w", err)
	}

	s.mod.Store(mod)
	s.stop = cancelHealth
	mod.TriggerStartupProbe()

	return nil
}
