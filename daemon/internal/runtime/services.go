package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"

	systemddaemon "github.com/coreos/go-systemd/v22/daemon"

	coreapi "goodkind.io/mwan/core/api"
	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/networkjson"
	"goodkind.io/mwan/core/restconf"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/core/watch"
	grpcbackend "goodkind.io/mwan/daemon/internal/backends/grpc"
	netlinkbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/internal/backends/sysrepo"
	systemdbackend "goodkind.io/mwan/daemon/internal/backends/systemd"
	"goodkind.io/mwan/daemon/internal/sysinfo"
	"goodkind.io/mwan/daemon/networkload"
)

var (
	errManifestRequired         = errors.New("daemon manifest is required")
	errDataplaneMissing         = errors.New("daemon manifest does not register dataplane")
	errMultipleBlockingServices = errors.New("daemon manifest declares multiple blocking services")
)

// DataplaneFactory builds a dataplane backend
// using the loaded network store.
//
// Called by selectDataplane (services.go) after
// picking "kernel" or "ovs" from network.json.
type DataplaneFactory func(store *networkload.Store) dataplane.Dataplane

// ReloadUpdate carries the newly applied daemon configuration, module
// settings, and document rejections distributed to services on SIGHUP.
type ReloadUpdate struct {
	Applied  *config.Config
	Settings controller.ModuleConfigSet
	Rejected []networkjson.Rejection
}

// Service defines the uniform Start, ValidateReload, ApplyReload, and Stop
// lifecycle implemented by every top-level daemon subsystem.
//
// Orchestrated by runService (services.go) on shared App state. During SIGHUP
// reload, ValidateReload runs for every service before any ApplyReload or
// controller reconfiguration so a rejected change keeps the previous network
// document active. Each concrete service owns its own runtime handles and
// state instead of storing them on App.
type Service interface {
	Name() string
	Start(ctx context.Context, app *App) error
	ValidateReload(ctx context.Context, app *App, update ReloadUpdate) error
	ApplyReload(ctx context.Context, app *App, update ReloadUpdate)
	Stop(ctx context.Context, app *App)
}

// BlockingService is an optional Service extension implemented by the single
// top-level service that runs the main blocking daemon loop after background
// services start.
type BlockingService interface {
	Run(ctx context.Context, app *App) error
}

// ServiceErrorReporter is an optional Service extension implemented by a
// background service that surfaces an asynchronous exit error after Stop.
type ServiceErrorReporter interface {
	Err() error
}

type bgpSpeakerProvider interface {
	Speaker() *bgpSpeakerHandle
}

type cardMetricsProvider interface {
	CardMetricsConfigured() bool
}

type forwardingStatusSink interface {
	UpdateForwardingStatus(ctx context.Context, status forwarding.FamilyStatus)
}

type startupPendingReporter interface {
	StartupProbePending() bool
}

// App stores shared daemon configuration and coordination hooks passed to
// top-level services during startup, reload, and shutdown.
//
// Created by runDaemon (start.go) and passed to runService
// (services.go). Individual services own their own runtime instances.
type App struct {
	cfg           *config.Config
	store         *networkload.Store
	networkPath   string
	role          string
	backend       dataplane.Dataplane
	logger        *slog.Logger
	ctrl          *controller.Controller
	daemonConfig  controller.Config
	rejections    []networkjson.Rejection
	signals       <-chan os.Signal
	reload        func(context.Context, checkReload, publishReload) error
	sdNotify      func(unsetEnvironment bool, state string) (bool, error)
	services      []Service
	cancelService context.CancelCauseFunc
}

func (app *App) notifySystemd(state string) (bool, error) {
	notifyFn := systemddaemon.SdNotify
	if app != nil && app.sdNotify != nil {
		notifyFn = app.sdNotify
	}

	return notifyFn(false, state)
}

func (app *App) bgpSpeaker() *bgpSpeakerHandle {
	for _, svc := range app.services {
		if provider, ok := svc.(bgpSpeakerProvider); ok {
			if speaker := provider.Speaker(); speaker != nil {
				return speaker
			}
		}
	}

	return nil
}

func (app *App) cardMetricsConfiguredFunc() func() bool {
	for _, svc := range app.services {
		if provider, ok := svc.(cardMetricsProvider); ok {
			return provider.CardMetricsConfigured
		}
	}

	return nil
}

func (app *App) loadedNetworkHashFunc() func() string {
	if app.store == nil {
		return nil
	}

	return app.store.CurrentHash
}

func (app *App) updateForwardingStatus(ctx context.Context, status forwarding.FamilyStatus) {
	for _, svc := range app.services {
		if sink, ok := svc.(forwardingStatusSink); ok {
			sink.UpdateForwardingStatus(ctx, status)
		}
	}
}

func (app *App) healthStartupPending() bool {
	for _, svc := range app.services {
		if reporter, ok := svc.(startupPendingReporter); ok && reporter.StartupProbePending() {
			return true
		}
	}

	return false
}

// Manifest declares the dataplane factories and
// ordered top-level services from package main.
//
// Example:
//
//	A manifest maps "kernel" and "ovs" factories
//	and lists watch, health, restconf, bgp,
//	card-metrics, api, and controller in startup
//	order.
type Manifest struct {
	Dataplanes map[string]DataplaneFactory
	Services   []Service
}

type dataplaneChoice struct {
	backend dataplane.Dataplane
}

// selectDataplane picks "ovs" or "kernel" from
// network.json and builds the matching backend.
//
// Callstack: start > daemon > [dataplane] > loop
//
// Called by:
//
//	runDaemon -> loadStartupState
//	(start.go)
//	Controller.reloadDocument ->
//	newDocumentReloader (reload.go)
//
// Calls:
//   - dataplanes["ovs"] -> ovs.New (ovs.go)
//   - dataplanes["kernel"] -> kernel.New
//     (kernel.go)
//
// What it does:
//  1. Picks "ovs" when loaded has an ovs section
//     and store is non-nil; else picks "kernel".
//  2. Looks up and invokes the matching factory.
//  3. Returns errDataplaneMissing if the factory
//     is missing or returns nil.
func selectDataplane(
	ctx context.Context,
	logger *slog.Logger,
	loaded *networkjson.Config,
	store *networkload.Store,
	dataplanes map[string]DataplaneFactory,
) (dataplaneChoice, error) {
	name := dataplane.NameKernel
	if loaded != nil && loaded.OVS != nil && store != nil {
		name = dataplane.NameOVS
	}

	factory, ok := dataplanes[name]
	if !ok || factory == nil {
		logger.ErrorContext(
			ctx,
			"daemon: dataplane factory missing",
			"dataplane",
			name,
			"err",
			errDataplaneMissing,
		)

		return dataplaneChoice{backend: nil}, fmt.Errorf("%w: %s", errDataplaneMissing, name)
	}

	backend := factory(store)
	if backend == nil {
		logger.ErrorContext(
			ctx,
			"daemon: dataplane factory returned nil",
			"dataplane",
			name,
			"err",
			errDataplaneMissing,
		)

		return dataplaneChoice{backend: nil}, fmt.Errorf("%w: %s", errDataplaneMissing, name)
	}

	return dataplaneChoice{backend: backend}, nil
}

const (
	serviceNameWatch       = "watch"
	serviceNameHealth      = "health"
	serviceNameRestconf    = "restconf"
	serviceNameBGP         = "bgp"
	serviceNameCardMetrics = "card-metrics"
	serviceNameAPI         = "api"
	serviceNameController  = "controller"
)

var (
	errAPIServerPanicked = errors.New("gRPC API server panicked")
	errBGPRestart        = errors.New(
		"a BGP configuration change requires a restart of mwan-daemon",
	)
)

// WatchRunner manages the kernel link and address watcher service.
type WatchRunner struct {
	watcher *watch.Service
}

// WatchService returns the kernel link and
// address watcher service.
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
func WatchService() *WatchRunner {
	return &WatchRunner{watcher: nil}
}

// Name returns the watch service identifier.
//
// Startup logs and reload errors use this string to identify the kernel
// link and address watcher service.
//
// Example:
//
//	Calling Name on WatchRunner returns "watch" for startup logs.
func (*WatchRunner) Name() string { return serviceNameWatch }

// Start launches the kernel link and address watcher.
//
// Start creates the watcher using the active logger and live state store,
// then monitors the configured connections.
//
// Example:
//
//	On daemon startup, Start begins observing link and address events.
func (s *WatchRunner) Start(ctx context.Context, app *App) error {
	s.watcher = watch.New(app.logger, app.daemonConfig.LiveState, netlinkbackend.NewWatchSource())
	s.watcher.Start(ctx, app.daemonConfig.Connections, app.cancelService)

	return nil
}

// ValidateReload accepts configuration reloads for the watcher.
//
// The watcher replaces monitored connections in place without requiring
// a daemon restart.
//
// Example:
//
//	Calling ValidateReload returns nil so reload proceeds to ApplyReload.
func (*WatchRunner) ValidateReload(context.Context, *App, ReloadUpdate) error {
	return nil
}

// ApplyReload updates the watched connections.
//
// If Start initialized the watcher, ApplyReload swaps in the reloaded
// daemon connection list.
//
// Example:
//
//	After SIGHUP reloads network.json, ApplyReload updates watched links.
func (s *WatchRunner) ApplyReload(ctx context.Context, _ *App, update ReloadUpdate) {
	if s.watcher != nil {
		s.watcher.Replace(ctx, update.Applied.Daemon.Connections)
	}
}

// Stop shuts down the kernel watcher.
//
// If Start initialized the watcher, Stop terminates its event loop.
//
// Example:
//
//	On daemon shutdown, Stop closes the netlink watcher loop.
func (s *WatchRunner) Stop(_ context.Context, _ *App) {
	if s.watcher != nil {
		s.watcher.Stop()
	}
}

type restconfReloadRequest struct {
	cfg        *config.Config
	settings   controller.ModuleConfigSet
	rejections []networkjson.Rejection
}

// RestconfRunner manages the RESTCONF operational state publisher service.
type RestconfRunner struct {
	publisher     *restconf.Service
	reloadMu      sync.Mutex
	reloadCancel  context.CancelFunc
	reloadWake    chan struct{}
	reloadDone    chan struct{}
	reloadStopped bool
	pendingReload *restconfReloadRequest
}

// RestconfService returns the RESTCONF
// operational state publisher service.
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
//   - appBGPPeerReader (services.go)
//
// What it does:
//  1. On Start, publishes live WAN and BGP state.
//  2. On SIGHUP Reload, republishes with updated
//     settings.
//  3. On Stop, shuts down publication.
func RestconfService() *RestconfRunner {
	return &RestconfRunner{
		publisher:     nil,
		reloadMu:      sync.Mutex{},
		reloadCancel:  nil,
		reloadWake:    nil,
		reloadDone:    nil,
		reloadStopped: false,
		pendingReload: nil,
	}
}

// Name returns the restconf service identifier.
//
// Startup logging and reload error messages use this value to identify
// the RESTCONF operational state publisher in the daemon service slice.
//
// Example:
//
//	Calling Name on RestconfRunner returns "restconf" for startup logs.
func (*RestconfRunner) Name() string { return serviceNameRestconf }

// Start publishes live WAN and BGP state via RESTCONF.
//
// Start initializes the RESTCONF publisher using the active logger, live
// state store, and BGP peer reader, then begins publishing module configs.
//
// Example:
//
//	When mwan-daemon starts, Start launches RESTCONF publication using
//	app.daemonConfig.LiveState and records any startup rejections.
func (s *RestconfRunner) Start(ctx context.Context, app *App) error {
	s.publisher = restconf.New(
		app.logger,
		app.daemonConfig.LiveState,
		appBGPPeerReader(app),
		func(log *slog.Logger) (restconf.DatastorePublisher, error) {
			return sysrepo.OpenDatastore(log)
		},
	)
	// Forwarding reads LiveState if RESTCONF is unavailable.
	s.publisher.Start(ctx, app.cfg, app.daemonConfig.ModuleConfigs, app.rejections)

	s.reloadMu.Lock()
	s.reloadStopped = false
	s.startReloadCoordinatorLocked(ctx)
	s.reloadMu.Unlock()

	return nil
}

// ValidateReload accepts configuration reloads for RESTCONF.
//
// RESTCONF republishes operational state from the reloaded document and
// does not have restart-only settings.
//
// Example:
//
//	Calling ValidateReload returns nil so reload proceeds to ApplyReload.
func (*RestconfRunner) ValidateReload(context.Context, *App, ReloadUpdate) error {
	return nil
}

// ApplyReload queues a RESTCONF republication using the reloaded configuration.
//
// If Start initialized the publisher, ApplyReload stores the latest reload
// payload and wakes the background reload coordinator without blocking
// Controller.runLoop on sysrepo shutdown.
//
// Example:
//
//	After SIGHUP reloads network.json, ApplyReload queues RESTCONF republication.
func (s *RestconfRunner) ApplyReload(ctx context.Context, _ *App, update ReloadUpdate) {
	if s.publisher == nil {
		return
	}

	s.reloadMu.Lock()
	if s.reloadStopped {
		s.reloadMu.Unlock()

		return
	}

	if s.reloadWake == nil {
		s.startReloadCoordinatorLocked(ctx)
	}

	s.pendingReload = &restconfReloadRequest{
		cfg:        update.Applied,
		settings:   update.Settings,
		rejections: update.Rejected,
	}
	select {
	case s.reloadWake <- struct{}{}:
	default:
	}

	s.reloadMu.Unlock()
}

// Stop shuts down RESTCONF publication and waits for any pending reload.
//
// Stop cancels and drains the background reload coordinator before closing
// the active RESTCONF surface.
//
// Example:
//
//	On daemon exit, Stop terminates active RESTCONF publishing.
func (s *RestconfRunner) Stop(_ context.Context, _ *App) {
	s.reloadMu.Lock()
	s.reloadStopped = true
	cancel := s.reloadCancel
	done := s.reloadDone
	s.reloadCancel = nil
	s.reloadWake = nil
	s.reloadDone = nil
	s.pendingReload = nil
	s.reloadMu.Unlock()

	if cancel != nil {
		cancel()
	}

	if done != nil {
		<-done
	}

	if s.publisher != nil {
		s.publisher.Stop()
	}
}

func (s *RestconfRunner) startReloadCoordinatorLocked(parent context.Context) {
	if s.reloadCancel != nil {
		return
	}

	reloadCtx, cancel := context.WithCancel(parent)
	wake := make(chan struct{}, 1)
	done := make(chan struct{})
	s.reloadCancel = cancel
	s.reloadWake = wake
	s.reloadDone = done

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(
					reloadCtx,
					"daemon: restconf reload coordinator panicked",
					"err",
					recovered,
				)
			}
		}()

		s.runReloadLoop(reloadCtx, wake)
	}()
}

func (s *RestconfRunner) runReloadLoop(ctx context.Context, wake <-chan struct{}) {
	for {
		req := s.takePendingReload()
		if req == nil {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				continue
			}
		}

		if ctx.Err() != nil {
			return
		}

		s.publisher.Start(ctx, req.cfg, req.settings, req.rejections)
	}
}

func (s *RestconfRunner) takePendingReload() *restconfReloadRequest {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	req := s.pendingReload
	s.pendingReload = nil

	return req
}

// BGPRunner manages the optional embedded GoBGP speaker service.
type BGPRunner struct {
	speaker   atomic.Pointer[bgpSpeakerHandle]
	stop      func()
	active    config.BGPSection
	hasActive bool
}

// BGPService returns the optional embedded GoBGP
// speaker service.
//
// Callstack: start > daemon > [bgp] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - startOptionalBGP (services.go)
//   - newBGPStopFunc closure (services.go)
//
// What it does:
//  1. On Start, launches GoBGP if enabled in
//     config.
//  2. On ValidateReload, rejects any change to
//     the BGP configuration because BGP requires
//     a daemon restart.
//  3. On Stop, withdraws default routes unless
//     graceful restart is enabled, then stops
//     the speaker.
func BGPService() *BGPRunner {
	return &BGPRunner{
		speaker: atomic.Pointer[bgpSpeakerHandle]{},
		stop:    nil,
		active: config.BGPSection{
			Enabled:           false,
			ASN:               0,
			RouterID:          "",
			NextHopV6:         "",
			KeepaliveSeconds:  0,
			HoldSeconds:       0,
			ListenPort:        0,
			Neighbors:         nil,
			NeighborsV6:       nil,
			DynamicNeighbors:  nil,
			DynamicBFD:        nil,
			LearnedRouteIface: "",
			Announce: config.BGPAnnounce{
				IPv4: nil,
				IPv6: nil,
			},
			GracefulRestart: config.BGPGracefulRestart{
				Enabled:             false,
				RestartTime:         0,
				NotificationEnabled: false,
			},
		},
		hasActive: false,
	}
}

// Name returns the bgp service identifier.
//
// Startup logs and reload errors use this string to identify the
// embedded GoBGP speaker service.
//
// Example:
//
//	Calling Name on BGPRunner returns "bgp" for startup logs.
func (*BGPRunner) Name() string { return serviceNameBGP }

// Speaker returns the active embedded GoBGP speaker.
//
// Other services read this pointer atomically to query BGP peer state.
//
// Example:
//
//	When BGP is disabled, Speaker returns nil and RESTCONF skips peers.
func (s *BGPRunner) Speaker() *bgpSpeakerHandle { return s.speaker.Load() }

// Start launches the embedded GoBGP speaker when enabled.
//
// Start records the initial BGP configuration so ValidateReload can
// detect restart-only changes during SIGHUP reloads.
//
// Example:
//
//	When config.BGP.Enabled is true, Start boots GoBGP and stores stop.
func (s *BGPRunner) Start(ctx context.Context, app *App) error {
	preserved := preservedForwardingForBGP(ctx, app)
	bgpSpeaker, stopBGP, err := startOptionalBGP(ctx, app.cfg, preserved, app.logger)
	if err != nil {
		return err
	}

	if bgpSpeaker != nil && app != nil && app.daemonConfig.Notifier != nil {
		bgpSpeaker.SetAlerts(app.daemonConfig.Notifier)
	}

	if bgpSpeaker != nil && app != nil && app.daemonConfig.LiveState != nil {
		if app.ctrl != nil {
			ctrl := app.ctrl
			app.daemonConfig.LiveState.SetLearnedRoutesListener(func() {
				ctrl.RequestReconcile("bgp learned routes changed")
			})
		}

		bgpSpeaker.SetRouteSink(app.daemonConfig.LiveState)
	}

	if app != nil && app.cfg != nil {
		s.active = app.cfg.BGP
		s.hasActive = true
	}

	s.speaker.Store(bgpSpeaker)
	s.stop = stopBGP

	return nil
}

// ValidateReload checks reloaded BGP settings for restart-only changes
// and invalid dynamic neighbor prefixes.
//
// Global settings that GoBGP cannot change without restarting (Enabled,
// ASN, RouterID, ListenPort, NextHopV6, LearnedRouteIface, and Announce)
// return errBGPRestart. Runtime changes to static neighbors, dynamic
// neighbors, timers, and graceful restart settings pass validation.
//
// Example:
//
//	Changing BGP.ASN on SIGHUP returns errBGPRestart and aborts reload;
//	adding a neighbor passes validation for ApplyReload.
func (s *BGPRunner) ValidateReload(_ context.Context, app *App, update ReloadUpdate) error {
	if update.Applied == nil {
		return nil
	}

	current := s.active
	if !s.hasActive {
		if app == nil || app.cfg == nil {
			return nil
		}

		current = app.cfg.BGP
	}

	next := update.Applied.BGP
	if !bgpReloadSupported(current, next) {
		return errBGPRestart
	}

	if next.Enabled {
		var logger *slog.Logger
		if app != nil {
			logger = app.logger
		}

		noPreserved := forwarding.State{IPv4: false, IPv6: false}
		if _, err := BGPConfigFromConfig(update.Applied, noPreserved, logger); err != nil {
			slog.Warn("daemon: invalid BGP reload configuration", "err", err)

			return fmt.Errorf("validate BGP reload: %w", err)
		}
	}

	return nil
}

// ApplyReload applies validated neighbor, timer, and graceful-restart
// changes to the running GoBGP speaker without restarting mwan-daemon.
//
// Example:
//
//	After SIGHUP adds neighbor 10.0.0.3, ApplyReload calls Speaker.Reload
//	to add the peer live and updates the active BGP config snapshot.
func (s *BGPRunner) ApplyReload(ctx context.Context, app *App, update ReloadUpdate) {
	if update.Applied == nil {
		return
	}

	var logger *slog.Logger
	if app != nil {
		logger = app.logger
	}

	if !s.reloadSpeaker(ctx, logger, update.Applied) {
		return
	}

	s.active = update.Applied.BGP
	s.hasActive = true
}

// Stop shuts down the embedded GoBGP speaker.
//
// Stop runs the shutdown hook created by Start and clears the atomic
// speaker pointer.
//
// Example:
//
//	On daemon shutdown, Stop withdraws defaults unless GR is enabled.
func (s *BGPRunner) Stop(_ context.Context, _ *App) {
	if s.stop != nil {
		s.stop()
		s.stop = nil
	}

	s.speaker.Store(nil)
}

func (s *BGPRunner) reloadSpeaker(
	ctx context.Context,
	logger *slog.Logger,
	applied *config.Config,
) bool {
	speaker := s.speaker.Load()
	if speaker == nil || !applied.BGP.Enabled {
		return true
	}

	noPreserved := forwarding.State{IPv4: false, IPv6: false}
	nextCfg, err := BGPConfigFromConfig(applied, noPreserved, logger)
	if err != nil {
		if logger != nil {
			logger.ErrorContext(ctx, "daemon: build reloaded BGP config failed", "err", err)
		}

		return false
	}

	if err := speaker.Reload(ctx, nextCfg); err != nil {
		if logger != nil {
			logger.ErrorContext(ctx, "daemon: reload BGP speaker failed", "err", err)
		}

		return false
	}

	s.stop = newBGPStopFunc(ctx, applied, speaker, logger)

	return true
}

func bgpReloadSupported(current, next config.BGPSection) bool {
	if current.Enabled != next.Enabled {
		return false
	}

	if !current.Enabled {
		return true
	}

	return current.ASN == next.ASN &&
		current.RouterID == next.RouterID &&
		current.ListenPort == next.ListenPort &&
		current.NextHopV6 == next.NextHopV6 &&
		current.LearnedRouteIface == next.LearnedRouteIface &&
		slices.Equal(current.Announce.IPv4, next.Announce.IPv4) &&
		slices.Equal(current.Announce.IPv6, next.Announce.IPv6)
}

// CardMetricsRunner manages the native OVS card metrics polling service.
type CardMetricsRunner struct {
	mu         sync.RWMutex
	metricsCfg config.MetricsSection
	runner     *cardMetricsRunner
}

// CardMetricsService returns the native OVS card
// metrics polling service.
//
// Callstack: start > daemon > [card-metrics]
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - newCardMetricsRunner (in setup.go)
//   - currentOVSConfig (in setup.go)
//   - runner.Start, runner.Stop (in setup.go)
//
// What it does:
//  1. On Start, builds the runner using live
//     state, alerts, and optional BGP, then starts
//     polling when OVS metrics are configured.
//  2. On SIGHUP Reload, restarts polling with the
//     latest OVS config.
//  3. On Stop, stops the polling goroutine.
func CardMetricsService() *CardMetricsRunner {
	var svc CardMetricsRunner

	return &svc
}

// Name returns the card-metrics service identifier.
//
// Startup logs and reload errors use this string to identify the OVS
// card metrics polling service.
//
// Example:
//
//	Calling Name on CardMetricsRunner returns "card-metrics" for logs.
func (*CardMetricsRunner) Name() string { return serviceNameCardMetrics }

// CardMetricsConfigured reports whether OVS metrics polling is active.
//
// The gRPC API server queries this callback to expose metrics status.
//
// Example:
//
//	Before Start runs, CardMetricsConfigured returns false.
func (s *CardMetricsRunner) CardMetricsConfigured() bool {
	return s.runner != nil && s.runner.Configured()
}

// Start builds and starts the OVS card metrics polling runner.
//
// Start reads the current OVS configuration from app.store and launches
// polling when metrics are configured.
//
// Example:
//
//	On startup with OVS metrics enabled, Start begins polling.
func (s *CardMetricsRunner) Start(ctx context.Context, app *App) error {
	var metricsCfg config.MetricsSection
	if app != nil && app.cfg != nil {
		metricsCfg = app.cfg.Metrics
	}

	s.mu.Lock()
	s.metricsCfg = metricsCfg
	s.mu.Unlock()

	currentMetrics := func() config.MetricsSection {
		s.mu.RLock()
		defer s.mu.RUnlock()

		return s.metricsCfg
	}

	s.runner = newCardMetricsRunner(
		app.logger,
		app.daemonConfig.LiveState,
		app.daemonConfig.Notifier,
		app.bgpSpeaker(),
		currentOVSConfig(app.store),
		currentMetrics,
	)
	s.runner.Start(ctx)

	return nil
}

// ValidateReload accepts configuration reloads for card metrics.
//
// Card metrics polling can restart in place without restarting the
// daemon.
//
// Example:
//
//	Calling ValidateReload returns nil so reload proceeds to ApplyReload.
func (*CardMetricsRunner) ValidateReload(context.Context, *App, ReloadUpdate) error {
	return nil
}

// ApplyReload queues a card metrics polling restart with the reloaded config.
//
// If Start initialized the runner, ApplyReload wakes the background reload
// coordinator and returns immediately without blocking Controller.runLoop.
//
// Example:
//
//	After SIGHUP reloads OVS config, ApplyReload queues a polling refresh.
func (s *CardMetricsRunner) ApplyReload(ctx context.Context, _ *App, update ReloadUpdate) {
	if update.Applied != nil {
		s.mu.Lock()
		s.metricsCfg = update.Applied.Metrics
		s.mu.Unlock()
	}

	if s.runner != nil {
		s.runner.RequestReload(ctx)
	}
}

// Stop halts the card metrics polling runner.
//
// If Start initialized the runner, Stop cancels its polling loop.
//
// Example:
//
//	On daemon shutdown, Stop terminates card metrics polling.
func (s *CardMetricsRunner) Stop(ctx context.Context, _ *App) {
	if s.runner != nil {
		s.runner.Stop(ctx)
	}
}

// APIRunner manages the gRPC API server service.
type APIRunner struct {
	server  atomic.Pointer[coreapi.Service]
	done    <-chan error
	err     error
	drained bool
}

// APIService returns the gRPC API server service.
//
// Callstack: start > daemon > [api] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - buildDaemonAPIServer (services.go)
//   - startAPIServer -> api.Serve (api)
//
// What it does:
//  1. On Start, builds the gRPC server wired to
//     the active dataplane, BGP, and card metrics.
//  2. Launches the listener goroutine.
//  3. On Stop, waits for the server goroutine to
//     drain and records any exit error.
func APIService() *APIRunner {
	return &APIRunner{
		server:  atomic.Pointer[coreapi.Service]{},
		done:    nil,
		err:     nil,
		drained: false,
	}
}

// Name returns the api service identifier.
//
// Startup logs and error reporting use this string to identify the gRPC
// API server service.
//
// Example:
//
//	Calling Name on APIRunner returns "api" for startup logs.
func (*APIRunner) Name() string { return serviceNameAPI }

// UpdateForwardingStatus forwards readiness updates to the API server.
//
// Controller callbacks call this method when family readiness changes.
//
// Example:
//
//	When IPv4 becomes ready, UpdateForwardingStatus publishes the state.
func (s *APIRunner) UpdateForwardingStatus(ctx context.Context, status forwarding.FamilyStatus) {
	if server := s.server.Load(); server != nil {
		server.UpdateForwardingStatus(ctx, status)
	}
}

// Err returns the exit error recorded by the gRPC API server.
//
// runService checks Err after Stop drains the server goroutine.
//
// Example:
//
//	When api.Serve exits cleanly, Err returns nil.
func (s *APIRunner) Err() error { return s.err }

// Start builds and starts the gRPC API server goroutine.
//
// Start constructs api.Server with active dependencies and launches
// api.Serve in a supervised goroutine.
//
// Example:
//
//	On daemon startup, Start binds the API listener and stores s.done.
func (s *APIRunner) Start(ctx context.Context, app *App) error {
	server := buildDaemonAPIServer(
		app.logger,
		app.cfg,
		app.networkPath,
		app.role,
		app.backend,
		app.bgpSpeaker(),
		app.daemonConfig,
		app.ctrl,
		app.cardMetricsConfiguredFunc(),
		app.loadedNetworkHashFunc(),
	)
	s.server.Store(server)
	s.done = startAPIServer(ctx, app.cfg.API, server, app.logger, app.cancelService)

	return nil
}

// ValidateReload accepts configuration reloads for the API server.
//
// The API server reads live state dynamically on each request.
//
// Example:
//
//	Calling ValidateReload returns nil during SIGHUP reload.
func (*APIRunner) ValidateReload(context.Context, *App, ReloadUpdate) error {
	return nil
}

// ApplyReload performs no runtime action for the API server.
//
// The API server observes updated state through shared references.
//
// Example:
//
//	During SIGHUP reload, ApplyReload returns immediately.
func (*APIRunner) ApplyReload(context.Context, *App, ReloadUpdate) {}

// Stop waits for the gRPC API server goroutine to exit.
//
// Stop drains s.done once and records the exit error for Err.
//
// Example:
//
//	On daemon exit, Stop blocks until api.Serve returns.
func (s *APIRunner) Stop(_ context.Context, _ *App) {
	if s.done != nil && !s.drained {
		s.err = <-s.done
		s.drained = true
	}
}

// ControllerRunner runs the blocking controller reconciliation loop service.
type ControllerRunner struct{}

// ControllerService returns the blocking
// controller reconciliation loop service.
//
// Callstack: start > daemon > [controller] > loop
//
// Called by:
//
//	runProcess -> daemonManifest (daemon.go)
//
// Calls:
//   - Controller.SetReloadHandler (loop.go)
//   - notifyDaemonReady (services.go)
//   - Controller.Run (loop.go)
//
// What it does:
//  1. Registers the SIGHUP handler so reloads
//     fan out to every declared service.
//  2. Sends READY=1 to systemd for the wan role.
//  3. Blocks in the controller loop until
//     shutdown cancels ctx.
func ControllerService() *ControllerRunner {
	return &ControllerRunner{}
}

// Name returns the controller service identifier.
//
// Startup logs use this string to identify the main controller loop.
//
// Example:
//
//	Calling Name on ControllerRunner returns "controller" for logs.
func (*ControllerRunner) Name() string { return serviceNameController }

// Start performs no setup for the controller service.
//
// Because ControllerRunner implements BlockingService, runService calls
// Run instead of Start.
//
// Example:
//
//	Direct calls to Start return nil without starting loops.
func (*ControllerRunner) Start(context.Context, *App) error { return nil }

// ValidateReload accepts configuration reloads for the controller.
//
// Controller module validation occurs inside reloadDocument before
// services apply updates.
//
// Example:
//
//	Calling ValidateReload returns nil during SIGHUP reload.
func (*ControllerRunner) ValidateReload(context.Context, *App, ReloadUpdate) error {
	return nil
}

// ApplyReload performs no runtime action for the controller service.
//
// Controller.Reconfigure already applied module settings before service
// ApplyReload hooks run.
//
// Example:
//
//	During SIGHUP reload, ApplyReload returns immediately.
func (*ControllerRunner) ApplyReload(context.Context, *App, ReloadUpdate) {}

// Stop performs no teardown for the controller service.
//
// Run exits only after the controller loop finishes shutting down.
//
// Example:
//
//	Direct calls to Stop return immediately without side effects.
func (*ControllerRunner) Stop(context.Context, *App) {}

// Run registers reload handling, notifies systemd, and runs the loop.
//
// Run wires SIGHUP to validateServiceReloads and ApplyReload across all
// services, sends READY=1 for the wan role, and blocks in ctrl.Run.
//
// Example:
//
//	When ctx is canceled, Run exits and returns nil after cleanup.
func (*ControllerRunner) Run(ctx context.Context, app *App) error {
	app.ctrl.SetReloadHandler(
		app.signals,
		func(reloadCtx context.Context) error {
			return runDaemonReload(ctx, reloadCtx, app)
		},
	)

	if err := notifyDaemonReady(ctx, app); err != nil {
		return err
	}

	if err := app.ctrl.Run(ctx); err != nil {
		app.logger.ErrorContext(ctx, "daemon: controller run failed", "err", err)

		return fmt.Errorf("run controller: %w", err)
	}

	return nil
}

func runDaemonReload(serviceCtx, reloadCtx context.Context, app *App) error {
	if app.role == daemonWANRole {
		notifyDaemonReloading(reloadCtx, app)
		defer notifyDaemonReloadDone(reloadCtx, app)
	}

	return app.reload(
		reloadCtx,
		func(checkCtx context.Context, update ReloadUpdate) error {
			return validateServiceReloads(checkCtx, app, update)
		},
		func(
			applied *config.Config,
			settings controller.ModuleConfigSet,
			rejected []networkjson.Rejection,
		) {
			update := ReloadUpdate{
				Applied:  applied,
				Settings: settings,
				Rejected: rejected,
			}

			for _, svc := range app.services {
				svc.ApplyReload(serviceCtx, app, update)
			}
		},
	)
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
//	(start.go)
//
// Calls:
//   - Service.Start (services.go)
//   - BlockingService.Run (services.go)
//   - stopServices (services.go)
//
// What it does:
//  1. Rejects an empty service list or more than
//     one blocking service.
//  2. Starts non-blocking services in order; on
//     failure, stops started ones in reverse.
//  3. Runs the single blocking service.
//  4. Stops background services in reverse order
//     and surfaces any reported exit error.
func runService(ctx context.Context, app *App) error {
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
	var (
		blocking     BlockingService
		blockingName string
	)

	for _, svc := range app.services {
		names = append(names, svc.Name())
		if runner, ok := svc.(BlockingService); ok {
			if blocking != nil {
				app.logger.ErrorContext(
					ctx,
					"daemon: manifest declares multiple blocking services",
					"first",
					blockingName,
					"second",
					svc.Name(),
					"err",
					errMultipleBlockingServices,
				)

				return fmt.Errorf(
					"%w: %s and %s",
					errMultipleBlockingServices,
					blockingName,
					svc.Name(),
				)
			}

			blocking = runner
			blockingName = svc.Name()
		}
	}

	app.logger.InfoContext(ctx, "daemon: starting services", "services", names)

	started := make([]Service, 0, len(app.services))
	for _, svc := range app.services {
		if _, isBlocking := svc.(BlockingService); isBlocking {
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

	for _, svc := range started {
		if reporter, ok := svc.(ServiceErrorReporter); ok {
			if err := reporter.Err(); err != nil {
				return fmt.Errorf("daemon %s: %w", svc.Name(), err)
			}
		}
	}

	if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
		return fmt.Errorf("daemon: %w", cause)
	}

	logShutdownReason(ctx, app.logger)

	return nil
}

// validateServiceReloads runs ValidateReload for
// every service before any reload change applies.
func validateServiceReloads(ctx context.Context, app *App, update ReloadUpdate) error {
	for _, svc := range app.services {
		if err := svc.ValidateReload(ctx, app, update); err != nil {
			app.logger.ErrorContext(
				ctx,
				"daemon: service reload rejected",
				"service",
				svc.Name(),
				"err",
				err,
			)

			return fmt.Errorf("validate service %s reload: %w", svc.Name(), err)
		}
	}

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
// the wan role.
func notifyDaemonReady(ctx context.Context, app *App) error {
	if app.role != daemonWANRole {
		return nil
	}

	if _, err := app.notifySystemd(systemddaemon.SdNotifyReady); err != nil {
		app.logger.ErrorContext(ctx, "daemon: notify systemd readiness failed", "err", err)

		return fmt.Errorf("notify systemd readiness: %w", err)
	}

	return nil
}

// notifyDaemonReloading sends RELOADING=1 with MONOTONIC_USEC to systemd
// before a SIGHUP reload starts.
func notifyDaemonReloading(ctx context.Context, app *App) {
	payload := fmt.Sprintf(
		"%s\nMONOTONIC_USEC=%d",
		systemddaemon.SdNotifyReloading,
		monotonicUsec(),
	)
	if _, err := app.notifySystemd(payload); err != nil && app.logger != nil {
		app.logger.WarnContext(ctx, "daemon: notify systemd reloading failed", "err", err)
	}
}

// notifyDaemonReloadDone sends READY=1 to systemd after a SIGHUP reload
// completes or fails so systemd does not remain stuck in the reloading state.
func notifyDaemonReloadDone(ctx context.Context, app *App) {
	if _, err := app.notifySystemd(systemddaemon.SdNotifyReady); err != nil && app.logger != nil {
		app.logger.WarnContext(ctx, "daemon: notify systemd ready after reload failed", "err", err)
	}
}

// startAPIServer runs api.Serve in a goroutine
// and cancels cancelService on panic or error.
func startAPIServer(
	ctx context.Context,
	apiCfg config.APISection,
	apiService *coreapi.Service,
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

		err := grpcbackend.Serve(ctx, apiCfg, grpcbackend.NewServer(logger, apiService), logger)
		if err != nil {
			cancelService(err)
		}

		apiDone <- err
	}()

	return apiDone
}

// appBGPPeerReader reads BGP peer states for
// RESTCONF once the BGP service starts.
func appBGPPeerReader(app *App) restconf.BGPPeerReader {
	return func(ctx context.Context) ([]wanstate.BGPPeer, error) {
		speaker := app.bgpSpeaker()
		if speaker == nil {
			return nil, nil
		}

		states, err := speaker.Peers(ctx)
		if err != nil {
			app.logger.WarnContext(ctx, "daemon: read internal BGP peers failed", "err", err)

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
	bgpSpeaker *bgpSpeakerHandle,
	daemonConfig controller.Config,
	ctrl *controller.Controller,
	cardMetricsConfigured func() bool,
	loadedNetworkHash func() string,
) *coreapi.Service {
	var bgpCtrl coreapi.BGPController
	if bgpSpeaker != nil {
		bgpCtrl = bgpSpeaker
	}

	return coreapi.NewService(
		logger,
		coreapi.Dependencies{
			Status: statusReaderAdapter{
				store:            daemonConfig.LiveState,
				forwardingStatus: ctrl.ForwardingStatus,
				backend:          backend,
			},
			BGP: bgpCtrl,
			Metrics: metricsReaderAdapter{
				configured: cardMetricsConfigured,
				store:      daemonConfig.LiveState,
			},
			Rules:  ruleInspectorAdapter{backend: backend},
			Pinger: pingerAdapter{},
			SystemInfo: systemInfoReaderAdapter{
				probe: sysinfo.NewLinuxProbe(),
			},
			ConfigManifest: configManifestReaderAdapter{
				configPath:        cfg.Path,
				networkPath:       networkPath,
				loadedNetworkHash: loadedNetworkHash,
			},
			Units:              systemdbackend.NewUnitStatusReader(),
			Role:               role,
			AnnounceIPv4:       len(cfg.BGP.Announce.IPv4) > 0,
			AnnounceIPv6:       len(cfg.BGP.Announce.IPv6) > 0,
			RequireAllFamilies: true,
			Now:                nil,
		},
	)
}

func preservedForwardingForBGP(
	ctx context.Context,
	app *App,
) forwarding.State {
	if app == nil || app.cfg == nil || app.backend == nil {
		return forwarding.State{IPv4: false, IPv6: false}
	}

	if !app.cfg.BGP.Enabled || !app.cfg.BGP.GracefulRestart.Enabled {
		return forwarding.State{IPv4: false, IPv6: false}
	}

	preserved, err := app.backend.PreservedForwarding(ctx)
	if err != nil {
		app.logger.WarnContext(
			ctx,
			"daemon: preserved forwarding check failed; advertising cold BGP start",
			"dataplane",
			app.backend.Name(),
			"err",
			err,
		)

		return forwarding.State{IPv4: false, IPv6: false}
	}

	return preserved
}

// startOptionalBGP starts GoBGP via
// api.NewBGPSpeaker when enabled in cfg.
func startOptionalBGP(
	ctx context.Context,
	cfg *config.Config,
	preserved forwarding.State,
	logger *slog.Logger,
) (*bgpSpeakerHandle, func(), error) {
	bgpSpeaker, err := newBGPSpeaker(ctx, cfg, preserved, logger)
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
	bgpSpeaker *bgpSpeakerHandle,
	logger *slog.Logger,
) func() {
	return func() {
		stopCtx := context.WithoutCancel(ctx)
		if !cfg.BGP.GracefulRestart.Enabled {
			if withdrawErr := bgpSpeaker.ReconcileForwarding(
				stopCtx,
				forwarding.StatusDown,
				forwarding.StatusDown,
			); withdrawErr != nil {
				logger.ErrorContext(
					stopCtx,
					"withdraw BGP defaults on shutdown failed",
					"err",
					withdrawErr,
				)
			}
		}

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
