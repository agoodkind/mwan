package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"

	"goodkind.io/mwan/daemon/internal/api"
	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/restconf"
	"goodkind.io/mwan/daemon/internal/watch"
	"goodkind.io/mwan/daemon/networkjson"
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
// Called by selectDataplane (manifest.go) after
// picking "kernel" or "ovs" from network.json.
type DataplaneFactory func(store *networkload.Store) dataplane.Dataplane

// Service defines lifecycle hooks for one
// top-level daemon subsystem.
//
// Orchestrated by runService (service.go) on
// shared App state.
type Service interface {
	Name() string
	Start(ctx context.Context, app *App) error
	Reload(
		ctx context.Context,
		app *App,
		applied *config.Config,
		settings controller.ModuleConfigSet,
		rejected []networkjson.Rejection,
	)
	Blocks() bool
	Run(ctx context.Context, app *App) error
	Stop(ctx context.Context, app *App)
}

// ServiceSpec implements Service with callbacks
// for one top-level daemon subsystem.
//
// Returned by WatchService, RestconfService,
// BGPService, CardMetricsService, APIService,
// and ControllerService in service.go.
type ServiceSpec struct {
	name   string
	start  func(ctx context.Context, app *App) error
	reload func(
		ctx context.Context,
		app *App,
		applied *config.Config,
		settings controller.ModuleConfigSet,
		rejected []networkjson.Rejection,
	)
	run  func(ctx context.Context, app *App) error
	stop func(ctx context.Context, app *App)
}

// Name returns the subsystem name used in logs.
//
// Called by runService (service.go).
//
// Example:
//
//	WatchService returns "watch" for startup logs.
func (spec ServiceSpec) Name() string { return spec.name }

// Start launches the subsystem against app when
// a start callback is set.
//
// Called by runService (service.go).
//
// Example:
//
//	APIService creates the gRPC server and starts
//	its listener goroutine.
func (spec ServiceSpec) Start(ctx context.Context, app *App) error {
	if spec.start == nil {
		return nil
	}

	return spec.start(ctx, app)
}

// Reload applies reloaded config to the subsystem
// when a reload callback is set.
//
// Called by ControllerService on SIGHUP
// (service.go).
//
// Example:
//
//	On SIGHUP, WatchService swaps the watched
//	connections without restarting mwan-daemon.
func (spec ServiceSpec) Reload(
	ctx context.Context,
	app *App,
	applied *config.Config,
	settings controller.ModuleConfigSet,
	rejected []networkjson.Rejection,
) {
	if spec.reload == nil {
		return
	}

	spec.reload(ctx, app, applied, settings, rejected)
}

// Blocks reports whether this service runs the
// main blocking daemon loop.
//
// Called by runService (service.go).
//
// Example:
//
//	ControllerService returns true so background
//	services start before the controller loop.
func (spec ServiceSpec) Blocks() bool { return spec.run != nil }

// Run executes the blocking subsystem loop when
// a run callback is set.
//
// Called by runService (service.go).
//
// Example:
//
//	ControllerService signals systemd readiness
//	and runs Controller.Run until SIGTERM.
func (spec ServiceSpec) Run(ctx context.Context, app *App) error {
	if spec.run == nil {
		return nil
	}

	return spec.run(ctx, app)
}

// Stop shuts down the subsystem against app when
// a stop callback is set.
//
// Called by stopServices (service.go).
//
// Example:
//
//	BGPService withdraws default routes when
//	graceful restart is off, then stops GoBGP.
func (spec ServiceSpec) Stop(ctx context.Context, app *App) {
	if spec.stop == nil {
		return
	}

	spec.stop(ctx, app)
}

// App stores shared runtime state for top-level
// services during startup, reload, and shutdown.
//
// Created by runDaemon (daemon_start.go) and
// passed to runService (service.go).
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
	reload        func(context.Context, publishReload) error
	services      []Service
	cancelService context.CancelCauseFunc

	watcher       *watch.Service
	publisher     *restconf.Service
	metricsRunner *cardMetricsRunner
	bgpSpeaker    atomic.Pointer[ibgp.Speaker]
	stopBGP       func()
	apiServer     atomic.Pointer[api.Server]
	apiDone       <-chan error
	apiErr        error
	apiDrained    bool
}

// Manifest declares the dataplane factories and
// ordered top-level services from package main.
//
// Example:
//
//	A manifest maps "kernel" and "ovs" factories
//	and lists watch, restconf, bgp, card-metrics,
//	api, and controller in startup order.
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
//	(daemon_start.go)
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
