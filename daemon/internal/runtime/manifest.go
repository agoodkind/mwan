package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	systemddaemon "github.com/coreos/go-systemd/v22/daemon"

	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/forwarding"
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
// Orchestrated by runService (service.go) on shared App state. During SIGHUP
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
	Speaker() *ibgp.Speaker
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
// Created by runDaemon (daemon_start.go) and passed to runService
// (service.go). Individual services own their own runtime instances.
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

func (app *App) bgpSpeaker() *ibgp.Speaker {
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
