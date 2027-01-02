// Package links reconciles MWAN-owned kernel links
// beside legacy interfaces.
package links

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"reflect"
	"slices"
	"sort"
	"time"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
)

const (
	moduleName   = "links"
	rtTableMain  = 254
	rtTableLocal = 255
)

var (
	errInvalidConfigType    = errors.New("links: invalid config type")
	errStateFileNotAbsolute = errors.New(
		"links: state_file must be an absolute path when MWAN owns or removes links",
	)
	errUnsupportedOwnedIntent = errors.New("links: connection has unsupported owned intent")
	errBackendRequired        = errors.New("links: link backend is required")
)

// LinkReconciler applies MWAN-owned kernel link
// state and returns per-connection results.
type LinkReconciler interface {
	Reconcile(
		ctx context.Context,
		log *slog.Logger,
		connections []interfaceintent.Connection,
		prepare netstate.OwnedLinkPreparer,
	) ([]netstate.OwnedLinkResult, error)
}

// LinkBackend opens the host owned-link reconciler.
type LinkBackend func(stateFile string) (LinkReconciler, error)

// Config supplies link intent and the durable
// ownership record path.
type Config struct {
	Connections []interfaceintent.Connection
	StateFile   string
}

// ModuleConfigName selects the registered link
// module.
//
// Callstack: config > moduleconfig > [links]
//
// Called by:
//
//	Controller.New (loop.go)
//	moduleconfig.Build (roles.go)
//
// What it does:
//  1. Returns "links" to match the registered module
//     constructor.
//
// Example:
//
//	moduleconfig.Build stores Config under key
//	"links".
func (Config) ModuleConfigName() string { return moduleName }

// Module applies link intent without changing
// legacy-owned connections.
type Module struct {
	controller.BaseModule

	connections []interfaceintent.Connection
	stateFile   string
	reconciler  LinkReconciler
	observed    map[string]bool
	linkDown    map[string]bool
	stopMonitor context.CancelFunc
	watched     []interfaceintent.Connection
}

// New validates owned link intent and opens the link
// ownership journal before startup.
//
// Callstack: start > controller > [links]
//
// Called by:
//
//	Controller.New -> constructor lookup (loop.go)
//
// Calls:
//   - validateOwnedIntent (links.go)
//   - LinkBackend.OpenReconciler
//   - observedLinks (links.go)
//
// What it does:
//  1. Returns an unconfigured module when config is
//     nil, or rejects unexpected types.
//  2. Checks MWAN-owned link fields and verifies
//     that StateFile is an absolute path.
//  3. Opens the owned-link reconciler and builds the
//     watched interface set.
//
// Example:
//
//	With Config for owned VLAN enwan0.3242 and an
//	absolute journal path, New returns a Module.
func New(
	config controller.ModuleConfig,
	backend LinkBackend,
) (*Module, error) {
	module := &Module{
		BaseModule:  controller.NewBaseModule(moduleName),
		connections: nil,
		stateFile:   "",
		reconciler:  nil,
		observed:    nil,
		linkDown:    make(map[string]bool),
		stopMonitor: nil,
		watched:     nil,
	}
	if config == nil {
		return module, nil
	}

	settings, ok := config.(Config)
	if !ok {
		return nil, fmt.Errorf("%w: %T", errInvalidConfigType, config)
	}

	module.connections = settings.Connections
	module.stateFile = settings.StateFile
	owned, err := validateOwnedIntent(settings.Connections)
	if err != nil {
		return nil, err
	}

	if !owned && settings.StateFile == "" {
		return module, nil
	}

	if !path.IsAbs(settings.StateFile) {
		return nil, errStateFileNotAbsolute
	}

	if backend == nil {
		return nil, errBackendRequired
	}

	reconciler, err := backend(settings.StateFile)
	if err != nil {
		slog.Error("links: open ownership state failed", "path", settings.StateFile, "err", err)

		return nil, fmt.Errorf("links: open ownership state: %w", err)
	}

	module.reconciler = reconciler
	module.observed = observedLinks(settings.Connections)

	return module, nil
}

// Reconfigure replaces MWAN-owned link intent during
// a config reload.
//
// Callstack: reload > controller > [links]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//
// Calls:
//   - validateOwnedIntent (links.go)
//
// What it does:
//  1. Rejects wrong config types or a changed
//     StateFile path that requires a restart.
//  2. Validates the new owned link definitions.
//  3. Replaces module.connections under lock.
//
// Example:
//
//	A reloaded Config that adds enwebpass0 stores the
//	updated links for the next reconcile pass.
func (module *Module) Reconfigure(
	ctx context.Context,
	config controller.ModuleConfig,
) error {
	settings, ok := config.(Config)
	if !ok {
		module.Log.WarnContext(ctx, "invalid link settings", "err", controller.ErrReloadSettings)

		return fmt.Errorf("%w: links received %T", controller.ErrReloadSettings, config)
	}

	if settings.StateFile != module.stateFile {
		module.Log.WarnContext(ctx, "link journal path requires restart")

		return fmt.Errorf("%w: links journal path requires a restart", controller.ErrReloadSettings)
	}

	if _, err := validateOwnedIntent(settings.Connections); err != nil {
		return err
	}

	module.Lock()
	defer module.Unlock()
	module.connections = settings.Connections

	return nil
}

func validateOwnedIntent(
	connections []interfaceintent.Connection,
) (bool, error) {
	var owned bool

	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		owned = true
		if connection.ID == "" || connection.Link == nil ||
			connection.LeaseStore != "" {
			slog.Warn("links: unsupported owned intent", "connection", connection.Name)

			return false, fmt.Errorf("%w: %s", errUnsupportedOwnedIntent, connection.Name)
		}
	}

	return owned, nil
}

func observedLinks(
	connections []interfaceintent.Connection,
) map[string]bool {
	observed := make(map[string]bool)

	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN ||
			connection.Link == nil {
			continue
		}

		observed[connection.Name] = true
		if connection.Link.VLAN != nil {
			observed[connection.Link.VLAN.Parent] = true
		}

		if connection.Link.BridgeMaster != "" {
			observed[connection.Link.BridgeMaster] = true
		}

		if connection.Link.Tunnel != nil {
			observed[connection.Link.Tunnel.Underlay] = true
		}
	}

	return observed
}

// Init creates Env.OwnedLinks and starts link
// monitors when the daemon starts.
//
// Callstack: start > controller > [links] > monitors
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - startMonitors (links.go)
//
// What it does:
//  1. Returns ErrModuleDisabled when owned links and
//     journal path are absent.
//  2. Allocates Env.OwnedLinks for downstream
//     modules and starts interface monitors.
//
// Example:
//
//	For owned VLAN enwan0.3242, Init watches both
//	enwan0 and enwan0.3242 for carrier changes.
func (module *Module) Init(
	ctx context.Context,
	env *controller.Env,
) error {
	module.InitBase(env, "module", moduleName)
	if module.reconciler == nil {
		return controller.ErrModuleDisabled
	}

	env.OwnedLinks = &controller.OwnedLinkResults{}
	module.startMonitors(ctx)

	return nil
}

// OnKernelEvent handles bridge uplink recovery
// events dispatched from the main loop.
//
// Callstack: kernel > loop > [links event] > DHCPv4
//
// Called by:
//
//	Controller.runLoop -> dispatchEvent (loop.go)
//
// Calls:
//   - verifyBridgeLease (links.go)
//
// What it does:
//  1. Triggers DHCPv4 lease verification when an
//     owned bridge receives EvUplinkReturned.
//  2. Ignores all other kernel event kinds.
//
// Example:
//
//	When bridge br-wan0 receives EvUplinkReturned,
//	OnKernelEvent wakes its DHCPv4 lease check.
func (module *Module) OnKernelEvent(
	_ context.Context,
	_ *slog.Logger,
	event netstate.Event,
) error {
	if event.Kind == netstate.EvUplinkReturned {
		module.verifyBridgeLease(event)
	}

	return nil
}

// Reconcile applies owned kernel links and publishes
// per-connection results.
//
// Callstack: loop > reconcile > [links] > backend
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//
// Calls:
//   - startMonitors (links.go)
//   - LinkReconciler.Reconcile
//   - OwnedLinks.Replace (in controller)
//   - LiveState.SetApplyResult (in wanstate)
//
// What it does:
//  1. Restarts link monitors when the configured
//     connection list changed.
//  2. Reconciles owned links via backend using
//     Env.PrepareOwnedLink for early sysctls.
//  3. Publishes results to OwnedLinks and LiveState.
//
// Example:
//
//	Creating owned VLAN enwan0.3242 on enwan0
//	records ready status in OwnedLinks and state.
func (module *Module) Reconcile(
	ctx context.Context,
	log *slog.Logger,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare owned link change: %w", err)
	}

	module.Lock()
	defer module.Unlock()
	if !reflect.DeepEqual(module.watched, module.connections) {
		module.startMonitors(ctx)
	}

	results, err := module.reconciler.Reconcile(
		ctx,
		log,
		module.connections,
		module.Env.PrepareOwnedLink,
	)
	if err != nil {
		module.Env.OwnedLinks.Replace(nil)
		log.ErrorContext(ctx, "links: reconcile pass failed", "err", err)

		return fmt.Errorf("links: reconcile: %w", err)
	}

	module.Env.OwnedLinks.Replace(results)

	for _, result := range results {
		reason := ""
		if result.Err != nil {
			reason = result.Err.Error()
		}

		if result.Status == netstate.OwnedLinkFailed &&
			result.Err != nil {
			log.WarnContext(
				ctx,
				"links: reconcile failed",
				"connection_id",
				result.ConnectionID,
				"operation",
				result.Operation,
				"err",
				result.Err,
			)
		}

		if module.Env.LiveState != nil {
			module.Env.LiveState.SetApplyResult(
				result.ConnectionID,
				wanstate.ApplyResult{
					At:         time.Time{},
					Operation:  result.Operation,
					Dependency: result.Dependency,
					Result:     string(result.Status),
					Reason:     reason,
				},
			)
		}
	}

	return nil
}

func (module *Module) onObservedEvent(
	ctx context.Context,
	_ *slog.Logger,
	event netstate.Event,
) {
	module.Lock()
	observed := module.observed[event.Iface]
	module.Unlock()
	if ctx.Err() != nil || module.Env.RequestReconcile == nil ||
		!observed {
		return
	}

	switch event.Kind {
	case netstate.EvLinkUp, netstate.EvLinkDown, netstate.EvResync:
		module.notifyOnLinkReturn(event)
		module.Env.RequestReconcile("link event on " + event.Iface)
	case netstate.EvRouteAdded, netstate.EvRouteDeleted:
		if event.TableID == rtTableMain ||
			event.TableID == rtTableLocal {
			module.Env.RequestReconcile(
				fmt.Sprintf("route event in table %d on %s", event.TableID, event.Iface),
			)
		}
	case netstate.EvUnknown, netstate.EvAddrAdded,
		netstate.EvAddrDeleted, netstate.EvObservationStale,
		netstate.EvObservationFailed, netstate.EvUplinkReturned,
		netstate.EvNeighUpdated, netstate.EvNeighDeleted:
	}
}

func (module *Module) notifyOnLinkReturn(event netstate.Event) {
	module.Lock()
	wasDown := module.linkDown[event.Iface]
	down := event.Kind == netstate.EvLinkDown ||
		(event.Kind == netstate.EvResync && event.Snapshot != nil &&
			event.Snapshot.IfIndex != 0 && !event.Snapshot.LinkUp)
	resyncUp := event.Kind == netstate.EvResync &&
		event.Snapshot != nil && event.Snapshot.LinkUp
	returned := event.Kind == netstate.EvLinkUp &&
		!event.SnapshotReplay && wasDown
	if down {
		module.linkDown[event.Iface] = true
	} else if resyncUp || returned {
		delete(module.linkDown, event.Iface)
	}

	module.Unlock()
	if returned && module.Env.OnLinkReady != nil {
		module.Env.OnLinkReady.Notify(event.Iface)
	}
}

func (module *Module) verifyBridgeLease(event netstate.Event) {
	module.Lock()
	ownedBridge := slices.ContainsFunc(
		module.connections,
		func(connection interfaceintent.Connection) bool {
			return connection.Name == event.Iface &&
				connection.Owner == interfaceintent.OwnerMWAN &&
				connection.Link != nil &&
				connection.Link.Kind == interfaceintent.KindBridge
		},
	)
	module.Unlock()

	if ownedBridge && module.Env.OnLinkReady != nil {
		module.Env.OnLinkReady.Notify(event.Iface)
	}
}

func (module *Module) startMonitors(parent context.Context) {
	if module.stopMonitor != nil {
		module.stopMonitor()
	}

	module.observed = observedLinks(module.connections)
	for name := range module.linkDown {
		if !module.observed[name] {
			delete(module.linkDown, name)
		}
	}

	ctx, cancel := context.WithCancel(parent)
	module.stopMonitor = cancel
	module.watched = module.connections
	names := make([]string, 0, len(module.observed))

	for name := range module.observed {
		names = append(names, name)
	}

	sort.Strings(names)
	module.Env.StartModuleMonitors(
		ctx,
		module.Log,
		moduleName,
		names,
		module.connections,
		module.onObservedEvent,
	)
}
