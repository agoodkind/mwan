// Package links reconciles MWAN-owned kernel links beside legacy interfaces.
package links

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const moduleName = "links"

var (
	errInvalidConfigType    = errors.New("links: invalid config type")
	errStateFileNotAbsolute = errors.New(
		"links: state_file must be an absolute path when MWAN owns or removes links",
	)
	errUnsupportedOwnedIntent = errors.New("links: connection has unsupported owned intent")
)

// Config supplies link intent and the durable ownership record path.
type Config struct {
	Connections []interfaceintent.Connection
	StateFile   string
}

// ModuleConfigName selects the registered link module.
func (Config) ModuleConfigName() string { return moduleName }

// Module applies link intent without changing legacy-owned connections.
type Module struct {
	controller.BaseModule

	connections []interfaceintent.Connection
	stateFile   string
	reconciler  *netif.OwnedLinkReconciler
	observed    map[string]bool
	linkDown    map[string]bool
	stopMonitor context.CancelFunc
	watched     []interfaceintent.Connection
}

// New validates link ownership before the daemon writes networkd files.
func New(config controller.ModuleConfig) (*Module, error) {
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

	if !filepath.IsAbs(settings.StateFile) {
		return nil, errStateFileNotAbsolute
	}

	reconciler, err := netif.NewOwnedLinkReconciler(settings.StateFile)
	if err != nil {
		slog.Error("links: open ownership state failed", "path", settings.StateFile, "err", err)

		return nil, fmt.Errorf("links: open ownership state: %w", err)
	}

	module.reconciler = reconciler
	module.observed = observedLinks(settings.Connections)

	return module, nil
}

// Reconfigure replaces link intent. Reconciliation updates links and monitors
// once mwan successfully applies its network configuration.
func (module *Module) Reconfigure(ctx context.Context, config controller.ModuleConfig) error {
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

func validateOwnedIntent(connections []interfaceintent.Connection) (bool, error) {
	var owned bool

	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		owned = true
		if connection.ID == "" || connection.Link == nil ||
			connection.LeaseStore != "" || len(connection.Networkd) != 0 {
			return false, fmt.Errorf("%w: %s", errUnsupportedOwnedIntent, connection.Name)
		}
	}

	return owned, nil
}

func observedLinks(connections []interfaceintent.Connection) map[string]bool {
	observed := make(map[string]bool)

	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN || connection.Link == nil {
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

// Init initializes Env.OwnedLinks and starts interface monitors during
// Controller.Run startup before downstream modules bind link state.
//
// When New left the owned-link reconciler nil because no MWAN-owned links or
// state file were configured, Init returns controller.ErrModuleDisabled.
// Otherwise Init allocates Env.OwnedLinks and spawns one monitor goroutine
// per watched link via Env.StartModuleMonitors.
//
// For example, when enatt0.3242 is an MWAN-owned VLAN over parent enatt0:
//
//   - Init allocates Env.OwnedLinks and monitors both enatt0 and enatt0.3242.
//   - When enatt0 gains carrier, the monitor wakes reconciliation promptly.
func (module *Module) Init(ctx context.Context, env *controller.Env) error {
	module.InitBase(env, "module", moduleName)
	if module.reconciler == nil {
		return controller.ErrModuleDisabled
	}

	env.OwnedLinks = &controller.OwnedLinkResults{}
	module.startMonitors(ctx)

	return nil
}

// OnKernelEvent handles bridge uplink recovery reported by the daemon monitor.
func (module *Module) OnKernelEvent(
	_ context.Context,
	_ *slog.Logger,
	event netif.Event,
) error {
	if event.Kind == netif.EvUplinkReturned {
		module.verifyBridgeLease(event)
	}

	return nil
}

// Reconcile applies owned links and publishes per-connection results.
func (module *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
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

		if result.Status == netif.OwnedLinkFailed && result.Err != nil {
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

func (module *Module) onObservedEvent(ctx context.Context, _ *slog.Logger, event netif.Event) {
	module.Lock()
	observed := module.observed[event.Iface]
	module.Unlock()
	if ctx.Err() != nil || module.Env.RequestReconcile == nil || !observed {
		return
	}

	switch event.Kind {
	case netif.EvLinkUp, netif.EvLinkDown, netif.EvResync:
		if event.Kind == netif.EvLinkUp && module.Env.OwnedLinkUp != nil {
			module.Env.OwnedLinkUp.Notify(event.Iface)
		}

		module.verifyAfterLinkReturn(event)
		module.Env.RequestReconcile("link event on " + event.Iface)
	case netif.EvRouteAdded, netif.EvRouteDeleted:
		// Other modules rewrite policy-table routes on every pass.
		// Reconciling their route events would start another pass each time.
		if event.TableID == unix.RT_TABLE_MAIN || event.TableID == unix.RT_TABLE_LOCAL {
			module.Env.RequestReconcile(
				fmt.Sprintf("route event in table %d on %s", event.TableID, event.Iface),
			)
		}
	case netif.EvUnknown, netif.EvAddrAdded, netif.EvAddrDeleted,
		netif.EvObservationStale, netif.EvObservationFailed, netif.EvUplinkReturned:
	}
}

// verifyAfterLinkReturn requests DHCPv4 on down/up; other updates report up.
func (module *Module) verifyAfterLinkReturn(event netif.Event) {
	module.Lock()
	wasDown := module.linkDown[event.Iface]
	down := event.Kind == netif.EvLinkDown ||
		(event.Kind == netif.EvResync && event.Snapshot != nil &&
			event.Snapshot.IfIndex != 0 && !event.Snapshot.LinkUp)
	resyncUp := event.Kind == netif.EvResync && event.Snapshot != nil && event.Snapshot.LinkUp
	returned := event.Kind == netif.EvLinkUp && !event.SnapshotReplay && wasDown
	if down {
		module.linkDown[event.Iface] = true
	} else if resyncUp || returned {
		delete(module.linkDown, event.Iface)
	}

	module.Unlock()
	if returned && module.Env.VerifyDHCPv4 != nil {
		module.Env.VerifyDHCPv4.Notify(event.Iface)
	}
}

func (module *Module) verifyBridgeLease(event netif.Event) {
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

	if ownedBridge && module.Env.VerifyDHCPv4 != nil {
		module.Env.VerifyDHCPv4.Notify(event.Iface)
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

func init() {
	controller.Register(
		moduleName,
		func(config controller.ModuleConfig) (controller.Module, error) {
			return New(config)
		},
	)
}
