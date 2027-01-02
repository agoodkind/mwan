// Package autoconfiguration applies per-link
// forwarding and IPv6 router discovery policy.
package autoconfiguration

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

const moduleName = "autoconfiguration"

var (
	errOwnedLinksRequired      = errors.New("autoconfiguration: owned links are required")
	errInvalidConfigType       = errors.New("autoconfiguration: invalid config type")
	errRAOptionWithoutAcceptRA = errors.New(
		"autoconfiguration: interface enables an RA option without accept-ra",
	)
	errInvalidRARouteMetric = errors.New(
		"autoconfiguration: interface has invalid RA default route metric",
	)
	errOwnedLinksAndSysctlRequired = errors.New(
		"autoconfiguration: owned links and sysctl access are required",
	)
	errBackendRequired = errors.New("autoconfiguration: policy backend is required")
)

// PolicyReconciler applies kernel sysctl policy to
// owned links and prepares down links before UP.
type PolicyReconciler interface {
	Reconcile(
		ctx context.Context,
		connections []interfaceintent.Connection,
		results []netstate.OwnedLinkResult,
	) error
	PrepareLink(
		ctx context.Context,
		log *slog.Logger,
		connection interfaceintent.Connection,
		link netstate.OwnedLinkResult,
	) error
}

// PolicyBackend validates and opens the host kernel
// policy reconciler.
type PolicyBackend struct {
	ValidateJournal func(stateFile string) error
	OpenReconciler  func(
		stateFile string,
		sysctl netstate.SysctlRunner,
	) (PolicyReconciler, error)
}

// Config supplies MWAN connection policies to the
// autoconfiguration module.
type Config struct {
	Connections []interfaceintent.Connection
	StateFile   string
}

// ModuleConfigName returns the registry key for this
// module.
//
// Callstack: config > moduleconfig > [autoconfig]
//
// Called by:
//
//	Controller.New (loop.go)
//	moduleconfig.Build (roles.go)
//
// What it does:
//  1. Returns "autoconfiguration" to match the
//     registered module constructor.
//
// Example:
//
//	moduleconfig.Build stores Config under key
//	"autoconfiguration".
func (Config) ModuleConfigName() string { return moduleName }

// Module applies kernel router discovery policy to
// owned links.
type Module struct {
	controller.BaseModule

	backend     PolicyBackend
	connections []interfaceintent.Connection
	stateFile   string
	reconciler  PolicyReconciler
}

// New validates owned link policies and checks the
// kernel policy journal before startup.
//
// Callstack: start > controller > [autoconfig]
//
// Called by:
//
//	Controller.New -> constructor lookup (loop.go)
//
// Calls:
//   - ownedConnections (autoconfiguration.go)
//   - PolicyBackend.ValidateJournal
//
// What it does:
//  1. Returns an unconfigured module when config is
//     nil, or rejects unexpected types.
//  2. Filters MWAN-owned links and validates their
//     IPv6 router advertisement options.
//  3. Validates the journal path through backend
//     when owned links or StateFile are configured.
//
// Example:
//
//	With Config for owned link enwan0 and a valid
//	journal path, New returns a ready Module.
func New(
	config controller.ModuleConfig,
	backend PolicyBackend,
) (*Module, error) {
	module := &Module{
		BaseModule:  controller.NewBaseModule(moduleName),
		backend:     backend,
		connections: nil,
		stateFile:   "",
		reconciler:  nil,
	}
	if config == nil {
		return module, nil
	}

	settings, ok := config.(Config)
	if !ok {
		return nil, fmt.Errorf("%w: %T", errInvalidConfigType, config)
	}

	owned, err := ownedConnections(settings.Connections)
	if err != nil {
		return nil, err
	}

	module.connections = owned
	module.stateFile = settings.StateFile
	if len(module.connections) != 0 || module.stateFile != "" {
		if backend.ValidateJournal == nil || backend.OpenReconciler == nil {
			return nil, errBackendRequired
		}

		if err := backend.ValidateJournal(module.stateFile); err != nil {
			slog.Warn("autoconfiguration: kernel policy validation failed", "err", err)

			return nil, fmt.Errorf("validate autoconfiguration kernel policy: %w", err)
		}
	}

	return module, nil
}

// Reconfigure replaces router discovery and
// forwarding policies during a config reload.
//
// Callstack: reload > controller > [autoconfig]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//
// Calls:
//   - ownedConnections (autoconfiguration.go)
//
// What it does:
//  1. Rejects wrong config types or a changed
//     StateFile path that requires a restart.
//  2. Validates IPv6 RA options and checks that
//     OwnedLinks exists for owned connections.
//  3. Replaces module.connections under lock.
//
// Example:
//
//	A reloaded Config that updates accept_ra on
//	enwan0 replaces policies for the next pass.
func (module *Module) Reconfigure(
	ctx context.Context,
	config controller.ModuleConfig,
) error {
	settings, ok := config.(Config)
	if !ok {
		module.Log.WarnContext(
			ctx,
			"invalid kernel policy settings",
			"err",
			controller.ErrReloadSettings,
		)

		return fmt.Errorf("%w: autoconfiguration received %T", controller.ErrReloadSettings, config)
	}

	if settings.StateFile != module.stateFile {
		module.Log.WarnContext(ctx, "kernel policy journal path requires restart")

		return fmt.Errorf(
			"%w: autoconfiguration journal path requires a restart",
			controller.ErrReloadSettings,
		)
	}

	owned, err := ownedConnections(settings.Connections)
	if err != nil {
		return err
	}

	if len(owned) != 0 && module.Env.OwnedLinks == nil {
		return errOwnedLinksRequired
	}

	module.Lock()
	defer module.Unlock()
	module.connections = owned

	return nil
}

func ownedConnections(
	connections []interfaceintent.Connection,
) ([]interfaceintent.Connection, error) {
	var owned []interfaceintent.Connection

	for _, connection := range connections {
		if connection.Owner != interfaceintent.OwnerMWAN {
			continue
		}

		if connection.IPv6 != nil {
			if err := validateIPv6(connection.Name, *connection.IPv6); err != nil {
				return nil, err
			}
		}

		owned = append(owned, connection)
	}

	return owned, nil
}

func validateIPv6(name string, ipv6 interfaceintent.IPv6) error {
	if ipv6.AcceptRA == nil || !*ipv6.AcceptRA {
		if ipv6.AutoConf != nil && *ipv6.AutoConf ||
			ipv6.AcceptRADefaultRoute != nil &&
				*ipv6.AcceptRADefaultRoute ||
			ipv6.UseRADNS != nil && *ipv6.UseRADNS {
			slog.Warn("autoconfiguration: RA option requires accept_ra", "connection", name)

			return fmt.Errorf("%w: %s", errRAOptionWithoutAcceptRA, name)
		}
	}

	if ipv6.RouteMetric != nil && !ipv6.Gateway.IsValid() {
		if ipv6.AcceptRA == nil || !*ipv6.AcceptRA ||
			ipv6.AcceptRADefaultRoute != nil &&
				!*ipv6.AcceptRADefaultRoute ||
			*ipv6.RouteMetric == 0 {
			slog.Warn("autoconfiguration: invalid RA route metric", "connection", name)

			return fmt.Errorf("%w: %s", errInvalidRARouteMetric, name)
		}
	}

	return nil
}

// Init opens the kernel policy journal and registers
// early link preparation on env.
//
// Callstack: start > controller > [autoconfig]
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - PolicyBackend.OpenReconciler
//
// What it does:
//  1. Returns ErrModuleDisabled when owned links and
//     StateFile are both empty.
//  2. Verifies env.Sysctl and env.OwnedLinks exist
//     and opens the policy reconciler via backend.
//  3. Registers prepareOwnedLink on
//     env.PrepareOwnedLink for the links module.
//
// Example:
//
//	On a host with owned links, Init sets
//	PrepareOwnedLink to apply accept_ra early.
func (module *Module) Init(
	_ context.Context,
	env *controller.Env,
) error {
	module.InitBase(env, "module", moduleName)
	if len(module.connections) == 0 && module.stateFile == "" {
		return controller.ErrModuleDisabled
	}

	if env.Sysctl == nil ||
		len(module.connections) != 0 && env.OwnedLinks == nil {
		return errOwnedLinksAndSysctlRequired
	}

	if module.backend.OpenReconciler == nil {
		return errBackendRequired
	}

	reconciler, err := module.backend.OpenReconciler(module.stateFile, env.Sysctl)
	if err != nil {
		slog.Warn("autoconfiguration: kernel policy initialization failed", "err", err)

		return fmt.Errorf("initialize autoconfiguration kernel policy: %w", err)
	}

	module.reconciler = reconciler
	env.PrepareOwnedLink = module.prepareOwnedLink

	return nil
}

// Reconcile applies kernel forwarding and RA sysctls
// to ready owned links.
//
// Callstack: loop > reconcile > [autoconfig]
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//
// Calls:
//   - OwnedLinks.Get (in controller)
//   - PolicyReconciler.Reconcile
//
// What it does:
//  1. Collects current owned-link states from
//     Env.OwnedLinks.
//  2. Runs reconciler.Reconcile to apply kernel
//     sysctl policy for each connection.
//
// Example:
//
//	After enwan0 becomes ready, Reconcile writes its
//	configured IPv6 RA and forwarding sysctls.
func (module *Module) Reconcile(
	ctx context.Context,
	log *slog.Logger,
) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare kernel forwarding policy change: %w", err)
	}

	module.Lock()
	defer module.Unlock()
	results := make([]netstate.OwnedLinkResult, 0, len(module.connections))

	for _, connection := range module.connections {
		if result, found := module.Env.OwnedLinks.Get(connection.ID.String()); found {
			results = append(results, result)
		}
	}

	if err := module.reconciler.Reconcile(ctx, module.connections, results); err != nil {
		log.WarnContext(ctx, "autoconfiguration: kernel policy reconciliation failed", "err", err)

		return fmt.Errorf("reconcile autoconfiguration kernel policy: %w", err)
	}

	return nil
}

func (module *Module) prepareOwnedLink(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
	link netstate.OwnedLinkResult,
) error {
	var err error
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = fmt.Errorf("prepare owned link policy change: %w", ctxErr)
	} else if prepErr := module.reconciler.PrepareLink(ctx, log, connection, link); prepErr != nil {
		err = fmt.Errorf("prepare owned link kernel policy: %w", prepErr)
	}

	if err != nil {
		log.WarnContext(
			ctx,
			"autoconfiguration: owned link preparation failed",
			"connection_id",
			connection.ID,
			"err",
			err,
		)

		return err
	}

	return nil
}
