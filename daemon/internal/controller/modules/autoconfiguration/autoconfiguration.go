// Package autoconfiguration applies per-link forwarding and IPv6 router
// discovery policy.
package autoconfiguration

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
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
)

// Config supplies MWAN connection policies to the autoconfiguration module.
type Config struct {
	Connections []interfaceintent.Connection
	StateFile   string
}

// ModuleConfigName identifies the autoconfiguration module.
//
// Controller reads this key when matching Config entries in ModuleConfigs
// during daemon startup and reload.
//
// Example:
//
//	Input:  moduleconfig.Build stores autoconfiguration.Config in the set
//	Output: returns "autoconfiguration" as the registry key
func (Config) ModuleConfigName() string { return moduleName }

// Module applies kernel router discovery policy to owned links.
type Module struct {
	controller.BaseModule

	connections []interfaceintent.Connection
	stateFile   string
	reconciler  *netif.OwnedKernelPolicyReconciler
}

// New validates connection policies before the module starts.
//
// Passing nil returns an unconfigured module; passing any other type returns
// errInvalidConfigType. Non-empty connections or stateFile trigger journal
// validation before Init runs.
//
// Example:
//
//	Input:  Config with owned link enatt0 and a valid journal path
//	Output: Module ready for Init with validated policy intent
func New(config controller.ModuleConfig) (*Module, error) {
	module := &Module{
		BaseModule:  controller.NewBaseModule(moduleName),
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
		if err := netif.ValidateOwnedKernelPolicyJournal(module.stateFile); err != nil {
			slog.Warn("autoconfiguration: kernel policy validation failed", "err", err)

			return nil, fmt.Errorf("validate autoconfiguration kernel policy: %w", err)
		}
	}

	return module, nil
}

// Reconfigure updates router discovery and forwarding policy for owned links.
//
// Changing StateFile requires a restart and returns ErrReloadSettings.
// Invalid IPv6 RA options fail validation before replacing connections.
//
// Example:
//
//	Input:  reloaded Config updating accept_ra on owned link enatt0
//	Output: module.connections updates for the next reconcile pass
func (module *Module) Reconfigure(ctx context.Context, config controller.ModuleConfig) error {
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
				*ipv6.AcceptRADefaultRoute || ipv6.UseRADNS != nil && *ipv6.UseRADNS {
			slog.Warn("autoconfiguration: RA option requires accept_ra", "connection", name)

			return fmt.Errorf("%w: %s", errRAOptionWithoutAcceptRA, name)
		}
	}

	if ipv6.RouteMetric != nil && !ipv6.Gateway.IsValid() {
		if ipv6.AcceptRA == nil || !*ipv6.AcceptRA ||
			ipv6.AcceptRADefaultRoute != nil && !*ipv6.AcceptRADefaultRoute ||
			*ipv6.RouteMetric == 0 {
			slog.Warn("autoconfiguration: invalid RA route metric", "connection", name)

			return fmt.Errorf("%w: %s", errInvalidRARouteMetric, name)
		}
	}

	return nil
}

// Init binds Env.OwnedLinks and Env.Sysctl during Controller.Run startup and
// registers Env.PrepareOwnedLink for the links module.
//
// When no owned connections or state journal path are configured, Init
// returns controller.ErrModuleDisabled so Controller skips this module. It
// opens the kernel policy journal and returns an error if Env.Sysctl or
// Env.OwnedLinks is missing.
//
// Example:
//
//	Owned link host:   registers PrepareOwnedLink to set accept_ra early
//	Legacy-only host:  returns ErrModuleDisabled and skips the module
func (module *Module) Init(_ context.Context, env *controller.Env) error {
	module.InitBase(env, "module", moduleName)
	if len(module.connections) == 0 && module.stateFile == "" {
		return controller.ErrModuleDisabled
	}

	if env.Sysctl == nil || len(module.connections) != 0 && env.OwnedLinks == nil {
		return errOwnedLinksAndSysctlRequired
	}

	reconciler, err := netif.NewOwnedKernelPolicyReconciler(module.stateFile, env.Sysctl)
	if err != nil {
		slog.Warn("autoconfiguration: kernel policy initialization failed", "err", err)

		return fmt.Errorf("initialize autoconfiguration kernel policy: %w", err)
	}

	module.reconciler = reconciler
	env.PrepareOwnedLink = module.prepareOwnedLink

	return nil
}

// Reconcile applies kernel forwarding policy to ready owned links.
//
// It collects every connection present in Env.OwnedLinks and delegates
// policy application to the reconciler under the module lock.
//
// Example:
//
//	Input:  reconciliation pass after enatt0 reaches owned-link ready state
//	Output: configured IPv6 RA and forwarding sysctls applied to enatt0
func (module *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare kernel forwarding policy change: %w", err)
	}

	module.Lock()
	defer module.Unlock()
	results := make([]netif.OwnedLinkResult, 0, len(module.connections))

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
	link netif.OwnedLinkResult,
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

func init() {
	controller.Register(
		moduleName,
		func(config controller.ModuleConfig) (controller.Module, error) {
			return New(config)
		},
	)
}
