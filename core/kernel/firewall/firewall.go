// Package firewall maintains the gateway-owned
// nftables tables.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/controller"
	corefw "goodkind.io/mwan/core/firewall"
	"goodkind.io/mwan/core/packettrap"
)

const (
	moduleName    = "firewall"
	nftFamilyINet = 1
	nftFamilyIPv4 = 2
)

var (
	errInvalidConfigType = errors.New("firewall: invalid config type")
	errApplierRequired   = errors.New("firewall: nftables applier is required")
)

// Applier installs and verifies compiled nftables
// firewall rulesets against the host kernel.
type Applier interface {
	Apply(ctx context.Context, desired corefw.Ruleset) error
	Inspect(ctx context.Context, desired corefw.Ruleset) error
}

// Module applies and inspects the configured gateway
// policy on each reconcile pass.
type Module struct {
	controller.BaseModule

	applier Applier
	cfg     corefw.Config
	traps   []packettrap.Trap
}

// New builds the firewall module from its typed
// firewall.Config entry.
//
// Callstack: start > controller > [firewall]
//
// Called by:
//
//	Controller.New -> constructor lookup (loop.go)
//
// Calls:
//   - controller.NewBaseModule (in controller)
//
// What it does:
//  1. Accepts a nil config for a disabled module or
//     validates core/firewall.Config.
//  2. Rejects any other config type without changing
//     nftables state.
//
// Example:
//
//	With a valid firewall.Config, New returns a
//	Module ready to compile and apply nftables.
func New(
	cfg controller.ModuleConfig,
	applier Applier,
) (*Module, error) {
	var policy corefw.Config
	if cfg != nil {
		var ok bool
		policy, ok = cfg.(corefw.Config)
		if !ok {
			slog.Warn("firewall: unexpected config type", "type", fmt.Sprintf("%T", cfg))

			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, cfg)
		}
	}

	return &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		applier:    applier,
		cfg:        policy,
		traps:      nil,
	}, nil
}

// SetPacketTraps records active packet traps to merge
// derived nftables permits on the next Reconcile.
//
// Callstack: runtime/ovs > [firewall] > traps
//
// Called by:
//
//	OVS packet-trap reconciliation.
//
// What it does:
//  1. Copies traps under lock for inclusion during
//     the next firewall ruleset compilation.
//
// Example:
//
//	Passing one wan-48 trap adds IPv6 ICMPv6 permits
//	for its trap endpoints on the next Reconcile.
func (m *Module) SetPacketTraps(traps []packettrap.Trap) {
	m.Lock()
	m.traps = append([]packettrap.Trap(nil), traps...)
	m.Unlock()
}

// Reconfigure validates new firewall settings before
// replacing the active policy.
//
// Callstack: reload > controller > [firewall]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//
// Calls:
//   - firewall.Config.Ruleset (in core/firewall)
//
// What it does:
//  1. Rejects wrong config types or attempts to
//     disable firewall ownership live.
//  2. Compiles the new ruleset to verify it.
//  3. Stores the replacement config under lock.
//
// Example:
//
//	When a reload updates WAN ingress rules on
//	enwan0, the next Reconcile installs them.
func (m *Module) Reconfigure(
	ctx context.Context,
	settings controller.ModuleConfig,
) error {
	cfg, ok := settings.(corefw.Config)
	if !ok {
		m.Log.ErrorContext(
			ctx,
			"invalid module settings",
			"err",
			controller.ErrReloadSettings,
			"type",
			fmt.Sprintf("%T", settings),
		)

		return fmt.Errorf("%w: firewall received %T", controller.ErrReloadSettings, settings)
	}

	m.Lock()
	defer m.Unlock()
	if !cfg.Enabled {
		m.Log.WarnContext(ctx, "firewall ownership requires a restart")

		return fmt.Errorf("%w: firewall.enabled", controller.ErrModuleDisabled)
	}

	if _, err := cfg.Ruleset(); err != nil {
		m.Log.WarnContext(ctx, "invalid firewall policy", "err", err)

		return fmt.Errorf("compile firewall policy: %w", err)
	}

	m.cfg = cfg

	return nil
}

// Init validates firewall policy and starts the
// nftables deletion watcher on daemon startup.
//
// Callstack: start > controller > [firewall] > nft
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - firewall.Config.Ruleset (in core/firewall)
//   - Env.NftWatcher.Watch (in controller)
//
// What it does:
//  1. Returns ErrModuleDisabled when firewall
//     ownership is disabled.
//  2. Compiles the configured nftables ruleset.
//  3. Starts a background watcher for deletions in
//     owned nftables tables when NftWatcher is set.
//
// Example:
//
//	With firewall ownership enabled, Init checks the
//	ruleset and starts the table monitor.
func (m *Module) Init(
	ctx context.Context,
	env *controller.Env,
) error {
	log := m.InitBase(env, "module", moduleName)
	if !m.cfg.Enabled {
		return fmt.Errorf("%w: firewall ownership is absent", controller.ErrModuleDisabled)
	}

	if m.applier == nil {
		return errApplierRequired
	}

	if _, err := m.cfg.Ruleset(); err != nil {
		return fmt.Errorf("compile firewall policy: %w", err)
	}

	if env.NftWatcher != nil {
		go func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					log.ErrorContext(
						ctx,
						"firewall nft monitor panicked",
						"err",
						fmt.Sprint(recovered),
					)
				}
			}()
			env.NftWatcher.Watch(
				ctx,
				log,
				controller.NFTWatchRequest{
					Name:       moduleName,
					MatchTable: ownedTable,
					RetryDelay: 0,
					OnMatch: func(event controller.NFTDeleteEvent) {
						log.InfoContext(
							ctx,
							"firewall table or chain deleted",
							"table",
							event.TableName,
							"chain",
							event.ChainName,
						)
						if m.Env != nil && m.Env.RequestReconcile != nil {
							m.Env.RequestReconcile("firewall table or chain deleted")
						}
					},
				},
			)
		}()
	}

	return nil
}

func ownedTable(tableName string, family uint8) bool {
	switch family {
	case nftFamilyINet:
		return tableName == corefw.FilterTableName ||
			tableName == corefw.MangleTableName
	case nftFamilyIPv4:
		return tableName == corefw.NATTableName
	default:
		return false
	}
}

// Reconcile applies the firewall ruleset and
// confirms the kernel installed it.
//
// Callstack: loop > reconcile > [firewall] > nft
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//
// Calls:
//   - firewall.Config.Ruleset (in core/firewall)
//   - Applier.Apply
//   - Applier.Inspect
//   - publish (firewall.go)
//   - publishProtection (firewall.go)
//
// What it does:
//  1. Compiles the desired nftables ruleset with any
//     active packet-trap permits merged in.
//  2. Applies the ruleset through Applier and
//     verifies the installed tables.
//  3. Publishes the ruleset outcome and protection
//     readiness to LiveState.
//
// Example:
//
//	After WAN ingress rules change, Reconcile updates
//	nftables and reports protection ready.
func (m *Module) Reconcile(
	ctx context.Context,
	log *slog.Logger,
) error {
	m.Lock()
	defer m.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare firewall forwarding change: %w", err)
	}

	protection := "not-ready"
	defer func() { m.publishProtection(protection) }()

	desiredCfg := m.cfg
	if len(m.traps) > 0 {
		if desiredCfg.HostBaseline != nil {
			copiedBaseline := *desiredCfg.HostBaseline
			desiredCfg.HostBaseline = &copiedBaseline
		}

		packettrap.ApplyConfigPermits(&desiredCfg, m.traps)
	}

	desired, err := desiredCfg.Ruleset()
	if err != nil {
		m.publish(desired.String(), err)

		return fmt.Errorf("compile firewall policy: %w", err)
	}

	if err := m.applier.Apply(ctx, desired); err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy apply failed", "err", err)

		return fmt.Errorf("apply firewall policy: %w", err)
	}

	if err := m.applier.Inspect(ctx, desired); err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy inspection failed", "err", err)

		return fmt.Errorf("inspect firewall policy: %w", err)
	}

	protection = "ready"
	m.publish(desired.String(), nil)
	log.DebugContext(ctx, "firewall policy reconciled")

	return nil
}

func (m *Module) publish(rules string, err error) {
	if m.Env == nil || m.Env.LiveState == nil {
		return
	}

	m.Env.LiveState.SetOwnedIntendedRuleset(moduleName, rules, err)
}

func (m *Module) publishProtection(verdict string) {
	if m.Env == nil || m.Env.LiveState == nil {
		return
	}

	for _, connection := range m.Env.ConfiguredConnections() {
		if connection.IPv4 != nil {
			m.Env.LiveState.SetFirewallProtection(connection.ID.String(), "ipv4", verdict)
		}

		if connection.IPv6 != nil {
			m.Env.LiveState.SetFirewallProtection(connection.ID.String(), "ipv6", verdict)
		}
	}
}
