// Package firewall maintains the gateway-owned nftables tables.
//
// The firewall module compiles the configured nftables policy, applies that
// host nftables policy, and inspects the installed rules before publishing
// firewall readiness. On OVS gateways, the firewall module applies and
// inspects the host nftables policy while the OVS module installs OpenFlow
// rules for switched packets.
package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/nftables"

	"goodkind.io/mwan/core/firewall"
	nftbackend "goodkind.io/mwan/daemon/internal/backends/nftables"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
)

const moduleName = "firewall"

var errInvalidConfigType = errors.New("firewall: invalid config type")

// Module applies and inspects the configured gateway policy on each pass.
type Module struct {
	controller.BaseModule

	cfg   firewall.Config
	traps []packettrap.Trap
}

// New builds the firewall module from its typed
// firewall.Config entry.
//
// Callstack: start > controller > [firewall]
//
// Called by:
//
//	Controller.New -> Lookup (loop.go)
//
// Calls:
//   - controller.NewBaseModule (in controller)
//
// What it does:
//  1. Accepts a nil config for a disabled module
//     or validates firewall.Config.
//  2. Rejects any other config type without
//     changing nftables state.
//
// Example:
//
//	With a valid firewall.Config, New returns a
//	Module ready to compile and apply nftables.
func New(cfg controller.ModuleConfig) (*Module, error) {
	var policy firewall.Config
	if cfg != nil {
		var ok bool
		policy, ok = cfg.(firewall.Config)
		if !ok {
			slog.Warn("firewall: unexpected config type", "type", fmt.Sprintf("%T", cfg))

			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, cfg)
		}
	}

	return &Module{
		BaseModule: controller.NewBaseModule(moduleName),
		cfg:        policy,
		traps:      nil,
	}, nil
}

// SetPacketTraps records active packet traps whose derived nftables permits
// are merged into the compiled firewall ruleset on the next Reconcile.
//
// Example:
//
//	Passing one wan-48 trap adds IPv6 icmpv6 host permits for pc-trap48-e and
//	pc-trap48-i when Reconcile compiles the active ruleset.
func (m *Module) SetPacketTraps(traps []packettrap.Trap) {
	m.Lock()
	m.traps = append([]packettrap.Trap(nil), traps...)
	m.Unlock()
}

// Reconfigure validates new firewall settings
// before replacing the active policy.
//
// Callstack: reload > controller > [firewall]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//	(loop.go)
//
// Calls:
//   - firewall.Config.Ruleset (in firewall)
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
func (m *Module) Reconfigure(ctx context.Context, settings controller.ModuleConfig) error {
	cfg, ok := settings.(firewall.Config)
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
// nftables change watcher on daemon startup.
//
// Callstack: start > controller > [firewall] > nft
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - firewall.Config.Ruleset (in firewall)
//   - controller.WatchNFTChanges (nftwatch.go)
//   - handleNFTEvent (firewall.go)
//
// What it does:
//  1. Returns ErrModuleDisabled when firewall
//     ownership is not enabled.
//  2. Compiles the configured nftables ruleset.
//  3. Starts a background watcher for deletions
//     in owned nftables tables.
//
// Example:
//
//	With firewall ownership enabled, Init checks
//	the ruleset and starts the table monitor.
func (m *Module) Init(ctx context.Context, env *controller.Env) error {
	log := m.InitBase(env, "module", moduleName)
	if !m.cfg.Enabled {
		return fmt.Errorf("%w: firewall ownership is absent", controller.ErrModuleDisabled)
	}

	if _, err := m.cfg.Ruleset(); err != nil {
		return fmt.Errorf("compile firewall policy: %w", err)
	}

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(ctx, "firewall nft monitor panicked", "err", fmt.Sprint(recovered))
			}
		}()
		controller.WatchNFTChanges(
			ctx,
			log,
			controller.NFTWatchConfig{
				Name:       moduleName,
				MatchTable: ownedTable,
				RetryDelay: 0,
				OnMatch: func(event *nftables.MonitorEvent) {
					m.handleNFTEvent(ctx, log, event)
				},
			},
		)
	}()

	return nil
}

func ownedTable(table *nftables.Table) bool {
	if table == nil {
		return false
	}

	switch table.Family {
	case nftables.TableFamilyINet:
		return table.Name == firewall.FilterTableName || table.Name == firewall.MangleTableName
	case nftables.TableFamilyIPv4:
		return table.Name == firewall.NATTableName
	case nftables.TableFamilyUnspecified, nftables.TableFamilyIPv6,
		nftables.TableFamilyARP, nftables.TableFamilyNetdev,
		nftables.TableFamilyBridge:
		return false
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
//   - firewall.Config.Ruleset (in firewall)
//   - firewall.Apply (in firewall)
//   - firewall.Inspect (in firewall)
//   - publish (firewall.go)
//   - publishProtection (firewall.go)
//
// What it does:
//  1. Compiles the desired nftables ruleset.
//  2. Applies the ruleset to the kernel and
//     inspects the installed tables.
//  3. Publishes the ruleset outcome and ready
//     or not-ready protection to LiveState.
//
// Example:
//
//	After WAN ingress rules change, Reconcile
//	updates nftables and reports protection ready.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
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

	if err := nftbackend.Apply(ctx, desired); err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy apply failed", "err", err)

		return fmt.Errorf("apply firewall policy: %w", err)
	}

	if _, err := nftbackend.Inspect(ctx, desired); err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy inspection failed", "err", err)

		return fmt.Errorf("inspect firewall policy: %w", err)
	}

	protection = "ready"
	m.publish(desired.String(), nil)
	log.DebugContext(ctx, "firewall policy reconciled")

	return nil
}

// handleNFTEvent requests a reconcile when an
// owned nftables table or chain is deleted.
//
// Callstack: nft > watch > [firewall event] > loop
//
// Called by:
//
//	controller.WatchNFTChanges (nftwatch.go)
//
// Calls:
//   - controller.NFTEventDeletesTable (nftwatch.go)
//   - Env.RequestReconcile (loop.go)
//
// What it does:
//  1. Ignores nil events, event errors, and
//     non-deletion events.
//  2. Requests a reconcile pass when an owned
//     table or chain is removed.
func (m *Module) handleNFTEvent(
	ctx context.Context,
	log *slog.Logger,
	event *nftables.MonitorEvent,
) {
	if event == nil {
		return
	}

	if event.Error != nil {
		log.WarnContext(ctx, "firewall nft monitor event failed", "err", event.Error)

		return
	}

	if !controller.NFTEventDeletesTable(event, ownedTable) {
		return
	}

	log.InfoContext(ctx, "firewall table or chain deleted", "event_type", int(event.Type))
	if m.Env != nil && m.Env.RequestReconcile != nil {
		m.Env.RequestReconcile("firewall table or chain deleted")
	}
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

func init() {
	controller.Register(
		moduleName,
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return New(cfg)
		},
	)
}
