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

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/controller"
)

const moduleName = "firewall"

var errInvalidConfigType = errors.New("firewall: invalid config type")

// Module applies and inspects the configured gateway policy on each pass.
type Module struct {
	controller.BaseModule

	cfg firewall.Config
}

// New constructs the firewall controller module during Controller.New from
// the firewall.Config entry in Config.ModuleConfigs.
//
// Passing a nil cfg leaves the module disabled until Init returns
// controller.ErrModuleDisabled. Passing any non-nil value other than
// firewall.Config returns an error wrapping errInvalidConfigType without
// modifying nftables state.
//
// Example:
//
//	Valid firewall.Config: prepares Module to compile and apply nftables
//	Nil config:            creates a dormant Module disabled during Init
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
	}, nil
}

// Reconfigure validates replacement firewall settings before accepting them.
//
// Disabling firewall ownership requires a daemon restart and returns
// ErrModuleDisabled. Invalid rulesets fail compilation before replacing cfg.
//
// Example:
//
//	Input:  reloaded firewall.Config updating WAN ingress rules on enatt0
//	Output: m.cfg updates so next Reconcile installs the new ruleset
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

// Init validates the policy before the daemon starts reconciliation.
//
// When Enabled is false, Init returns ErrModuleDisabled. Otherwise it
// compiles Ruleset and starts the background nftables change monitor.
//
// Example:
//
//	Input:  startup with firewall ownership enabled and valid ruleset
//	Output: nft monitor starts and prepares for initial Reconcile pass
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
		return table.Name == "filter" || table.Name == "mangle"
	case nftables.TableFamilyIPv4:
		return table.Name == "nat"
	case nftables.TableFamilyUnspecified, nftables.TableFamilyIPv6,
		nftables.TableFamilyARP, nftables.TableFamilyNetdev,
		nftables.TableFamilyBridge:
		return false
	default:
		return false
	}
}

// Reconcile installs the full firewall policy and confirms the kernel accepted
// the updated ruleset.
//
// It checks ctx cancellation, compiles the desired nftables ruleset, and
// publishes protection status when the reconcile pass finishes.
//
// Example:
//
//	Input:  reconcile pass after firewall config updates WAN ingress rules
//	Output: kernel nftables table updated and protection published as ready
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	defer m.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare firewall forwarding change: %w", err)
	}

	protection := "not-ready"
	defer func() { m.publishProtection(protection) }()

	desired, err := m.cfg.Ruleset()
	if err != nil {
		m.publish(desired.String(), err)

		return fmt.Errorf("compile firewall policy: %w", err)
	}

	if err := firewall.Apply(ctx, desired); err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy apply failed", "err", err)

		return fmt.Errorf("apply firewall policy: %w", err)
	}

	if _, err := firewall.Inspect(ctx, desired); err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy inspection failed", "err", err)

		return fmt.Errorf("inspect firewall policy: %w", err)
	}

	protection = "ready"
	m.publish(desired.String(), nil)
	log.DebugContext(ctx, "firewall policy reconciled")

	return nil
}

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
