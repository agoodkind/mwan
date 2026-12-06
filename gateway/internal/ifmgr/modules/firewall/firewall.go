// Package firewall maintains the gateway-owned nftables tables.
package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"

	"goodkind.io/mwan/gateway/firewall"
	"goodkind.io/mwan/gateway/internal/ifmgr"
)

const moduleName = "firewall"

const destinationRefreshService = "mwan-update-att-pinned-dests.service"

// Module applies and inspects the configured gateway policy on each pass.
type Module struct {
	ifmgr.BaseModule
	cfg            firewall.Config
	refreshPending bool
}

// Reconfigure validates replacement firewall settings before accepting
// them. Disabling firewall ownership requires a daemon restart.
func (m *Module) Reconfigure(ctx context.Context, settings ifmgr.ModuleConfig) error {
	cfg, ok := settings.(firewall.Config)
	if !ok {
		m.Log.ErrorContext(
			ctx,
			"invalid module settings",
			"err",
			ifmgr.ErrReloadSettings,
			"type",
			fmt.Sprintf("%T", settings),
		)

		return fmt.Errorf("%w: firewall received %T", ifmgr.ErrReloadSettings, settings)
	}

	m.Lock()
	defer m.Unlock()
	if !cfg.Enabled {
		m.Log.WarnContext(ctx, "firewall ownership requires a restart")
		return fmt.Errorf("%w: firewall.enabled", ifmgr.ErrModuleDisabled)
	}

	if _, err := firewall.Compile(cfg); err != nil {
		m.Log.WarnContext(ctx, "invalid firewall policy", "err", err)
		return fmt.Errorf("compile firewall policy: %w", err)
	}

	m.cfg = cfg

	return nil
}

// Init validates the policy before the daemon starts reconciliation.
func (m *Module) Init(ctx context.Context, env *ifmgr.Env) error {
	log := m.InitBase(env, "module", moduleName)
	if !m.cfg.Enabled {
		return fmt.Errorf("%w: firewall ownership is absent", ifmgr.ErrModuleDisabled)
	}

	if _, err := firewall.Compile(m.cfg); err != nil {
		return fmt.Errorf("compile firewall policy: %w", err)
	}

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(ctx, "firewall nft monitor panicked", "err", fmt.Sprint(recovered))
			}
		}()
		m.watchNFTChanges(ctx, log)
	}()

	return nil
}

// Reconcile installs the full policy and confirms the kernel accepted it.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	defer m.Unlock()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare firewall forwarding change: %w", err)
	}

	protection := "not-ready"
	defer func() { m.publishProtection(protection) }()

	desired, err := firewall.Compile(m.cfg)
	if err != nil {
		m.publish(desired.String(), err)
		return fmt.Errorf("compile firewall policy: %w", err)
	}

	result, err := firewall.ApplyWithReport(ctx, desired)
	if err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy apply failed", "err", err)

		return fmt.Errorf("apply firewall policy: %w", err)
	}

	if len(result.CreatedSets) > 0 {
		m.refreshPending = true
	}

	if _, err := firewall.Inspect(ctx, desired); err != nil {
		m.publish(desired.String(), err)
		log.WarnContext(ctx, "firewall policy inspection failed", "err", err)

		return fmt.Errorf("inspect firewall policy: %w", err)
	}

	protection = "ready"
	if m.refreshPending {
		if err := requestDestinationRefresh(ctx, log); err != nil {
			m.publish(desired.String(), err)
			return fmt.Errorf("request destination refresh: %w", err)
		}

		m.refreshPending = false
	}

	m.publish(desired.String(), nil)
	log.DebugContext(ctx, "firewall policy reconciled")

	return nil
}

func requestDestinationRefresh(ctx context.Context, log *slog.Logger) error {
	// A synchronous start deadlocks reconciliation because the updater waits for daemon readiness.
	command := exec.CommandContext(
		ctx,
		"systemctl",
		"--no-block",
		"start",
		destinationRefreshService,
	)
	output, err := command.CombinedOutput()
	if err != nil {
		log.WarnContext(
			ctx,
			"destination refresh request failed",
			"service",
			destinationRefreshService,
			"err",
			err,
			"output",
			strings.TrimSpace(string(output)),
		)

		return fmt.Errorf(
			"start %s: %w: %s",
			destinationRefreshService,
			err,
			strings.TrimSpace(string(output)),
		)
	}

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

// New constructs the gateway module from the shared typed policy.
func New(cfg ifmgr.ModuleConfig) (ifmgr.Module, error) {
	var policy firewall.Config
	if cfg != nil {
		var ok bool
		policy, ok = cfg.(firewall.Config)
		if !ok {
			return nil, fmt.Errorf("firewall: invalid config type %T", cfg)
		}
	}

	// Only a pinned provider creates the destination sets that the refresh service fills.
	return &Module{
		BaseModule:     ifmgr.NewBaseModule(moduleName),
		cfg:            policy,
		refreshPending: policy.PinnedProvider != "",
	}, nil
}

func init() { ifmgr.Register(moduleName, New) }
