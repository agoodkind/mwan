package ovs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"sync"
	"time"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

var (
	errLoaderRequired = errors.New("OVS requires a network document loader")
	errOpenFlowClient = errors.New("OVS requires an OpenFlow client backend")
)

// Module reconciles Open vSwitch state from the network document behind
// explicit core/ovs backend interfaces.
type Module struct {
	controller.BaseModule

	load Loader
	deps Dependencies

	mu            sync.Mutex
	appliedHealth map[string]wanstate.MemberHealth
	outcome       ApplyOutcome
	omitted       []OmittedRule
	hasApplied    bool
	lastError     error
}

var (
	_ controller.Module            = (*Module)(nil)
	_ controller.ModuleReconfigure = (*Module)(nil)
	_ controller.ModuleShutdown    = (*Module)(nil)
)

// NewModule constructs an OVS controller module wired to deps.
//
// Callstack: start > daemon > [OVS module] > controller
//
// Called by:
//
//	dataplane/ovs registration constructor
//
// What it does:
//  1. Validates that settings is a non-nil Loader.
//  2. Stores deps so runtime reconciliation uses
//     the injected backends without importing them.
//
// Example:
//
//	NewModule(loader, deps) returns a Module ready
//	to register under module name "ovs".
func NewModule(settings controller.ModuleConfig, deps Dependencies) (*Module, error) {
	load, ok := settings.(Loader)
	if !ok || load == nil {
		slog.Error(
			"OVS module received an invalid loader",
			"type",
			fmt.Sprintf("%T", settings),
			"err",
			errLoaderRequired,
		)

		return nil, errLoaderRequired
	}

	return &Module{
		BaseModule:    controller.NewBaseModule(ModuleName),
		load:          load,
		deps:          deps,
		mu:            sync.Mutex{},
		appliedHealth: nil,
		outcome:       ApplyOutcomeUnknown,
		omitted:       nil,
		hasApplied:    false,
		lastError:     nil,
	}, nil
}

// Init attaches the controller environment to the OVS module.
//
// Example:
//
//	Controller calls Init during daemon startup before the first Reconcile.
func (m *Module) Init(_ context.Context, env *controller.Env) error {
	m.Env = env
	if env != nil {
		m.Log = env.Log
	}

	return nil
}

// Reconfigure updates the active network document loader on reload.
//
// Example:
//
//	On SIGHUP, Reconfigure replaces the loader closure used by Reconcile.
func (m *Module) Reconfigure(_ context.Context, settings controller.ModuleConfig) error {
	load, ok := settings.(Loader)
	if !ok || load == nil {
		return errLoaderRequired
	}

	m.mu.Lock()
	m.load = load
	m.mu.Unlock()

	return nil
}

// Reconcile loads OVS settings, binds live WAN values, and installs rules
// through the injected OpenFlowClient backend.
//
// Example:
//
//	After wan-a health flips to unhealthy, Reconcile compiles updated rules
//	and records ApplyOutcomeApplied when OpenFlowClient succeeds.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.mu.Lock()
	load := m.load
	openFlow := m.deps.OpenFlow
	links := m.deps.Links
	clk := m.deps.Clock
	m.mu.Unlock()

	if load == nil {
		return errLoaderRequired
	}

	if openFlow == nil {
		return errOpenFlowClient
	}

	settings, err := load()
	if err != nil {
		return fmt.Errorf("load OVS settings: %w", err)
	}

	var snapshot wanstate.Snapshot
	if m.Env != nil && m.Env.LiveState != nil {
		snapshot = m.Env.LiveState.Snapshot()
	}

	now := time.Now()
	if clk != nil {
		now = clk.Now()
	}

	var lookupLocalMAC func(string) (net.HardwareAddr, error)
	if links != nil {
		lookupLocalMAC = links.LookupLocalMAC
	}

	var omitted []OmittedRule
	if settings.OpenFlow != nil {
		expanded, _ := ExpandForEachRouteFlows(ctx, settings.OpenFlow, snapshot)
		bound, nextOmitted, bindErr := BindOpenFlow(
			ctx,
			*expanded,
			snapshot.Connections,
			now,
			lookupLocalMAC,
		)
		if bindErr != nil {
			m.recordFailure(bindErr)
			if log != nil {
				log.WarnContext(ctx, "OVS OpenFlow lease binding failed", "err", bindErr)
			}

			return fmt.Errorf("bind OpenFlow values: %w", bindErr)
		}

		settings.OpenFlow = &bound
		omitted = nextOmitted
	}

	applyErr := openFlow.ApplyRules(ctx, settings, snapshot.Health, true)
	if applyErr != nil {
		m.recordFailure(applyErr)
		if log != nil {
			log.WarnContext(ctx, "OVS OpenFlow apply failed", "err", applyErr)
		}

		return fmt.Errorf("apply OpenFlow rules: %w", applyErr)
	}

	m.mu.Lock()
	m.appliedHealth = maps.Clone(snapshot.Health)
	m.outcome = ApplyOutcomeApplied
	m.omitted = omitted
	m.hasApplied = true
	m.lastError = nil
	m.mu.Unlock()

	return nil
}

// Shutdown closes any owned DBClient connection on daemon exit.
//
// Example:
//
//	Daemon shutdown calls Shutdown so OVSDB sockets release cleanly.
func (m *Module) Shutdown(_ context.Context, _ *slog.Logger) error {
	m.mu.Lock()
	db := m.deps.DB
	m.deps.DB = nil
	m.mu.Unlock()

	if db != nil {
		db.Close()
	}

	return nil
}

// OpenFlowOutcome returns the member health snapshot and outcome from the
// last OpenFlow apply attempt.
//
// Example:
//
//	Readiness checks call OpenFlowOutcome to verify active forwarding.
func (m *Module) OpenFlowOutcome() (map[string]wanstate.MemberHealth, ApplyOutcome) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return maps.Clone(m.appliedHealth), m.outcome
}

// OpenFlowApplied reports the last applied health snapshot and whether
// forwarding rules are active.
//
// Example:
//
//	Returns (health, true) after a confirmed ApplyRules call.
func (m *Module) OpenFlowApplied() (map[string]wanstate.MemberHealth, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return maps.Clone(m.appliedHealth), m.outcome.ForwardingActive()
}

// OmittedRules returns rules omitted during the last OpenFlow bind pass.
//
// Example:
//
//	When DHCPv6-PD is still pending, returns the omitted IPv6 rule entries.
func (m *Module) OmittedRules() []OmittedRule {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]OmittedRule(nil), m.omitted...)
}

// InitialApplyPending reports whether the first apply has not completed.
//
// Example:
//
//	Returns true before the first Reconcile finishes.
func (m *Module) InitialApplyPending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	return PendingSnapshot{
		HasApplied:    m.hasApplied,
		HasLastResult: false,
		HasRolledBack: false,
		HasLastError:  m.lastError != nil,
		MonitorLost:   false,
		WorkerRunning: false,
		WorkerQueued:  false,
	}.InitialApplyPending()
}

// ValidateSample checks static config placeholder and cookie invariants
// before backend OpenFlow compilation runs.
//
// Example:
//
//	mwan-daemon check-network calls SampleConfig/ValidateSample on reload.
func ValidateSample(ctx context.Context, settings ovsconfig.Config) (ovsconfig.Config, error) {
	return SampleConfig(ctx, settings)
}

func (m *Module) recordFailure(err error) {
	m.mu.Lock()
	m.lastError = err
	m.mu.Unlock()
}
