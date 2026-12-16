package ovs

// ifmgr reconciles Open vSwitch from the network document. When rules depend
// on WAN state, the module reads the current health and lease snapshot. The
// daemon's alert pass reports or clears reconciliation failures.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

const (
	moduleName            = "ovs"
	ovsSlowAlertKind      = "ovs_slow"
	portBackoffMultiplier = 2
)

var (
	errLoader            = errors.New("OVS requires a network document loader")
	errReconcileInterval = errors.New("OVS requires a positive daemon reconcile interval")
)

// Loader reads OVS settings from network documents.
type Loader func() (ovsconfig.Config, error)

// ModuleConfigName returns the registry key "ovs" for a WAN settings loader.
//
// ifmgr uses the key to select the constructor. It reads the network document
// later, when the module reconciles the bridge.
//
//	loader := ovs.Loader(func() (ovsconfig.Config, error) {
//		return networkload.LoadOVS(networkPath, schemaDir)
//	})
//	fmt.Println(loader.ModuleConfigName()) // ovs
func (Loader) ModuleConfigName() string { return moduleName }

// EqualSettings reports whether another module config is also an OVS loader.
//
// Reload compares module settings to detect changes that require a restart.
// Two function values never compare equal under reflection, so Loader treats
// any other Loader as equal while the module reads updated settings on each
// reconcile pass.
//
//	first := ovs.Loader(func() (ovsconfig.Config, error) { return ovsconfig.Config{}, nil })
//	second := ovs.Loader(func() (ovsconfig.Config, error) { return ovsconfig.Config{}, nil })
//	fmt.Println(first.EqualSettings(second)) // true
func (Loader) EqualSettings(other ifmgr.ModuleConfig) bool {
	_, ok := other.(Loader)

	return ok
}

type module struct {
	ifmgr.BaseModule

	load  Loader
	setup func(
		context.Context,
		ovsconfig.Config,
		map[string]wanstate.MemberHealth,
		bool,
		slowAlert,
	) error
	clock               clock.Clock
	lastError           error
	openFlowBlocked     bool
	slowWait            bool
	slowWaitTimeout     time.Duration
	bridge              string
	lastAlertKey        string
	monitor             *switchMonitor
	after               func(time.Duration) <-chan time.Time
	listen              func(monitorTarget, context.Context, func()) error
	rolledBack          *ovsconfig.Config
	rolledBackErr       error
	backoffConfig       *ovsconfig.Config
	backoffPorts        []ovsconfig.Port
	backoffBridgeAbsent bool
	backoffErr          error
	backoffWait         time.Duration
	backoffUntil        time.Time
}

type noForwardingImpactError struct {
	err error
}

func (e *noForwardingImpactError) Error() string { return e.err.Error() }

func (e *noForwardingImpactError) Unwrap() error { return e.err }

func (*noForwardingImpactError) ForwardingFailureImpact() forwardingready.State {
	return forwardingready.State{IPv4: false, IPv6: false}
}

type backoffRuleFailureError struct {
	backoffErr error
	joined     error
}

func (e *backoffRuleFailureError) Error() string { return e.joined.Error() }

func (e *backoffRuleFailureError) Unwrap() error { return e.joined }

func newModule(settings ifmgr.ModuleConfig) (*module, error) {
	load, ok := settings.(Loader)
	if !ok || load == nil {
		slog.Error(
			"OVS module received an invalid loader",
			"type",
			fmt.Sprintf("%T", settings),
			"err",
			errLoader,
		)

		return nil, errLoader
	}

	return &module{
		BaseModule:          ifmgr.NewBaseModule(moduleName),
		load:                load,
		setup:               setupMode,
		clock:               clock.Real{},
		lastError:           nil,
		openFlowBlocked:     false,
		slowWait:            false,
		slowWaitTimeout:     0,
		bridge:              "",
		lastAlertKey:        "",
		monitor:             nil,
		after:               time.After,
		listen:              monitorTarget.listen,
		rolledBack:          nil,
		rolledBackErr:       nil,
		backoffConfig:       nil,
		backoffPorts:        nil,
		backoffBridgeAbsent: false,
		backoffErr:          nil,
		backoffWait:         0,
		backoffUntil:        time.Time{},
	}, nil
}

func init() {
	ifmgr.Register(
		moduleName,
		func(settings ifmgr.ModuleConfig) (ifmgr.Module, error) {
			return newModule(settings)
		},
	)
}

func (m *module) Init(_ context.Context, env *ifmgr.Env) error {
	if env == nil || env.ReconcileInterval <= 0 {
		return errReconcileInterval
	}

	m.InitBase(env, "module", moduleName)

	return nil
}

func (m *module) Reconcile(ctx context.Context, log *slog.Logger) error {
	settings, err := m.load()
	if err == nil {
		err = m.reconcileLoaded(ctx, settings)
	}

	alertErr := err
	openFlowBlocked := err != nil
	if preserved, ok := errors.AsType[*noForwardingImpactError](err); ok {
		alertErr = preserved.err
		openFlowBlocked = false
	} else if failedWait, ok := errors.AsType[*backoffRuleFailureError](err); ok {
		alertErr = failedWait.backoffErr
	}

	m.Lock()
	m.lastError = alertErr
	m.openFlowBlocked = openFlowBlocked
	m.Unlock()
	if err != nil {
		log.ErrorContext(ctx, "OVS reconciliation failed", "err", err)

		return fmt.Errorf("reconcile OVS: %w", err)
	}

	return nil
}

func cloneOVSPorts(ports []ovsconfig.Port) []ovsconfig.Port {
	if ports == nil {
		return nil
	}

	cloned := make([]ovsconfig.Port, len(ports))
	for index, port := range ports {
		port.OFPortRequest = cloneOptionalInt(port.OFPortRequest)
		port.MTU = cloneOptionalInt(port.MTU)
		port.Options = slices.Clone(port.Options)
		cloned[index] = port
	}

	return cloned
}

func cloneOVSConfig(cfg ovsconfig.Config) ovsconfig.Config {
	cloned := cfg
	cloned.Ports = cloneOVSPorts(cfg.Ports)

	if cfg.OpenFlow != nil {
		openFlow := *cfg.OpenFlow
		openFlow.Mappings = maps.Clone(cfg.OpenFlow.Mappings)
		if cfg.OpenFlow.Flows != nil {
			openFlow.Flows = make([]ovsconfig.Flow, len(cfg.OpenFlow.Flows))
			for index, flow := range cfg.OpenFlow.Flows {
				flow.Match = slices.Clone(flow.Match)
				flow.Actions = slices.Clone(flow.Actions)
				flow.Condition = cloneCondition(flow.Condition)
				openFlow.Flows[index] = flow
			}
		}

		if cfg.OpenFlow.Groups != nil {
			openFlow.Groups = make([]ovsconfig.Group, len(cfg.OpenFlow.Groups))
			for index, group := range cfg.OpenFlow.Groups {
				if group.Buckets != nil {
					buckets := make([]ovsconfig.Bucket, len(group.Buckets))
					for bucketIndex, bucket := range group.Buckets {
						bucket.Actions = slices.Clone(bucket.Actions)
						bucket.Condition = cloneCondition(bucket.Condition)
						bucket.WatchGroup = cloneOptionalUint32(bucket.WatchGroup)
						bucket.Weight = cloneOptionalUint16(bucket.Weight)
						buckets[bucketIndex] = bucket
					}

					group.Buckets = buckets
				}

				openFlow.Groups[index] = group
			}
		}

		cloned.OpenFlow = &openFlow
	}

	return cloned
}

func cloneCondition(condition *ovsconfig.Condition) *ovsconfig.Condition {
	if condition == nil {
		return nil
	}

	copied := *condition

	return &copied
}

func cloneOptionalUint32(value *uint32) *uint32 {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func cloneOptionalUint16(value *uint16) *uint16 {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func hasLeaseValues(rules *ovsconfig.OpenFlowConfig) bool {
	if rules == nil {
		return false
	}

	for _, mapping := range rules.Mappings {
		if mapping.ExternalSource == config.PrefixDelegated {
			return true
		}
	}

	for _, flow := range rules.Flows {
		for _, entry := range flow.Match {
			if strings.Contains(entry.Value, "${") {
				return true
			}
		}

		if actionsUseLeases(flow.Actions) {
			return true
		}
	}

	for _, group := range rules.Groups {
		for _, bucket := range group.Buckets {
			if actionsUseLeases(bucket.Actions) {
				return true
			}
		}
	}

	return false
}

func actionsUseLeases(actions []ovsconfig.Action) bool {
	for _, action := range actions {
		if strings.Contains(action.Argument, "${") {
			return true
		}
	}

	return false
}

func (m *module) EvaluateAlerts(ctx context.Context, _ *slog.Logger, now time.Time) {
	m.Lock()
	defer m.Unlock()
	key := m.bridge
	if key == "" {
		key = moduleName
	}

	if m.lastAlertKey != "" && m.lastAlertKey != key {
		m.Env.Alerts.ResolveContext(
			ctx,
			now,
			"ovs_reconcile",
			m.lastAlertKey,
			"OVS configuration recovered",
		)
		m.Env.Alerts.ResolveContext(
			ctx,
			now,
			ovsSlowAlertKind,
			m.lastAlertKey,
			"OVS configuration apply completed",
		)
	}

	m.lastAlertKey = key
	if m.slowWait {
		m.Env.Alerts.NotifyContext(
			ctx,
			now,
			slog.LevelWarn,
			ovsSlowAlertKind,
			key,
			"OVS configuration apply exceeded startup timeout",
			slog.Duration("timeout", m.slowWaitTimeout),
		)
	} else {
		m.Env.Alerts.ResolveContext(
			ctx,
			now,
			ovsSlowAlertKind,
			key,
			"OVS configuration apply completed",
		)
	}

	if m.lastError != nil {
		m.Env.Alerts.NotifyContext(
			ctx,
			now,
			slog.LevelError,
			"ovs_reconcile",
			key,
			"OVS configuration failed",
			slog.Any("err", m.lastError),
		)

		return
	}

	m.Env.Alerts.ResolveContext(ctx, now, "ovs_reconcile", key, "OVS configuration recovered")
}

func (m *module) clearPortBackoffLocked() {
	m.backoffConfig = nil
	m.backoffPorts = nil
	m.backoffBridgeAbsent = false
	m.backoffErr = nil
	m.backoffWait = 0
	m.backoffUntil = time.Time{}
}

func (m *module) recordPortBackoffLocked(
	raw ovsconfig.Config,
	ports []ovsconfig.Port,
	bridgeAbsent bool,
	err error,
	now time.Time,
) {
	maxWait := time.Duration(raw.PortRetryMaxMillis) * time.Millisecond
	initial := m.Env.ReconcileInterval

	var wait time.Duration
	switch {
	case m.backoffWait <= 0:
		wait = min(initial, maxWait)
	case m.backoffWait >= maxWait || m.backoffWait > maxWait/portBackoffMultiplier:
		wait = maxWait
	default:
		wait = m.backoffWait * portBackoffMultiplier
	}

	m.backoffConfig = &raw
	m.backoffPorts = cloneOVSPorts(ports)
	m.backoffBridgeAbsent = bridgeAbsent
	m.backoffErr = err
	m.backoffWait = wait
	m.backoffUntil = now.Add(wait)
}

func (m *module) reconcileLoaded(ctx context.Context, settings ovsconfig.Config) error {
	now := m.clock.Now()

	m.Lock()
	m.bridge = settings.Bridge
	if m.rolledBack != nil && reflect.DeepEqual(*m.rolledBack, settings) {
		cached := m.rolledBackErr
		m.Unlock()

		return cached
	}

	m.rolledBack = nil
	m.rolledBackErr = nil

	if m.backoffConfig != nil && !reflect.DeepEqual(*m.backoffConfig, settings) {
		m.clearPortBackoffLocked()
	}

	if m.backoffConfig != nil && now.Before(m.backoffUntil) {
		cached := m.backoffErr
		activePorts := cloneOVSPorts(m.backoffPorts)
		bridgeAbsent := m.backoffBridgeAbsent
		m.Unlock()

		if bridgeAbsent || settings.OpenFlow == nil {
			return cached
		}

		active := settings
		active.Ports = activePorts
		if ruleErr := m.apply(ctx, active, true); ruleErr != nil {
			slog.WarnContext(
				ctx,
				"OVS rule update failed during port retry backoff",
				"bridge",
				settings.Bridge,
				"err",
				ruleErr,
			)

			return &backoffRuleFailureError{
				backoffErr: cached,
				joined:     errors.Join(cached, ruleErr),
			}
		}

		return &noForwardingImpactError{err: cached}
	}

	m.Unlock()

	raw := cloneOVSConfig(settings)
	err := m.apply(ctx, settings, false)
	if err == nil {
		m.Lock()
		m.clearPortBackoffLocked()
		m.Unlock()

		return nil
	}

	if _, ok := errors.AsType[*portRollbackError](err); ok {
		m.Lock()
		m.clearPortBackoffLocked()
		m.rolledBack = &raw
		m.rolledBackErr = err
		m.Unlock()

		return err
	}

	if backoff, ok := errors.AsType[*portBackoffError](err); ok {
		m.Lock()
		m.recordPortBackoffLocked(raw, backoff.ports, backoff.bridgeAbsent, err, m.clock.Now())
		m.Unlock()
	}

	return err
}

func (m *module) recordSlowWait(ctx context.Context, bridge string, timeout time.Duration) {
	key := bridge
	if key == "" {
		key = moduleName
	}

	m.Lock()
	m.slowWait = true
	m.slowWaitTimeout = timeout
	m.Unlock()

	slog.WarnContext(
		ctx,
		"OVS configuration apply exceeded startup timeout",
		"bridge",
		bridge,
		"timeout",
		timeout,
	)

	if m.Env != nil && m.Env.Alerts != nil {
		m.Env.Alerts.NotifyContext(
			ctx,
			m.clock.Now(),
			slog.LevelWarn,
			ovsSlowAlertKind,
			key,
			"OVS configuration apply exceeded startup timeout",
			slog.Duration("timeout", timeout),
		)
	}
}

func (m *module) clearSlowWait() {
	m.Lock()
	m.slowWait = false
	m.slowWaitTimeout = 0
	m.Unlock()
}

func (m *module) slowAlertFor(ctx context.Context, settings ovsconfig.Config) slowAlert {
	timeout := time.Duration(settings.TimeoutMillis) * time.Millisecond

	return slowAlert{
		after: m.after,
		onSlow: func() {
			m.recordSlowWait(ctx, settings.Bridge, timeout)
		},
	}
}

func (m *module) apply(ctx context.Context, settings ovsconfig.Config, skipPorts bool) error {
	defer m.clearSlowWait()

	alert := m.slowAlertFor(ctx, settings)
	monitor := m.configureMonitor(ctx, settings)
	var snapshot wanstate.Snapshot
	if m.Env.LiveState != nil {
		snapshot = m.Env.LiveState.Snapshot()
	}

	if monitor == nil {
		return m.setup(ctx, settings, snapshot.Health, skipPorts, alert)
	}

	generation, disconnected := monitor.begin()
	if disconnected {
		if m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile("reapply OpenFlow after switch loss")
		}

		return errMonitorDisconnected
	}

	if hasLeaseValues(settings.OpenFlow) {
		values := leaseValues{connections: snapshot.Connections, now: m.clock.Now()}
		rules, err := values.openFlow(ctx, *settings.OpenFlow)
		if err != nil {
			monitor.finish(generation, nil, false)

			return err
		}

		settings.OpenFlow = &rules
	}

	err := m.setup(ctx, settings, snapshot.Health, skipPorts, alert)
	monitor.finish(generation, snapshot.Health, err == nil)

	return err
}
