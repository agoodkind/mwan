package ovs

// Request preparation clones OVS configuration, binds dynamic DHCP lease
// values, manages the persistent OpenFlow monitor, and executes bridge and
// bundle updates on the background worker.
//
// Example:
//
//	worker dequeues request -> binds ${dhcpv4:wan-a} -> runs setupWithAlert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

const (
	moduleName            = "ovs"
	ovsSlowAlertKind      = "ovs_slow"
	portBackoffMultiplier = 2
)

// Loader reads OVS settings from network documents.
type Loader func() (ovsconfig.Config, error)

// ModuleConfigName returns the registry key "ovs" for a WAN settings loader.
//
// ifmgr uses this key to find the OVS module constructor and reads the
// network document when reconciling the bridge.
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
// any other Loader as equal while each reconcile pass loads fresh settings.
//
//	empty := func() (ovsconfig.Config, error) {
//		return ovsconfig.Config{}, nil
//	}
//	first, second := ovs.Loader(empty), ovs.Loader(empty)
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
	clock                   clock.Clock
	lastError               error
	openFlowBlocked         bool
	hasApplied              bool
	slowWait                bool
	slowWaitTimeout         time.Duration
	bridge                  string
	lastAlertKey            string
	monitor                 *switchMonitor
	after                   func(time.Duration) <-chan time.Time
	retryAfter              func(time.Duration) (<-chan time.Time, func())
	listen                  listenFunc
	pendingSnapshot         *portSnapshot
	lastAppliedConfig       *ovsconfig.Config
	lastAppliedOpenFlow     *reconcileRequest
	rolledBack              *ovsconfig.Config
	rolledBackConfig        *ovsconfig.Config
	rolledBackErr           error
	rolledBackPorts         []ovsconfig.Port
	rolledBackCreatedBridge bool
	rolledBackWait          time.Duration
	rolledBackUntil         time.Time
	portRetryStop           func()
	portRetrySeq            uint64
	lastFailedProbeEpoch    uint64
	workerCancel            context.CancelFunc
	workerWake              chan struct{}
	workerDone              chan struct{}
	workerRunning           bool
	workerPending           *reconcileRequest
	workerActive            *reconcileRequest
	lastResult              *workerResult
}

func defaultRetryTimer(delay time.Duration) (<-chan time.Time, func()) {
	timer := time.NewTimer(delay)

	return timer.C, func() { timer.Stop() }
}

func cloneOpenFlowConfig(cfg *ovsconfig.OpenFlowConfig) *ovsconfig.OpenFlowConfig {
	if cfg == nil {
		return nil
	}

	openFlow := *cfg
	openFlow.Mappings = maps.Clone(cfg.Mappings)
	if cfg.Flows != nil {
		openFlow.Flows = make([]ovsconfig.Flow, len(cfg.Flows))
		for index, flow := range cfg.Flows {
			flow.Match = slices.Clone(flow.Match)
			flow.Actions = slices.Clone(flow.Actions)
			flow.Condition = cloneCondition(flow.Condition)
			openFlow.Flows[index] = flow
		}
	}

	if cfg.Groups != nil {
		openFlow.Groups = make([]ovsconfig.Group, len(cfg.Groups))
		for index, group := range cfg.Groups {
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

	return &openFlow
}

func cloneOVSConfig(cfg ovsconfig.Config) ovsconfig.Config {
	cloned := cfg
	cloned.Ports = cloneOVSPorts(cfg.Ports)
	cloned.OpenFlow = cloneOpenFlowConfig(cfg.OpenFlow)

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

func (m *module) slowAlertFor(
	ctx context.Context,
	settings ovsconfig.Config,
	fired *atomic.Bool,
) slowAlert {
	timeout := time.Duration(settings.TimeoutMillis) * time.Millisecond

	return slowAlert{
		after: m.after,
		onSlow: func() {
			fired.Store(true)
			m.recordSlowWait(ctx, settings.Bridge, timeout)
		},
	}
}

func (m *module) bindOpenFlowLeases(
	ctx context.Context,
	openFlow *ovsconfig.OpenFlowConfig,
	req reconcileRequest,
) (*ovsconfig.OpenFlowConfig, error) {
	if openFlow == nil || !hasLeaseValues(openFlow) {
		return openFlow, nil
	}

	evaluatedAt := req.leaseEvaluatedAt
	if evaluatedAt.IsZero() {
		evaluatedAt = m.clock.Now()
	}

	values := leaseValues{connections: req.snapshot.Connections, now: evaluatedAt}
	rules, err := values.openFlow(ctx, *openFlow)
	if err != nil {
		return nil, err
	}

	return &rules, nil
}

func (m *module) prepareRequestSettings(
	ctx context.Context,
	req reconcileRequest,
) (ovsconfig.Config, error) {
	settings := cloneOVSConfig(req.settings)
	if req.skipPorts {
		settings.Ports = cloneOVSPorts(req.restoredPorts)
		if req.fallbackOpenFlow != nil && errors.Is(req.fallbackReason, errOpenFlowRejected) {
			settings.OpenFlow = cloneOpenFlowConfig(req.fallbackOpenFlow)
		}
	}

	bound, err := m.bindOpenFlowLeases(ctx, settings.OpenFlow, req)
	if err != nil {
		if req.skipPorts && req.fallbackOpenFlow != nil {
			fallback, fallbackErr := m.bindOpenFlowLeases(
				ctx,
				cloneOpenFlowConfig(req.fallbackOpenFlow),
				req,
			)
			if fallbackErr == nil {
				settings.OpenFlow = fallback

				return settings, nil
			}
		}

		return settings, err
	}

	settings.OpenFlow = bound
	if req.skipPorts && req.fallbackOpenFlow != nil {
		if validateErr := validateExpressions(ctx, settings); validateErr != nil {
			fallback, fallbackErr := m.bindOpenFlowLeases(
				ctx,
				cloneOpenFlowConfig(req.fallbackOpenFlow),
				req,
			)
			if fallbackErr != nil {
				return settings, fallbackErr
			}

			settings.OpenFlow = fallback
		}
	}

	return settings, nil
}

func (m *module) applyRequest(ctx context.Context, req reconcileRequest) (error, bool) {
	var slowFired atomic.Bool
	alert := m.slowAlertFor(ctx, req.settings, &slowFired)
	notifySlow := alert.once()
	alert.onSlow = notifySlow

	m.Lock()
	previouslyApplied := m.hasApplied
	// A failed ISP health check triggers one atomic table-0 rule refresh to
	// clear a stuck NVIDIA OVS tunnel drop entry.
	refreshTable0 := req.failedProbeEpoch > m.lastFailedProbeEpoch
	m.Unlock()

	setupCtx := withSetupState(
		ctx,
		&setupContextState{
			skipPorts:     req.skipPorts,
			loadSnapshot:  m.loadPendingSnapshot,
			saveSnapshot:  m.savePendingSnapshot,
			clearSnapshot: m.clearPendingSnapshot,
		},
	)
	snapshot := req.snapshot
	appliedHealth := maps.Clone(snapshot.Health)
	monitor := req.monitor

	if monitor == nil {
		settings := cloneOVSConfig(req.settings)
		if req.skipPorts {
			settings.Ports = cloneOVSPorts(req.restoredPorts)
		}

		err := m.setup(setupCtx, settings, appliedHealth, refreshTable0, alert)
		if isTimeoutOrSocketClose(err) && notifySlow != nil {
			notifySlow()
		}

		return err, slowFired.Load()
	}

	generation, disconnected, watch := monitor.begin()
	if disconnected {
		if m.Env != nil && m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile("reapply OpenFlow after switch loss")
		}

		return errMonitorDisconnected, false
	}

	settings, err := m.prepareRequestSettings(setupCtx, req)
	if err != nil {
		if !req.skipPorts || !previouslyApplied || !monitor.isAppliedFor(generation) {
			monitor.finish(generation, nil, false)
		}

		return err, false
	}

	if watch != nil || monitor.target.bfd {
		err = setupWithAlert(setupCtx, settings, appliedHealth, refreshTable0, watch.install, alert)
	} else {
		err = m.setup(setupCtx, settings, appliedHealth, refreshTable0, alert)
	}

	if isTimeoutOrSocketClose(err) {
		if notifySlow != nil {
			notifySlow()
		}

		if previouslyApplied && monitor.isAppliedFor(generation) {
			return err, slowFired.Load()
		}
	}

	if _, isRollback := errors.AsType[*portRollbackError](err); isRollback {
		if previouslyApplied && monitor.isAppliedFor(generation) {
			return err, slowFired.Load()
		}
	}

	monitor.finish(generation, appliedHealth, err == nil)

	return err, slowFired.Load()
}

// Reconcile and Shutdown run serially in the daemon. The monitor worker uses
// its own mutex for connection transitions without waiting for reconcile.
func (m *module) configureMonitor(
	parent context.Context,
	settings ovsconfig.Config,
) *switchMonitor {
	var target monitorTarget
	if settings.OpenFlow != nil {
		timeout := time.Duration(settings.OpenFlow.UpdateTimeoutMillis) * time.Millisecond
		poll := time.Duration(settings.StatusPollMillis) * time.Millisecond
		reconnectMax := time.Duration(settings.OpenFlow.ReconnectMaxMillis) * time.Millisecond
		target = monitorTarget{
			database:     settings.Socket,
			bridge:       settings.Bridge,
			socket:       settings.OpenFlow.Socket,
			timeout:      timeout,
			pollInterval: poll,
			reconnectMax: reconnectMax,
			translations: len(referencedMappings(settings.OpenFlow)) != 0,
			bfd:          hasBFD(settings.Ports),
		}
	}

	m.Lock()
	previous := m.monitor
	if previous != nil && previous.target == target {
		select {
		case <-previous.done:
		default:
			m.Unlock()

			return previous
		}
	}

	m.monitor = nil
	m.Unlock()
	if previous != nil {
		previous.cancel()
		<-previous.done
	}

	if settings.OpenFlow == nil {
		return nil
	}

	ctx, cancel := context.WithCancel(parent)
	monitor := new(switchMonitor)
	monitor.target = target
	monitor.cancel = cancel
	monitor.done = make(chan struct{})
	m.Lock()
	m.monitor = monitor
	m.Unlock()
	go func() {
		defer close(monitor.done)
		defer func() {
			if recovered := recover(); recovered != nil {
				monitor.transition(false, nil)
				m.Log.ErrorContext(ctx, "OpenFlow monitor panicked", "err", fmt.Sprint(recovered))
				if m.Env.RequestReconcile != nil {
					m.Env.RequestReconcile("OpenFlow monitor stopped")
				}
			}
		}()

		monitor.run(ctx, m.Env.RequestReconcile, m.after, m.listen)
	}()

	return monitor
}
