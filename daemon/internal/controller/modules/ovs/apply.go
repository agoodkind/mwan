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
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/daemon/internal/clock"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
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
// controller uses this key to find the OVS module constructor and reads the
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
func (Loader) EqualSettings(other controller.ModuleConfig) bool {
	_, ok := other.(Loader)

	return ok
}

type module struct {
	controller.BaseModule

	load  Loader
	setup func(
		context.Context,
		ovsconfig.Config,
		map[string]wanstate.MemberHealth,
		bool,
		slowAlert,
	) error
	readTunnelState         func(context.Context, ovsconfig.Config) (tunnelNeighborSnapshot, error)
	readRevReconfigure      func(context.Context, ovsconfig.Config) (uint64, error)
	readPreservedSwitch     func(context.Context, ovsconfig.Config) (bool, error)
	probeNeighbor           func(context.Context, string, int, netip.Addr) error
	clock                   clock.Clock
	lastError               error
	openFlowBlocked         bool
	hasApplied              bool
	hadAllHealthy           bool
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
	startupDeadline         time.Time
	startupRetryStop        func()
	startupRetryDeadline    time.Time
	startupRetrySeq         uint64
	startupSetupRan         bool
	lastFailedProbeEpoch    uint64
	tunnelState             tunnelNeighborSnapshot
	neighborProbes          map[neighborProbeKey]time.Time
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
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     m.clock.Now(),
				Level:   slog.LevelWarn,
				Kind:    ovsSlowAlertKind,
				Key:     key,
				Message: "OVS configuration apply exceeded startup timeout",
				Fields:  []slog.Attr{slog.Duration("timeout", timeout)},
			},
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

type refreshPlan struct {
	refreshTable0      bool
	checkedTunnelState bool
	nextTunnelState    tunnelNeighborSnapshot
	advanceFailedEpoch bool
}

type applyOutcome struct {
	err                error
	slowFired          bool
	deferred           bool
	deferUntil         time.Time
	checkedTunnelState bool
	nextTunnelState    tunnelNeighborSnapshot
	advanceFailedEpoch bool
}

func (p refreshPlan) outcome(err error, slowFired bool) applyOutcome {
	return applyOutcome{
		err:                err,
		slowFired:          slowFired,
		deferred:           false,
		deferUntil:         time.Time{},
		checkedTunnelState: p.checkedTunnelState,
		nextTunnelState:    p.nextTunnelState,
		advanceFailedEpoch: p.advanceFailedEpoch,
	}
}

func allHealthHealthy(health map[string]wanstate.MemberHealth) bool {
	if len(health) == 0 {
		return false
	}

	for _, member := range health {
		if member.Verdict != wanstate.HealthHealthy {
			return false
		}
	}

	return true
}

func (m *module) resetTunnelRefreshStateLocked() {
	var empty tunnelNeighborSnapshot

	m.tunnelState = empty
	m.hadAllHealthy = false
}

func (m *module) evaluateTable0Refresh(
	ctx context.Context,
	req reconcileRequest,
) refreshPlan {
	m.Lock()
	previouslyApplied := m.hasApplied
	shouldCheck := previouslyApplied && req.failedProbeEpoch > m.lastFailedProbeEpoch
	prevState := m.tunnelState
	hadAllHealthy := m.hadAllHealthy
	reader := m.readTunnelState
	m.Unlock()

	var empty tunnelNeighborSnapshot
	if !shouldCheck {
		return refreshPlan{
			refreshTable0:      false,
			checkedTunnelState: false,
			nextTunnelState:    empty,
			advanceFailedEpoch: true,
		}
	}

	if reader == nil {
		reader = readOVSTunnelState
	}

	snap, err := reader(ctx, req.settings)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"OVS tunnel neighbor state read failed",
			"bridge",
			req.settings.Bridge,
			"err",
			err,
		)

		return refreshPlan{
			refreshTable0:      false,
			checkedTunnelState: false,
			nextTunnelState:    empty,
			advanceFailedEpoch: false,
		}
	}

	if !snap.hasTunnels {
		return refreshPlan{
			refreshTable0:      false,
			checkedTunnelState: true,
			nextTunnelState:    snap,
			advanceFailedEpoch: true,
		}
	}

	refresh := shouldRefreshTable0(prevState, snap, hadAllHealthy)
	snap.initialized = true

	return refreshPlan{
		refreshTable0:      refresh,
		checkedTunnelState: true,
		nextTunnelState:    snap,
		advanceFailedEpoch: true,
	}
}

func failedApplyOutcome(err error, slowFired bool) applyOutcome {
	var empty tunnelNeighborSnapshot

	return applyOutcome{
		err:                err,
		slowFired:          slowFired,
		deferred:           false,
		deferUntil:         time.Time{},
		checkedTunnelState: false,
		nextTunnelState:    empty,
		advanceFailedEpoch: false,
	}
}

func deferredApplyOutcome(until time.Time) applyOutcome {
	var empty tunnelNeighborSnapshot

	return applyOutcome{
		err:                errApplyPending,
		slowFired:          false,
		deferred:           true,
		deferUntil:         until,
		checkedTunnelState: false,
		nextTunnelState:    empty,
		advanceFailedEpoch: false,
	}
}

func (m *module) finalizeTunnelRefreshPlan(
	ctx context.Context,
	settings ovsconfig.Config,
	plan refreshPlan,
	err error,
) refreshPlan {
	if err != nil || !plan.checkedTunnelState || !plan.nextTunnelState.hasTunnels {
		return plan
	}

	m.Lock()
	readRev := m.readRevReconfigure
	m.Unlock()

	if readRev == nil {
		return plan
	}

	postRev, revErr := readRev(ctx, settings)
	if revErr == nil && postRev > plan.nextTunnelState.revReconfigure {
		plan.nextTunnelState.revReconfigure = postRev
	} else if plan.refreshTable0 {
		plan.nextTunnelState.revReconfigure++
	}

	return plan
}

func (m *module) applyRequest(ctx context.Context, req reconcileRequest) applyOutcome {
	var slowFired atomic.Bool
	alert := m.slowAlertFor(ctx, req.settings, &slowFired)
	notifySlow := alert.once()
	alert.onSlow = notifySlow

	m.Lock()
	previouslyApplied := m.hasApplied
	m.Unlock()

	if m.shouldDeferStartupApply(ctx, req, previouslyApplied) {
		return deferredApplyOutcome(req.startupDeadline)
	}

	plan := m.evaluateTable0Refresh(ctx, req)

	setupCtx := withSetupState(
		ctx,
		&setupContextState{
			skipPorts:     req.skipPorts,
			loadSnapshot:  m.loadPendingSnapshot,
			saveSnapshot:  m.savePendingSnapshot,
			clearSnapshot: m.clearPendingSnapshot,
		},
	)
	appliedHealth := maps.Clone(req.snapshot.Health)

	if req.monitor == nil {
		settings := cloneOVSConfig(req.settings)
		if req.skipPorts {
			settings.Ports = cloneOVSPorts(req.restoredPorts)
		}

		err := m.setup(setupCtx, settings, appliedHealth, plan.refreshTable0, alert)
		if isTimeoutOrSocketClose(err) && notifySlow != nil {
			notifySlow()
		}

		plan = m.finalizeTunnelRefreshPlan(ctx, req.settings, plan, err)

		return plan.outcome(err, slowFired.Load())
	}

	return m.applyWithMonitor(
		setupCtx,
		req,
		appliedHealth,
		previouslyApplied,
		plan,
		alert,
		notifySlow,
		&slowFired,
	)
}

func (m *module) applyWithMonitor(
	setupCtx context.Context,
	req reconcileRequest,
	appliedHealth map[string]wanstate.MemberHealth,
	previouslyApplied bool,
	plan refreshPlan,
	alert slowAlert,
	notifySlow func(),
	slowFired *atomic.Bool,
) applyOutcome {
	monitor := req.monitor
	generation, disconnected, watch := monitor.begin()
	if disconnected {
		if m.Env != nil && m.Env.RequestReconcile != nil {
			m.Env.RequestReconcile("reapply OpenFlow after switch loss")
		}

		return failedApplyOutcome(errMonitorDisconnected, false)
	}

	settings, err := m.prepareRequestSettings(setupCtx, req)
	if err != nil {
		if !req.skipPorts || !previouslyApplied || !monitor.isAppliedFor(generation) {
			monitor.finish(generation, nil, false)
		}

		return failedApplyOutcome(err, false)
	}

	if watch != nil || monitor.target.bfd {
		err = setupWithAlert(
			setupCtx,
			settings,
			appliedHealth,
			plan.refreshTable0,
			watch.install,
			alert,
		)
	} else {
		err = m.setup(setupCtx, settings, appliedHealth, plan.refreshTable0, alert)
	}

	if isTimeoutOrSocketClose(err) {
		if notifySlow != nil {
			notifySlow()
		}

		if previouslyApplied && monitor.isAppliedFor(generation) {
			return failedApplyOutcome(err, slowFired.Load())
		}
	}

	if _, isRollback := errors.AsType[*portRollbackError](err); isRollback {
		if previouslyApplied && monitor.isAppliedFor(generation) {
			return failedApplyOutcome(err, slowFired.Load())
		}
	}

	monitor.finish(generation, appliedHealth, err == nil)
	plan = m.finalizeTunnelRefreshPlan(setupCtx, req.settings, plan, err)

	return plan.outcome(err, slowFired.Load())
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

	if previous != nil {
		m.resetTunnelRefreshStateLocked()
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
