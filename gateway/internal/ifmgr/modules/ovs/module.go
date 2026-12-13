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
	"sync/atomic"
	"time"

	"goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/config"
	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/ifmgr"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

const (
	moduleName       = "ovs"
	ovsSlowAlertKind = "ovs_slow"
)

var (
	errLoader            = errors.New("OVS requires a network document loader")
	errReconcileInterval = errors.New("OVS requires a positive daemon reconcile interval")
	errApplyPending      = errors.New("OVS configuration apply in progress")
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
	clock                clock.Clock
	lastError            error
	openFlowBlocked      bool
	hasApplied           bool
	slowWait             bool
	slowWaitTimeout      time.Duration
	bridge               string
	lastAlertKey         string
	monitor              *switchMonitor
	after                func(time.Duration) <-chan time.Time
	listen               listenFunc
	rolledBack           *ovsconfig.Config
	rolledBackErr        error
	lastFailedProbeEpoch uint64
	workerCancel         context.CancelFunc
	workerWake           chan struct{}
	workerDone           chan struct{}
	workerRunning        bool
	workerPending        *reconcileRequest
	workerActive         *reconcileRequest
	lastResult           *workerResult
}

type noForwardingImpactError struct {
	err error
}

func (e *noForwardingImpactError) Error() string { return e.err.Error() }

func (e *noForwardingImpactError) Unwrap() error { return e.err }

func (*noForwardingImpactError) ForwardingFailureImpact() forwardingready.State {
	return forwardingready.State{IPv4: false, IPv6: false}
}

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
		BaseModule:           ifmgr.NewBaseModule(moduleName),
		load:                 load,
		setup:                setupMode,
		clock:                clock.Real{},
		lastError:            nil,
		openFlowBlocked:      false,
		hasApplied:           false,
		slowWait:             false,
		slowWaitTimeout:      0,
		bridge:               "",
		lastAlertKey:         "",
		monitor:              nil,
		after:                time.After,
		listen:               monitorTarget.listen,
		rolledBack:           nil,
		rolledBackErr:        nil,
		lastFailedProbeEpoch: 0,
		workerCancel:         nil,
		workerWake:           nil,
		workerDone:           nil,
		workerRunning:        false,
		workerPending:        nil,
		workerActive:         nil,
		lastResult:           nil,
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

func (m *module) Init(ctx context.Context, env *ifmgr.Env) error {
	if env == nil || env.ReconcileInterval <= 0 {
		return errReconcileInterval
	}

	m.InitBase(env, "module", moduleName)
	if env.LiveState != nil {
		env.LiveState.SetFailedProbeListener(func() {
			if env.RequestReconcile != nil {
				env.RequestReconcile("health probe cycle failed")
			}
		})
	}

	m.startWorker(ctx)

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
	}

	m.Lock()
	if !errors.Is(err, errApplyPending) {
		m.lastError = alertErr
	}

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
		if port.BFD != nil {
			bfdCopy := *port.BFD
			port.BFD = &bfdCopy
		}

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

func (m *module) classifyReconcileError(err error, currentlyApplied bool) error {
	if currentlyApplied && isTimeoutOrSocketClose(err) {
		return &noForwardingImpactError{err: err}
	}

	return err
}

func (m *module) buildReconcileRequest(
	ctx context.Context,
	settings ovsconfig.Config,
) (reconcileRequest, bool, bool) {
	monitor := m.configureMonitor(ctx, settings)

	var snapshot wanstate.Snapshot
	if m.Env != nil && m.Env.LiveState != nil {
		snapshot = cloneSnapshotForWorker(m.Env.LiveState.Snapshot())
	}

	var monitorGen, watchRev uint64
	var monitorConnected, monitorLost, monitorApplied bool
	if monitor != nil {
		monitorGen, monitorConnected, monitorLost, monitorApplied, watchRev = monitor.status()
	}

	var leaseEvaluatedAt time.Time
	var leases map[string]resolvedConnectionLeases
	if hasLeaseValues(settings.OpenFlow) {
		leaseEvaluatedAt = m.clock.Now()
		leases = resolveLeaseSnapshot(snapshot.Connections, leaseEvaluatedAt)
	}

	req := reconcileRequest{
		settings:         cloneOVSConfig(settings),
		snapshot:         snapshot,
		leaseEvaluatedAt: leaseEvaluatedAt,
		leases:           leases,
		failedProbeEpoch: snapshot.FailedProbeEpoch,
		monitor:          monitor,
		monitorGen:       monitorGen,
		watchRev:         watchRev,
		hasMonitor:       monitor != nil,
	}
	monitorReady := monitor == nil || (monitorConnected && !monitorLost && monitorApplied)

	return req, monitorReady, monitorLost
}

func (m *module) completedResultLocked(
	req reconcileRequest,
	currentlyApplied bool,
) (error, bool) {
	if m.workerRunning || m.workerPending != nil || m.lastResult == nil ||
		!m.lastResult.request.matches(req) {
		return nil, false
	}

	if m.lastResult.err == nil && currentlyApplied &&
		req.failedProbeEpoch <= m.lastFailedProbeEpoch {
		m.lastResult.consumed = true

		return nil, true
	}

	if m.lastResult.err != nil && !m.lastResult.consumed {
		resultErr := m.lastResult.err
		m.lastResult.consumed = true

		return m.classifyReconcileError(resultErr, currentlyApplied), true
	}

	return nil, false
}

func (m *module) enqueueRequestLocked(req reconcileRequest) {
	if m.workerRunning && m.workerPending == nil && m.workerActive != nil &&
		m.workerActive.matches(req) {
		return
	}

	if m.workerPending != nil && m.workerPending.matches(req) {
		return
	}

	copied := req
	m.workerPending = &copied
	m.wakeWorkerLocked()
}

func pendingReconcileError(
	currentlyApplied bool,
	monitorLost bool,
	priorErr error,
) error {
	if currentlyApplied {
		if priorErr != nil && isTimeoutOrSocketClose(priorErr) {
			return &noForwardingImpactError{err: priorErr}
		}

		return nil
	}

	if monitorLost {
		return errMonitorDisconnected
	}

	if priorErr != nil && !errors.Is(priorErr, context.Canceled) {
		return priorErr
	}

	return errApplyPending
}

func (m *module) reconcileLoaded(ctx context.Context, settings ovsconfig.Config) error {
	req, monitorReady, monitorLost := m.buildReconcileRequest(ctx, settings)

	m.Lock()
	m.bridge = settings.Bridge
	if m.rolledBack != nil && reflect.DeepEqual(*m.rolledBack, settings) {
		cached := m.rolledBackErr
		m.Unlock()

		return cached
	}

	m.rolledBack = nil
	m.rolledBackErr = nil

	currentlyApplied := m.hasApplied && monitorReady
	if resultErr, done := m.completedResultLocked(req, currentlyApplied); done {
		m.Unlock()

		return resultErr
	}

	m.enqueueRequestLocked(req)

	var priorErr error
	if m.lastResult != nil {
		priorErr = m.lastResult.err
	}

	m.Unlock()

	return pendingReconcileError(currentlyApplied, monitorLost, priorErr)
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

func (m *module) applyRequest(ctx context.Context, req reconcileRequest) (error, bool) {
	var slowFired atomic.Bool
	alert := m.slowAlertFor(ctx, req.settings, &slowFired)
	notifySlow := alert.once()
	alert.onSlow = notifySlow

	m.Lock()
	previouslyApplied := m.hasApplied
	// A failed ISP health check triggers one atomic table-0 rule refresh to clear
	// a stuck NVIDIA OVS tunnel drop entry.
	refreshTable0 := req.failedProbeEpoch > m.lastFailedProbeEpoch
	m.Unlock()

	settings := cloneOVSConfig(req.settings)
	snapshot := req.snapshot
	appliedHealth := maps.Clone(snapshot.Health)
	monitor := req.monitor

	if monitor == nil {
		err := m.setup(ctx, settings, appliedHealth, refreshTable0, alert)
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

	if hasLeaseValues(settings.OpenFlow) {
		evaluatedAt := req.leaseEvaluatedAt
		if evaluatedAt.IsZero() {
			evaluatedAt = m.clock.Now()
		}

		values := leaseValues{connections: snapshot.Connections, now: evaluatedAt}
		rules, err := values.openFlow(ctx, *settings.OpenFlow)
		if err != nil {
			monitor.finish(generation, nil, false)

			return err, false
		}

		settings.OpenFlow = &rules
	}

	var err error
	if watch != nil || monitor.target.bfd {
		err = setupWithAlert(ctx, settings, appliedHealth, refreshTable0, watch.install, alert)
	} else {
		err = m.setup(ctx, settings, appliedHealth, refreshTable0, alert)
	}

	if isTimeoutOrSocketClose(err) {
		if notifySlow != nil {
			notifySlow()
		}

		if previouslyApplied && monitor.isAppliedFor(generation) {
			return err, slowFired.Load()
		}
	}

	monitor.finish(generation, appliedHealth, err == nil)

	return err, slowFired.Load()
}
