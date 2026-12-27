package ovs

// controller reconciles Open vSwitch from the network document. When rules depend
// on WAN state, the module reads the current health and lease snapshot. The
// daemon's alert pass reports or clears reconciliation failures.
//
// Example:
//
//	health probe marks wan-a unhealthy -> Reconcile queues updated group bundle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
	"goodkind.io/mwan/daemon/internal/forwarding"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

var (
	errLoader            = errors.New("OVS requires a network document loader")
	errReconcileInterval = errors.New("OVS requires a positive daemon reconcile interval")
	errApplyPending      = errors.New("OVS configuration apply in progress")
)

type noForwardingImpactError struct {
	err error
}

func (e *noForwardingImpactError) Error() string { return e.err.Error() }

func (e *noForwardingImpactError) Unwrap() error { return e.err }

func (*noForwardingImpactError) ForwardingFailureImpact() forwarding.State {
	return forwarding.State{IPv4: false, IPv6: false}
}

type backoffRuleFailureError struct {
	backoffErr error
	joined     error
}

func (e *backoffRuleFailureError) Error() string { return e.joined.Error() }

func (e *backoffRuleFailureError) Unwrap() error { return e.joined }

func newModule(settings controller.ModuleConfig) (*module, error) {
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
		BaseModule:              controller.NewBaseModule(moduleName),
		load:                    load,
		setup:                   setupMode,
		connectDB:               connect,
		ovsdbMu:                 sync.Mutex{},
		ovsdbSocket:             "",
		ovsdbClient:             databaseClient{Client: nil, shared: false, watcher: nil},
		subscribeNeigh:          nil,
		subscribeLink:           nil,
		lookupLocalMAC:          lookupLinuxLocalMAC,
		readTunnelNeighbors:     readOVSTunnelNeighbors,
		readPreservedSwitch:     readOVSPreservedSwitch,
		probeNeighbor:           netif.ProbeNeighbor,
		lastError:               nil,
		openFlowBlocked:         false,
		hasApplied:              false,
		applyOutcome:            ApplyOutcomeUnknown,
		hasOVSTunnelMACs:        false,
		lastOVSTunnelMACs:       nil,
		slowWait:                false,
		slowWaitTimeout:         0,
		startupTimeoutExceeded:  false,
		startupTimeout:          0,
		omittedRules:            nil,
		routeConflicts:          nil,
		pendingCTFlush:          nil,
		ctFlushErr:              nil,
		trapReconciler:          packettrap.NewReconciler(),
		trapErr:                 nil,
		activeTraps:             nil,
		bridge:                  "",
		lastAlertKey:            "",
		monitor:                 nil,
		retiringMonitorDone:     nil,
		after:                   time.After,
		listen:                  monitorTarget.listen,
		pendingSnapshot:         nil,
		lastAppliedConfig:       nil,
		lastAppliedOpenFlow:     nil,
		rolledBack:              nil,
		rolledBackConfig:        nil,
		rolledBackErr:           nil,
		rolledBackPorts:         nil,
		rolledBackCreatedBridge: false,
		rolledBackWait:          0,
		rolledBackUntil:         time.Time{},
		portRetryStop:           nil,
		portRetrySeq:            0,
		startupDeadline:         time.Time{},
		startupRetryStop:        nil,
		startupRetryDeadline:    time.Time{},
		startupRetrySeq:         0,
		startupSetupRan:         false,
		neighborTracker:         newNeighborTracker(),
		neighborRefreshSeq:      0,
		lastNeighborRefreshSeq:  0,
		table0RefreshCount:      atomic.Uint64{},
		neighborCancel:          nil,
		neighborStop:            nil,
		neighborDone:            nil,
		neighborProbes:          make(map[neighborProbeKey]*neighborProbeState),
		lastKnownNextHopMACs:    make(map[nextHopMACKey]cachedNextHopMAC),
		linkMACTracker:          newLinkMACTracker(),
		linkCancel:              nil,
		linkStop:                nil,
		linkDone:                nil,
		workerCancel:            nil,
		workerWake:              nil,
		workerDone:              nil,
		workerRunning:           false,
		workerPending:           nil,
		workerActive:            nil,
		workerRetry:             nil,
		workerRetryWait:         0,
		workerRetryStop:         nil,
		workerRetrySeq:          0,
		lastResult:              nil,
	}, nil
}

func newNeighborTracker() neighborTracker {
	return neighborTracker{
		hasTunnels: false,
		watchAll:   false,
		targets:    nil,
		lastMAC:    nil,
	}
}

func newLinkMACTracker() linkMACTracker {
	return linkMACTracker{
		hasTargets: false,
		watchAll:   false,
		targets:    nil,
		lastMAC:    nil,
	}
}

func init() {
	controller.Register(
		moduleName,
		func(settings controller.ModuleConfig) (controller.Module, error) {
			return newModule(settings)
		},
	)
}

// Init sets up OVS when the daemon starts.
//
// Callstack: start > controller > [OVS setup] > OVS
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - LiveState.SetFailedProbeListener (in wanstate)
//   - LiveState.SetObservationListener (in wanstate)
//   - startWorker (worker.go)
//
// What it does:
//  1. Watches WAN health so OVS can react
//     right away (when LiveState is set).
//  2. Starts the background OVS worker.
//
// Example:
//
//	When wan-a goes down, OVS updates routes
//	right away.
func (m *module) Init(ctx context.Context, env *controller.Env) error {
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
		env.LiveState.SetObservationListener(func() {
			if env.RequestReconcile != nil {
				env.RequestReconcile("connection observation changed")
			}
		})
	}

	m.startWorker(ctx)

	return nil
}

func (m *module) Reconfigure(ctx context.Context, settings controller.ModuleConfig) error {
	load, ok := settings.(Loader)
	if !ok || load == nil {
		slog.WarnContext(
			ctx,
			"OVS module received invalid reload settings",
			"type",
			fmt.Sprintf("%T", settings),
			"err",
			controller.ErrReloadSettings,
		)

		return fmt.Errorf("%w: ovs received %T", controller.ErrReloadSettings, settings)
	}

	m.Lock()
	m.load = load
	m.clearPortBackoffLocked()
	m.clearWorkerRetryLocked()
	m.clearAllNeighborProbesLocked()
	if !m.hasApplied {
		m.clearStartupRebindLocked()
	}

	if m.lastResult != nil && m.lastResult.err != nil {
		m.lastResult = nil
	}

	m.Unlock()

	return nil
}

// Reconcile loads OVS settings, queues updates on
// the worker, and records alert status.
//
// Callstack: loop > reconcile > [OVS] > worker
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//
// Calls:
//   - load (OVS loader on networkload.Store)
//   - reconcileLoaded (module.go)
//
// What it does:
//  1. Loads the current OVS config snapshot.
//  2. If load succeeds, returns a finished
//     worker result or wakes the worker.
//  3. Saves alert error and OpenFlow blocked
//     state when reconciliation fails.
//
// Example:
//
//	When a probe marks wan-a down, Reconcile
//	queues a new OpenFlow bundle on the worker.
func (m *module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	load := m.load
	m.Unlock()

	settings, err := load()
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

// Shutdown stops OVS background work, clears
// listeners, and turns off the switch monitor.
//
// Callstack: stop > controller > [OVS stop]
//
// Called by:
//
//	Controller.Run -> shutdownModules (loop.go)
//
// Calls:
//   - stopWorker (worker.go)
//   - stopNeighborWatcher (tunnel_state.go)
//   - configureMonitor (apply.go)
//
// What it does:
//  1. Clears probe and observation hooks on
//     LiveState.
//  2. Stops the worker and neighbor watcher.
//  3. Resets cached state and stops the monitor.
//
// Example:
//
//	On SIGTERM, Shutdown waits for the active
//	worker job before stopping the OVS monitor.
func (m *module) Shutdown(ctx context.Context, _ *slog.Logger) error {
	if m.Env != nil && m.Env.LiveState != nil {
		m.Env.LiveState.SetFailedProbeListener(nil)
		m.Env.LiveState.SetObservationListener(nil)
	}

	m.stopWorker()
	m.stopNeighborWatcher()
	m.stopLinkWatcher()
	m.closeModuleDatabase()
	if m.trapReconciler != nil {
		if closeErr := m.trapReconciler.Close(); closeErr != nil {
			slog.WarnContext(ctx, "Packet trap reconciler close failed", "err", closeErr)
		}
	}

	m.Lock()
	m.clearPortBackoffLocked()
	m.clearStartupRebindLocked()
	m.clearAllNeighborProbesLocked()
	m.pendingSnapshot = nil
	m.lastAppliedConfig = nil
	m.lastAppliedOpenFlow = nil
	m.openFlowBlocked = false
	m.hasApplied = false
	m.applyOutcome = ApplyOutcomeUnknown
	m.slowWait = false
	m.slowWaitTimeout = 0
	m.omittedRules = nil
	m.routeConflicts = nil
	m.pendingCTFlush = nil
	m.ctFlushErr = nil
	m.trapErr = nil
	m.activeTraps = nil
	m.lastResult = nil
	m.neighborTracker = neighborTracker{
		hasTunnels: false,
		watchAll:   false,
		targets:    nil,
		lastMAC:    nil,
	}
	m.neighborRefreshSeq = 0
	m.lastNeighborRefreshSeq = 0
	m.linkMACTracker = linkMACTracker{
		hasTargets: false,
		watchAll:   false,
		targets:    nil,
		lastMAC:    nil,
	}
	m.resetTunnelRefreshStateLocked()
	m.Unlock()

	m.stopMonitor()

	return nil
}

func (m *module) OpenFlowOutcome() (map[string]wanstate.MemberHealth, ApplyOutcome) {
	m.Lock()
	defer m.Unlock()
	if m.monitor == nil || m.openFlowBlocked {
		return nil, ApplyOutcomeUnknown
	}

	health, applied := m.monitor.report()
	if !applied || !m.applyOutcome.ForwardingActive() {
		return nil, ApplyOutcomeUnknown
	}

	return health, m.applyOutcome
}

func (m *module) OpenFlowApplied() (map[string]wanstate.MemberHealth, bool) {
	health, outcome := m.OpenFlowOutcome()

	return health, outcome.ForwardingActive()
}

// OmittedRules returns OpenFlow rules omitted during the last applied bundle
// because required live values were unavailable on the switch.
//
// Callstack: readiness > OVS > [omitted rules]
//
// Called by:
//
//	Dataplane.EvaluateReadiness (dataplane/ovs/readiness.go)
//
// What it does:
//  1. Returns a copy of omitted rule metadata from the last applied bundle so
//     readiness can mark only affected connection address families not ready.
//
// Example:
//
//	Cold boot with IPv4 bound and IPv6 prefix missing returns one OmittedRule
//	with Family "ipv6" and Reason "no delegated prefix".
func (m *module) OmittedRules() []OmittedRule {
	m.Lock()
	defer m.Unlock()

	if !m.hasApplied || len(m.omittedRules) == 0 {
		return nil
	}

	return slices.Clone(m.omittedRules)
}

func formatOmittedRules(omitted []OmittedRule) string {
	parts := make([]string, 0, len(omitted))
	for _, entry := range omitted {
		parts = append(
			parts,
			fmt.Sprintf(
				"%s(connection=%s,family=%s,reason=%s,state=%s)",
				entry.Rule,
				entry.Connection,
				entry.Family,
				entry.Reason,
				entry.State.String(),
			),
		)
	}

	return strings.Join(parts, "; ")
}

func (m *module) reconcilePacketTraps(ctx context.Context, traps []packettrap.Trap) error {
	if m.trapReconciler == nil {
		m.trapReconciler = packettrap.NewReconciler()
	}

	err := m.trapReconciler.Reconcile(ctx, traps)

	m.Lock()
	m.trapErr = err
	if err == nil {
		m.activeTraps = slices.Clone(traps)
	}

	m.Unlock()

	if err != nil {
		slog.ErrorContext(ctx, "OVS packet trap reconciliation failed", "err", err)

		return fmt.Errorf("reconcile packet traps: %w", err)
	}

	return nil
}

// PacketTrapStatus returns the active packet trap declarations paired with
// live OpenFlow meter packet and drop counters.
//
// Example:
//
//	Input:  active trap on wan-48 after 2 trapped ICMPv6 packets
//	Output: one TrapStatus with MeterID 1000 and Counters.PacketCount 2
func (m *module) PacketTrapStatus(ctx context.Context) ([]packettrap.TrapStatus, error) {
	m.Lock()
	traps := slices.Clone(m.activeTraps)
	var socket string
	if m.lastAppliedConfig != nil && m.lastAppliedConfig.OpenFlow != nil {
		socket = m.lastAppliedConfig.OpenFlow.Socket
	}

	m.Unlock()

	if len(traps) == 0 {
		return nil, nil
	}

	var counters map[uint32]packettrap.Counters
	if socket != "" {
		var err error
		counters, err = packettrap.ReadMeterCounters(ctx, socket)
		if err != nil {
			return packettrap.BuildStatus(traps, nil), err
		}
	}

	return packettrap.BuildStatus(traps, counters), nil
}

func (m *module) resolveAlertsForKeyLocked(ctx context.Context, key string) {
	m.Env.Alerts.Resolve(ctx, "ovs_reconcile", key, "OVS configuration recovered")
	m.Env.Alerts.Resolve(ctx, ovsSlowAlertKind, key, "OVS configuration apply completed")
	m.Env.Alerts.Resolve(ctx, ovsStartupPendingAlertKind, key, "OVS startup live values resolved")
	m.Env.Alerts.Resolve(ctx, ovsOmittedRulesAlertKind, key, "OVS omitted rules resolved")
	m.Env.Alerts.Resolve(ctx, ovsCTFlushAlertKind, key, "OVS conntrack flush recovered")
	m.Env.Alerts.Resolve(ctx, ovsPacketTrapAlertKind, key, "OVS packet trap recovered")
	m.Env.Alerts.Resolve(
		ctx,
		ovsRouteConflictAlertKind,
		key,
		"OVS for-each-route OpenFlow conflicts resolved",
	)
}

func (m *module) evaluatePendingAlertsLocked(ctx context.Context, key string, now time.Time) {
	if m.startupTimeoutExceeded {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    ovsStartupPendingAlertKind,
				Key:     key,
				Message: "OVS startup live values still pending after startup timeout",
				Fields:  []slog.Attr{slog.Duration("timeout", m.startupTimeout)},
			},
		)
	} else {
		m.Env.Alerts.Resolve(
			ctx,
			ovsStartupPendingAlertKind,
			key,
			"OVS startup live values resolved",
		)
	}

	if len(m.omittedRules) > 0 {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    ovsOmittedRulesAlertKind,
				Key:     key,
				Message: "OpenFlow rules omitted because required live values are unavailable",
				Fields: []slog.Attr{
					slog.Int("omitted_count", len(m.omittedRules)),
					slog.String("omitted", formatOmittedRules(m.omittedRules)),
				},
			},
		)
	} else {
		m.Env.Alerts.Resolve(ctx, ovsOmittedRulesAlertKind, key, "OVS omitted rules resolved")
		m.Env.Alerts.Resolve(ctx, ovsCTFlushAlertKind, key, "OVS conntrack flush recovered")
	}
}

func (m *module) EvaluateAlerts(ctx context.Context, _ *slog.Logger, now time.Time) {
	m.Lock()
	defer m.Unlock()
	key := m.bridge
	if key == "" {
		key = moduleName
	}

	if m.lastAlertKey != "" && m.lastAlertKey != key {
		m.resolveAlertsForKeyLocked(ctx, m.lastAlertKey)
	}

	m.lastAlertKey = key
	if m.slowWait {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    ovsSlowAlertKind,
				Key:     key,
				Message: "OVS configuration apply exceeded startup timeout",
				Fields:  []slog.Attr{slog.Duration("timeout", m.slowWaitTimeout)},
			},
		)
	} else {
		m.Env.Alerts.Resolve(ctx, ovsSlowAlertKind, key, "OVS configuration apply completed")
	}

	m.evaluatePendingAlertsLocked(ctx, key, now)

	if m.ctFlushErr != nil || len(m.pendingCTFlush) > 0 {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    ovsCTFlushAlertKind,
				Key:     key,
				Message: "OVS conntrack flush failed for stale NAT addresses",
				Fields: []slog.Attr{
					slog.Int("pending_count", len(m.pendingCTFlush)),
					slog.Any("err", m.ctFlushErr),
				},
			},
		)
	} else {
		m.Env.Alerts.Resolve(ctx, ovsCTFlushAlertKind, key, "OVS conntrack flush recovered")
	}

	m.evaluatePacketTrapAlertLocked(ctx, key, now)

	if len(m.routeConflicts) > 0 {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelWarn,
				Kind:    ovsRouteConflictAlertKind,
				Key:     key,
				Message: "Conflicting OVS for-each-route OpenFlow rules omitted",
				Fields: []slog.Attr{
					slog.Int("conflict_count", len(m.routeConflicts)),
					slog.String("conflicts", formatRouteConflicts(m.routeConflicts)),
				},
			},
		)
	} else {
		m.Env.Alerts.Resolve(
			ctx,
			ovsRouteConflictAlertKind,
			key,
			"OVS for-each-route OpenFlow conflicts resolved",
		)
	}

	if m.lastError != nil {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelError,
				Kind:    "ovs_reconcile",
				Key:     key,
				Message: "OVS configuration failed",
				Fields:  []slog.Attr{slog.Any("err", m.lastError)},
			},
		)

		return
	}

	m.Env.Alerts.Resolve(ctx, "ovs_reconcile", key, "OVS configuration recovered")
}

func (m *module) evaluatePacketTrapAlertLocked(
	ctx context.Context,
	key string,
	now time.Time,
) {
	if m.trapErr != nil {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     now,
				Level:   slog.LevelError,
				Kind:    ovsPacketTrapAlertKind,
				Key:     key,
				Message: "OVS packet trap handler reconciliation failed",
				Fields:  []slog.Attr{slog.Any("err", m.trapErr)},
			},
		)

		return
	}

	m.Env.Alerts.Resolve(ctx, ovsPacketTrapAlertKind, key, "OVS packet trap recovered")
}

func isNonBlockingAppliedError(err error) bool {
	if err == nil {
		return false
	}

	if isCTFlushError(err) {
		return true
	}

	if _, isRollback := errors.AsType[*portRollbackError](err); isRollback {
		return true
	}

	if isRollbackPendingError(err) {
		return true
	}

	return isTimeoutOrSocketClose(err)
}

func (m *module) classifyReconcileError(err error, currentlyApplied bool) error {
	if currentlyApplied && isNonBlockingAppliedError(err) {
		return &noForwardingImpactError{err: err}
	}

	return err
}

func (m *module) buildReconcileRequest(
	ctx context.Context,
	settings ovsconfig.Config,
) reconcileRequest {
	monitor := m.configureMonitor(ctx, settings)

	var snapshot wanstate.Snapshot
	if m.Env != nil && m.Env.LiveState != nil {
		snapshot = cloneSnapshotForWorker(m.Env.LiveState.Snapshot())
	}

	var leaseEvaluatedAt time.Time
	var leases map[string]resolvedConnectionLeases
	var fallbackNextHopMACs map[nextHopMACKey]cachedNextHopMAC
	if hasLeaseValues(settings.OpenFlow) {
		leaseEvaluatedAt = time.Now()
		fallbackNextHopMACs = m.updateLastKnownNextHopMACs(snapshot.Connections, leaseEvaluatedAt)
		m.Lock()
		lookupLocalMAC := m.lookupLocalMAC
		m.Unlock()

		localMACConns := referencedLocalMACPlaceholders(settings.OpenFlow)
		leases = resolveLeaseSnapshotWithFallbacks(
			snapshot.Connections,
			leaseEvaluatedAt,
			localMACConns,
			lookupLocalMAC,
			fallbackNextHopMACs,
		)
		m.triggerMissingNeighborProbes(ctx, settings, snapshot, leases, leaseEvaluatedAt)
	}

	var routeNextHopMACs map[netip.Addr]string
	if hasForEachRouteFlows(settings.OpenFlow) {
		now := leaseEvaluatedAt
		if now.IsZero() {
			now = time.Now()
		}

		routeNextHopMACs = resolveRouteNextHopMACs(settings.OpenFlow, snapshot)
		m.triggerMissingRouteNeighborProbes(ctx, settings, snapshot, routeNextHopMACs, now)
	}

	m.configureNeighborWatcher(ctx, settings, snapshot)
	m.configureLinkWatcher(ctx, settings, snapshot, leases)
	m.Lock()
	neighborRefreshSeq := m.neighborRefreshSeq
	m.Unlock()

	return reconcileRequest{
		settings:            cloneOVSConfig(settings),
		snapshot:            snapshot,
		leaseEvaluatedAt:    leaseEvaluatedAt,
		leases:              leases,
		fallbackNextHopMACs: fallbackNextHopMACs,
		routeNextHopMACs:    routeNextHopMACs,
		startupPending:      false,
		startupDeadline:     time.Time{},
		neighborRefreshSeq:  neighborRefreshSeq,
		monitor:             monitor,
		monitorGen:          0,
		watchRev:            0,
		hasMonitor:          monitor != nil,
		monitorConnected:    false,
		monitorLost:         false,
		skipPorts:           false,
		restoredPorts:       nil,
		fallbackOpenFlow:    nil,
		fallbackReason:      nil,
	}
}

func populateMonitorStatus(req *reconcileRequest) (bool, bool) {
	if req.monitor == nil {
		req.hasMonitor = false
		req.monitorGen = 0
		req.watchRev = 0
		req.monitorConnected = false
		req.monitorLost = false

		return true, false
	}

	monitorGen, monitorConnected, monitorLost, monitorApplied, watchRev := req.monitor.status()
	req.hasMonitor = true
	req.monitorGen = monitorGen
	req.watchRev = watchRev
	req.monitorConnected = monitorConnected
	req.monitorLost = monitorLost
	monitorReady := monitorConnected && !monitorLost && monitorApplied

	return monitorReady, monitorLost
}

func (m *module) completedResultLocked(
	req reconcileRequest,
	currentlyApplied bool,
) (error, bool) {
	if m.workerRunning || m.workerPending != nil || m.lastResult == nil ||
		!m.lastResult.request.matches(req) {
		return nil, false
	}

	if m.lastResult.err == nil && currentlyApplied {
		m.lastResult.consumed = true

		return nil, true
	}

	if m.lastResult.err != nil {
		if !m.lastResult.consumed {
			resultErr := m.lastResult.err
			m.lastResult.consumed = true

			return m.classifyReconcileError(resultErr, currentlyApplied), true
		}

		if isPureOVSRejection(m.lastResult.err) {
			return m.classifyReconcileError(m.lastResult.err, currentlyApplied), true
		}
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

	m.clearWorkerRetryLocked()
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
		if isNonBlockingAppliedError(priorErr) {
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

func (m *module) reconcileDuringBackoffLocked(
	req reconcileRequest,
	currentlyApplied bool,
) error {
	cached := m.rolledBackErr
	if m.lastResult != nil && !m.lastResult.consumed && !m.lastResult.request.skipPorts {
		m.lastResult.consumed = true
	}

	if !currentlyApplied || m.rolledBackCreatedBridge || req.settings.OpenFlow == nil ||
		req.matchesOpenFlowInputs(m.lastAppliedOpenFlow) {
		return m.classifyReconcileError(cached, currentlyApplied)
	}

	ruleReq := m.buildBackoffRuleRequestLocked(req)
	if !m.workerRunning && m.workerPending == nil && m.lastResult != nil &&
		m.lastResult.request.matches(ruleReq) {
		if m.lastResult.err == nil {
			m.lastResult.consumed = true

			return &noForwardingImpactError{err: cached}
		}

		if m.lastResult.err != nil && !m.lastResult.consumed {
			ruleErr := m.lastResult.err
			m.lastResult.consumed = true
			if isTimeoutOrSocketClose(ruleErr) {
				return &noForwardingImpactError{err: cached}
			}

			return &backoffRuleFailureError{
				backoffErr: cached,
				joined:     errors.Join(cached, ruleErr),
			}
		}
	}

	m.enqueueRequestLocked(ruleReq)

	return &noForwardingImpactError{err: cached}
}

// reconcileLoaded builds a worker request from
// live state, handles backoff or finished work,
// and otherwise wakes the OVS worker.
//
// Callstack: loop > OVS > [queue] > worker
//
// Called by:
//
//	Controller.reconcileAll -> module.Reconcile
//	(module.go)
//
// Calls:
//   - buildReconcileRequest (module.go)
//   - reconcileDuringBackoffLocked (module.go)
//   - completedResultLocked (module.go)
//   - enqueueRequestLocked (module.go)
//
// What it does:
//  1. Builds a request with monitor and neighbor
//     state.
//  2. Handles active port-rollback backoff when
//     present.
//  3. Returns a matching completed worker result
//     if one is already available.
//  4. Otherwise queues work and wakes the worker.
func (m *module) reconcileLoaded(ctx context.Context, settings ovsconfig.Config) error {
	req := m.buildReconcileRequest(ctx, settings)
	now := time.Now()

	m.Lock()
	monitorReady, monitorLost := populateMonitorStatus(&req)
	m.bridge = settings.Bridge
	if m.hasApplied && !monitorReady {
		m.hasApplied = false
		m.applyOutcome = ApplyOutcomeUnknown
		m.lastAppliedOpenFlow = nil
		m.pendingSnapshot = nil
		m.resetTunnelRefreshStateLocked()
		m.clearPortBackoffLocked()
	}

	if m.rolledBackConfig != nil && !reflect.DeepEqual(*m.rolledBackConfig, settings) {
		m.clearPortBackoffLocked()
	}

	if !m.hasApplied && !m.startupSetupRan && settings.OpenFlow != nil {
		deadline := m.anchorStartupDeadlineLocked(settings, now)
		evaluatedAt := req.leaseEvaluatedAt
		if evaluatedAt.IsZero() {
			evaluatedAt = now
		}

		pending := hasPendingStartupPlaceholders(
			settings.OpenFlow,
			req.snapshot,
			req.leases,
			evaluatedAt,
		)
		if pending {
			req.startupPending = true
			req.startupDeadline = deadline
		}
	}

	currentlyApplied := m.hasApplied && monitorReady
	if m.rolledBack != nil && reflect.DeepEqual(*m.rolledBack, settings) {
		if now.Before(m.rolledBackUntil) {
			err := m.reconcileDuringBackoffLocked(req, currentlyApplied)
			m.Unlock()

			return err
		}

		m.expirePortBackoffLocked()
	}

	if resultErr, done := m.completedResultLocked(req, currentlyApplied); done {
		m.Unlock()

		return resultErr
	}

	m.enqueueRequestLocked(req)

	var priorErr error
	if m.lastResult != nil {
		priorErr = m.lastResult.err
	} else if m.rolledBackErr != nil {
		priorErr = m.rolledBackErr
	}

	m.Unlock()

	return pendingReconcileError(currentlyApplied, monitorLost, priorErr)
}
