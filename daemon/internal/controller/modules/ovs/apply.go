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
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	moduleName                 = "ovs"
	ovsSlowAlertKind           = "ovs_slow"
	ovsStartupPendingAlertKind = "ovs_startup_pending"
	ovsOmittedRulesAlertKind   = "ovs_omitted_rules"
	ovsCTFlushAlertKind        = "ovs_ct_flush"
	ovsPacketTrapAlertKind     = "ovs_packet_trap"
	portBackoffMultiplier      = 2
)

// Loader reads OVS settings from network documents.
type Loader func() (ovsconfig.Config, error)

// ModuleConfigName returns the registry key "ovs" for a WAN settings loader.
//
// controller uses this key to find the OVS module constructor and reads the
// network document when reconciling the bridge.
//
// Example:
//
//	"ovs"
func (Loader) ModuleConfigName() string { return moduleName }

// EqualSettings reports whether another module config is also an OVS loader.
//
// Reload compares module settings to detect changes that require a restart.
// Two function values never compare equal under reflection, so Loader treats
// any other Loader as equal while each reconcile pass loads fresh settings.
//
// Example:
//
//	true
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
	connectDB               func(context.Context, string) (databaseClient, error)
	ovsdbMu                 sync.Mutex
	ovsdbSocket             string
	ovsdbClient             databaseClient
	subscribeNeigh          subscribeNeighFunc
	subscribeLink           subscribeLinkFunc
	lookupLocalMAC          lookupLocalMACFunc
	readTunnelNeighbors     func(context.Context, ovsconfig.Config) (map[netip.Addr]string, error)
	readPreservedSwitch     func(context.Context, ovsconfig.Config) (bool, error)
	probeNeighbor           func(context.Context, string, int, netip.Addr) error
	lastError               error
	openFlowBlocked         bool
	hasApplied              bool
	applyOutcome            ApplyOutcome
	hasOVSTunnelMACs        bool
	lastOVSTunnelMACs       map[netip.Addr]string
	slowWait                bool
	slowWaitTimeout         time.Duration
	startupTimeoutExceeded  bool
	startupTimeout          time.Duration
	omittedRules            []OmittedRule
	routeConflicts          []routeConflict
	pendingCTFlush          []ctNATBinding
	lastDesiredNAT          []ctNATBinding
	ctFlushErr              error
	trapReconciler          *packettrap.Reconciler
	trapErr                 error
	activeTraps             []packettrap.Trap
	bridge                  string
	lastAlertKey            string
	monitor                 *switchMonitor
	retiringMonitorDone     chan struct{}
	after                   func(time.Duration) <-chan time.Time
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
	neighborTracker         neighborTracker
	neighborRefreshSeq      uint64
	lastNeighborRefreshSeq  uint64
	table0RefreshCount      atomic.Uint64
	neighborCancel          context.CancelFunc
	neighborStop            chan struct{}
	neighborDone            chan struct{}
	neighborProbes          map[neighborProbeKey]*neighborProbeState
	linkMACTracker          linkMACTracker
	linkCancel              context.CancelFunc
	linkStop                chan struct{}
	linkDone                chan struct{}
	workerCancel            context.CancelFunc
	workerWake              chan struct{}
	workerDone              chan struct{}
	workerRunning           bool
	workerPending           *reconcileRequest
	workerActive            *reconcileRequest
	workerRetry             *reconcileRequest
	workerRetryWait         time.Duration
	workerRetryStop         func()
	workerRetrySeq          uint64
	lastResult              *workerResult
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
			flow.ForEachRoute = cloneForEachRoute(flow.ForEachRoute)
			flow.Match = flow.Match.Copy()
			flow.Actions = ovsconfig.CloneActions(flow.Actions)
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
					bucket.Actions = ovsconfig.CloneActions(bucket.Actions)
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
	cloned.PacketTrap = cfg.PacketTrap.Clone()
	cloned.OpenFlow = cloneOpenFlowConfig(cfg.OpenFlow)
	cloned.Metrics = cfg.Metrics.Clone()

	return cloned
}

func cloneForEachRoute(template *ovsconfig.ForEachRoute) *ovsconfig.ForEachRoute {
	if template == nil {
		return nil
	}

	copied := *template

	return &copied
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
		if matchUsesLeases(flow.Match) || actionsUseLeases(flow.Actions) {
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

func matchUsesLeases(match *ovsconfig.Match) bool {
	found := false
	forEachMatchString(
		match,
		func(value string) {
			if strings.Contains(value, "${") {
				found = true
			}
		},
	)

	return found
}

func actionsUseLeases(actions []ovsconfig.Action) bool {
	found := false
	forEachActionString(
		actions,
		func(value string) {
			if strings.Contains(value, "${") {
				found = true
			}
		},
	)

	return found
}

// Table0RefreshCount returns the monotonic count of completed OpenFlow
// table-0 tunnel neighbor refreshes applied by this module.
//
// Example:
//
//	Input:  one completed apply with refreshTable0=true
//	Output: returns 1
func (m *module) Table0RefreshCount() uint64 {
	return m.table0RefreshCount.Load()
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
				Now:     time.Now(),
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
		onSlow: func() {
			fired.Store(true)
			m.recordSlowWait(ctx, settings.Bridge, timeout)
		},
	}
}

func (m *module) recordStartupTimeout(
	ctx context.Context,
	bridge string,
	timeout time.Duration,
) {
	key := bridge
	if key == "" {
		key = moduleName
	}

	m.Lock()
	alreadyAlerted := m.startupTimeoutExceeded
	m.startupTimeoutExceeded = true
	m.startupTimeout = timeout
	m.Unlock()

	if alreadyAlerted {
		return
	}

	slog.WarnContext(
		ctx,
		"OVS startup live values still pending after startup timeout; keeping installed rules",
		"bridge",
		bridge,
		"timeout",
		timeout,
	)

	if m.Env != nil && m.Env.Alerts != nil {
		m.Env.Alerts.Notify(
			ctx,
			notify.Event{
				Now:     time.Now(),
				Level:   slog.LevelWarn,
				Kind:    ovsStartupPendingAlertKind,
				Key:     key,
				Message: "OVS startup live values still pending after startup timeout",
				Fields:  []slog.Attr{slog.Duration("timeout", timeout)},
			},
		)
	}
}

func (m *module) bindOpenFlowLeases(
	ctx context.Context,
	openFlow *ovsconfig.OpenFlowConfig,
	req reconcileRequest,
) (*ovsconfig.OpenFlowConfig, []OmittedRule, error) {
	if openFlow == nil || !hasLeaseValues(openFlow) {
		return openFlow, nil, nil
	}

	evaluatedAt := req.leaseEvaluatedAt
	if evaluatedAt.IsZero() {
		evaluatedAt = time.Now()
	}

	m.Lock()
	lookupLocalMAC := m.lookupLocalMAC
	m.Unlock()

	values := leaseValues{
		connections:    req.snapshot.Connections,
		now:            evaluatedAt,
		lookupLocalMAC: lookupLocalMAC,
	}
	rules, omitted, err := values.openFlow(ctx, *openFlow)
	if err != nil {
		return nil, nil, err
	}

	return &rules, omitted, nil
}

func (m *module) setRouteConflicts(conflicts []routeConflict) {
	m.Lock()
	m.routeConflicts = cloneRouteConflicts(conflicts)
	m.Unlock()
}

func (m *module) prepareRequestSettings(
	ctx context.Context,
	req reconcileRequest,
) (ovsconfig.Config, []OmittedRule, error) {
	settings := cloneOVSConfig(req.settings)
	if req.skipPorts {
		settings.Ports = cloneOVSPorts(req.restoredPorts)
		if req.fallbackOpenFlow != nil && errors.Is(req.fallbackReason, errOpenFlowRejected) {
			settings.OpenFlow = cloneOpenFlowConfig(req.fallbackOpenFlow)
		}
	}

	expanded, conflicts := expandForEachRouteFlows(ctx, settings.OpenFlow, req.snapshot)
	bound, omitted, err := m.bindOpenFlowLeases(ctx, expanded, req)
	if err != nil {
		if req.skipPorts && req.fallbackOpenFlow != nil {
			fallbackExpanded, fallbackConflicts := expandForEachRouteFlows(
				ctx,
				cloneOpenFlowConfig(req.fallbackOpenFlow),
				req.snapshot,
			)
			fallback, fallbackOmitted, fallbackErr := m.bindOpenFlowLeases(
				ctx,
				fallbackExpanded,
				req,
			)
			if fallbackErr == nil {
				settings.OpenFlow = fallback
				m.setRouteConflicts(fallbackConflicts)

				return settings, fallbackOmitted, nil
			}
		}

		return settings, nil, err
	}

	settings.OpenFlow = bound
	if req.skipPorts && req.fallbackOpenFlow != nil {
		if validateErr := validateExpressions(ctx, settings); validateErr != nil {
			fallbackExpanded, fallbackConflicts := expandForEachRouteFlows(
				ctx,
				cloneOpenFlowConfig(req.fallbackOpenFlow),
				req.snapshot,
			)
			fallback, fallbackOmitted, fallbackErr := m.bindOpenFlowLeases(
				ctx,
				fallbackExpanded,
				req,
			)
			if fallbackErr != nil {
				return settings, nil, fallbackErr
			}

			settings.OpenFlow = fallback
			omitted = fallbackOmitted
			conflicts = fallbackConflicts
		}
	}

	m.setRouteConflicts(conflicts)

	return settings, omitted, nil
}

type refreshPlan struct {
	refreshTable0      bool
	neighborRefreshSeq uint64
	hasTunnelMACs      bool
	tunnelMACs         map[netip.Addr]string
}

type applyOutcome struct {
	err                error
	slowFired          bool
	deferred           bool
	deferUntil         time.Time
	refreshTable0      bool
	neighborRefreshSeq uint64
	hasTunnelMACs      bool
	tunnelMACs         map[netip.Addr]string
	omitted            []OmittedRule
	desiredNAT         []ctNATBinding
	hasDesiredNAT      bool
}

func (p refreshPlan) outcome(err error, slowFired bool, omitted []OmittedRule) applyOutcome {
	return applyOutcome{
		err:                err,
		slowFired:          slowFired,
		deferred:           false,
		deferUntil:         time.Time{},
		refreshTable0:      p.refreshTable0,
		neighborRefreshSeq: p.neighborRefreshSeq,
		hasTunnelMACs:      p.hasTunnelMACs,
		tunnelMACs:         p.tunnelMACs,
		omitted:            omitted,
		desiredNAT:         nil,
		hasDesiredNAT:      false,
	}
}

func (m *module) resetTunnelRefreshStateLocked() {
	m.hasOVSTunnelMACs = false
	m.lastOVSTunnelMACs = nil
}

// evaluateTable0Refresh decides whether a reconcile
// pass must touch one table-0 rule to evict stale
// OVS-DOCA tunnel drop flows (MWAN-883, MWAN-690).
//
// Callstack: controller > [ovs] > apply
//
// Called by:
//
//	apply (apply.go)
//
// Calls:
//   - configuredNeighborTargets (apply.go)
//   - readTunnelNeighbors (ovsreport)
//
// What it does:
//  1. Skips polling when tunnel ports are absent.
//  2. Compares current tnl/neigh/show MAC addresses
//     against the last applied map and flags a
//     table-0 refresh when a tunnel peer's MAC
//     changes after neighbor resolution.
//
// Remove this table-0 refresh workaround after
// NVIDIA fixes tunnel neighbor revalidation in
// OVS-DOCA or an in-repo patch ships (MWAN-887).
//
// Example:
//
//	When VXLAN peer 192.0.2.1 resolves to MAC
//	02:00:00:00:00:99 after an initial miss,
//	evaluateTable0Refresh sets refreshTable0=true
//	so OVS-DOCA evicts its cached drop flow.
func (m *module) evaluateTable0Refresh(
	ctx context.Context,
	req reconcileRequest,
) refreshPlan {
	hasTunnels, targets, watchAll := configuredNeighborTargets(req.settings.Ports, req.snapshot)
	if !hasTunnels {
		return refreshPlan{
			refreshTable0:      false,
			neighborRefreshSeq: req.neighborRefreshSeq,
			hasTunnelMACs:      false,
			tunnelMACs:         nil,
		}
	}

	m.Lock()
	previouslyApplied := m.hasApplied
	hasPrevMACs := m.hasOVSTunnelMACs
	prevMACs := maps.Clone(m.lastOVSTunnelMACs)
	lastNeighborSeq := m.lastNeighborRefreshSeq
	readNeighbors := m.readTunnelNeighbors
	m.Unlock()

	var currMACs map[netip.Addr]string
	hasCurrMACs := false
	if readNeighbors != nil {
		entries, err := readNeighbors(ctx, req.settings)
		if err != nil {
			slog.WarnContext(
				ctx,
				"OVS tunnel neighbor read failed",
				"bridge",
				req.settings.Bridge,
				"err",
				err,
			)
		} else {
			currMACs = filterTunnelNeighborEntries(entries, targets, watchAll)
			hasCurrMACs = true
		}
	}

	if !previouslyApplied {
		return refreshPlan{
			refreshTable0:      false,
			neighborRefreshSeq: req.neighborRefreshSeq,
			hasTunnelMACs:      hasCurrMACs,
			tunnelMACs:         currMACs,
		}
	}

	neighborChanged := req.neighborRefreshSeq > lastNeighborSeq
	ovsTunnelChanged := hasPrevMACs && hasCurrMACs &&
		ovsTunnelNeighborsLearned(prevMACs, currMACs)

	return refreshPlan{
		refreshTable0:      neighborChanged || ovsTunnelChanged,
		neighborRefreshSeq: req.neighborRefreshSeq,
		hasTunnelMACs:      hasCurrMACs,
		tunnelMACs:         currMACs,
	}
}

func failedApplyOutcome(err error, slowFired bool) applyOutcome {
	return applyOutcome{
		err:                err,
		slowFired:          slowFired,
		deferred:           false,
		deferUntil:         time.Time{},
		refreshTable0:      false,
		neighborRefreshSeq: 0,
		hasTunnelMACs:      false,
		tunnelMACs:         nil,
		omitted:            nil,
		desiredNAT:         nil,
		hasDesiredNAT:      false,
	}
}

func deferredApplyOutcome(until time.Time) applyOutcome {
	return applyOutcome{
		err:                errApplyPending,
		slowFired:          false,
		deferred:           true,
		deferUntil:         until,
		refreshTable0:      false,
		neighborRefreshSeq: 0,
		hasTunnelMACs:      false,
		tunnelMACs:         nil,
		omitted:            nil,
		desiredNAT:         nil,
		hasDesiredNAT:      false,
	}
}

func (m *module) applyRequest(ctx context.Context, req reconcileRequest) applyOutcome {
	var slowFired atomic.Bool
	alert := m.slowAlertFor(ctx, req.settings, &slowFired)
	notifySlow := alert.once()
	alert.onSlow = notifySlow

	m.Lock()
	previouslyApplied := m.hasApplied
	m.Unlock()

	decision, deferErr := m.evaluateStartupDeferral(ctx, req, previouslyApplied)
	switch decision {
	case startupDeferReadFailed:
		return failedApplyOutcome(deferErr, false)
	case startupDeferWait:
		until := time.Time{}
		if !req.startupDeadline.IsZero() && time.Now().Before(req.startupDeadline) {
			until = req.startupDeadline
		}

		return deferredApplyOutcome(until)
	case startupDeferProceed:
	}

	plan := m.evaluateTable0Refresh(ctx, req)

	setupState := &setupContextState{
		skipPorts:          req.skipPorts,
		loadSnapshot:       m.loadPendingSnapshot,
		saveSnapshot:       m.savePendingSnapshot,
		clearSnapshot:      m.clearPendingSnapshot,
		acquireDatabase:    m.acquireDatabase,
		pendingOmitted:     nil,
		reportOmitted:      nil,
		pendingCTFlush:     m.getPendingCTFlush(),
		previousDesiredNAT: m.getLastDesiredNAT(),
		reportDesiredNAT:   nil,
		reconcileTraps:     m.reconcilePacketTraps,
	}
	setupCtx := withSetupState(ctx, setupState)
	appliedHealth := maps.Clone(req.snapshot.Health)

	if req.monitor == nil {
		settings := cloneOVSConfig(req.settings)
		if req.skipPorts {
			settings.Ports = cloneOVSPorts(req.restoredPorts)
		}

		err := m.setup(setupCtx, settings, appliedHealth, plan.refreshTable0, alert)
		if !isCTFlushError(err) &&
			(isTimeoutOrSocketClose(err) || isRollbackPendingError(err)) &&
			notifySlow != nil {
			notifySlow()
		}

		return plan.outcome(err, slowFired.Load(), nil)
	}

	return m.applyWithMonitor(
		setupCtx,
		setupState,
		req,
		appliedHealth,
		previouslyApplied,
		plan,
		alert,
		notifySlow,
		&slowFired,
	)
}

type monitorApplyReport struct {
	boundOmitted       []OmittedRule
	effectiveOmitted   []OmittedRule
	reportedOmitted    bool
	desiredNAT         []ctNATBinding
	reportedDesiredNAT bool
}

func (r *monitorApplyReport) bind(setupState *setupContextState) {
	setupState.pendingOmitted = r.boundOmitted
	setupState.reportOmitted = func(omitted []OmittedRule) {
		r.effectiveOmitted = omitted
		r.reportedOmitted = true
	}
	setupState.reportDesiredNAT = func(nat []ctNATBinding) {
		r.desiredNAT = slices.Clone(nat)
		r.reportedDesiredNAT = true
	}
}

func (m *module) applyWithMonitor(
	setupCtx context.Context,
	setupState *setupContextState,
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

	settings, boundOmitted, err := m.prepareRequestSettings(setupCtx, req)
	if err != nil {
		if !req.skipPorts || !previouslyApplied || !monitor.isAppliedFor(generation) {
			monitor.finish(generation, nil, false)
		}

		return failedApplyOutcome(err, false)
	}

	report := monitorApplyReport{
		boundOmitted:       boundOmitted,
		effectiveOmitted:   nil,
		reportedOmitted:    false,
		desiredNAT:         nil,
		reportedDesiredNAT: false,
	}
	report.bind(setupState)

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

	if isCTFlushError(err) {
		return m.finishMonitorOutcome(
			monitor,
			generation,
			appliedHealth,
			true,
			report,
			previouslyApplied,
			plan,
			slowFired.Load(),
			err,
		)
	}

	if isRollbackPendingError(err) || isTimeoutOrSocketClose(err) {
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

	return m.finishMonitorOutcome(
		monitor,
		generation,
		appliedHealth,
		err == nil,
		report,
		previouslyApplied,
		plan,
		slowFired.Load(),
		err,
	)
}

func (m *module) finishMonitorOutcome(
	monitor *switchMonitor,
	generation uint64,
	appliedHealth map[string]wanstate.MemberHealth,
	applied bool,
	report monitorApplyReport,
	previouslyApplied bool,
	plan refreshPlan,
	slowFired bool,
	err error,
) applyOutcome {
	monitor.finish(generation, appliedHealth, applied)

	finalOmitted := report.effectiveOmitted
	if !report.reportedOmitted {
		m.Lock()
		previouslyOmitted := slices.Clone(m.omittedRules)
		m.Unlock()

		finalOmitted = fallbackOmittedRules(
			report.boundOmitted,
			previouslyApplied,
			previouslyOmitted,
		)
	}

	outcome := plan.outcome(err, slowFired, finalOmitted)
	outcome.desiredNAT = report.desiredNAT
	outcome.hasDesiredNAT = report.reportedDesiredNAT

	return outcome
}

func fallbackOmittedRules(
	bound []OmittedRule,
	previouslyApplied bool,
	previouslyOmitted []OmittedRule,
) []OmittedRule {
	if len(bound) == 0 {
		return nil
	}

	if !previouslyApplied {
		return bound
	}

	omittedBefore := make(map[string]struct{}, len(previouslyOmitted))
	for _, entry := range previouslyOmitted {
		omittedBefore[entry.Rule] = struct{}{}
	}

	var effective []OmittedRule

	for _, entry := range bound {
		_, wasOmitted := omittedBefore[entry.Rule]
		if entry.State != LiveValuePending || wasOmitted {
			effective = append(effective, entry)
		}
	}

	return effective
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

	var prevDone chan struct{}
	if previous != nil {
		m.resetTunnelRefreshStateLocked()
		prevDone = previous.done
		m.retiringMonitorDone = nil
	} else if settings.OpenFlow != nil {
		prevDone = m.retiringMonitorDone
		m.retiringMonitorDone = nil
	}

	m.monitor = nil
	if settings.OpenFlow == nil && previous != nil {
		m.retiringMonitorDone = previous.done
	}

	m.Unlock()
	if previous != nil {
		previous.cancel()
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

		if prevDone != nil {
			<-prevDone
		}

		if ctx.Err() != nil {
			return
		}

		onMonitorRequest := func(reason string) {
			if reason == "OpenFlow monitor connected" {
				m.retryFailedRequestOnReconnect()
			}

			if m.Env != nil && m.Env.RequestReconcile != nil {
				m.Env.RequestReconcile(reason)
			}
		}

		monitor.run(ctx, onMonitorRequest, m.after, m.listen)
	}()

	return monitor
}

func (m *module) stopMonitor() {
	m.Lock()
	previous := m.monitor
	m.monitor = nil
	retiring := m.retiringMonitorDone
	m.retiringMonitorDone = nil
	if previous != nil {
		m.resetTunnelRefreshStateLocked()
	}

	m.Unlock()

	if previous != nil {
		previous.cancel()
		<-previous.done
	}

	if retiring != nil {
		<-retiring
	}
}
