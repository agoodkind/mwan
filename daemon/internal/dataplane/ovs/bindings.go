package ovs

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/vishvananda/netlink"

	"goodkind.io/mwan/core/bgpsession"
	ovscore "goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/libovs"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
	"goodkind.io/mwan/daemon/internal/backends/ovsctl"
	"goodkind.io/mwan/daemon/internal/backends/ovsdb"
)

type (
	// Loader supplies parsed OVS configuration for controller sync passes.
	Loader = ovscore.Loader
	// ApplyOutcome summarizes one OVS reconciliation attempt.
	ApplyOutcome = ovscore.ApplyOutcome
	// OmittedRule records a rule deferred because a runtime value was missing.
	OmittedRule              = ovscore.OmittedRule
	routeConflict            = ovscore.RouteConflict
	resolvedConnectionLeases = ovscore.ResolvedConnectionLeases
	neighborProbeKey         = ovscore.NeighborProbeKey
	neighborProbeState       = ovscore.NeighborProbeState
	ctNATBinding             = ovscore.CTNATBinding
	databaseClient           = ovsdb.DatabaseClient
	portSnapshot             = ovsdb.PortSnapshot
	switchMonitor            = openflow.Monitor
	monitorTarget            = openflow.MonitorTarget
	monitorDB                = openflow.MonitorDB
	tableWatch               = openflow.TableWatch
	ctFlushError             = openflow.CTFlushError
	lookupLocalMACFunc       = func(string) (net.HardwareAddr, error)
	listenFunc               = openflow.ListenFunc
	subscribeLinkFunc        = func(
		chan<- netlink.LinkUpdate,
		<-chan struct{},
		netlink.LinkSubscribeOptions,
	) error
)

// Core domain constants re-exported by daemon/internal/dataplane/ovs.
const (
	ApplyOutcomeUnknown          = ovscore.ApplyOutcomeUnknown
	ApplyOutcomeApplied          = ovscore.ApplyOutcomeApplied
	ApplyOutcomeRejectedRestored = ovscore.ApplyOutcomeRejectedRestored
	ApplyOutcomeRestorePending   = ovscore.ApplyOutcomeRestorePending

	LiveValuePending   = ovscore.LiveValuePending
	LiveValueKnown     = ovscore.LiveValueKnown
	LiveValueWithdrawn = ovscore.LiveValueWithdrawn
)

// Sentinel errors shared across OVS orchestration and its backends.
var (
	errOpenFlowRejected    = openflow.ErrOpenFlowRejected
	errOpenFlowBridge      = openflow.ErrOpenFlowBridge
	errMonitorDisconnected = openflow.ErrMonitorDisconnected
	errHealthStore         = openflow.ErrHealthStore
	errInterfaceRejected   = ovsdb.ErrInterfaceRejected
	errRenumber            = ovsdb.ErrRenumber
	errInterfaceMTU        = ovsdb.ErrInterfaceMTU
	errSwitchRow           = ovsdb.ErrSwitchRow
)

type slowAlert struct {
	onSlow func()
}

func (alert slowAlert) toOVSDB() ovsdb.SlowAlert {
	return ovsdb.SlowAlert{OnSlow: alert.onSlow}
}

func (alert slowAlert) once() func() {
	if alert.onSlow == nil {
		return nil
	}

	var fired sync.Once

	return func() {
		fired.Do(alert.onSlow)
	}
}

// ValidateConfig compiles all configured OpenFlow rules and group buckets
// using deterministic sample values for runtime placeholders and rejects
// duplicate table, priority, and match rules.
//
// What it does:
//  1. Substitutes sample placeholder values into config.
//  2. Compiles every flow and group bucket and rejects
//     duplicate keys or syntax errors.
//
// Example:
//
//	two flows with identical table/priority/match -> error
func ValidateConfig(ctx context.Context, config ovsconfig.Config) error {
	if config.OpenFlow == nil {
		return nil
	}

	sampled, err := ovscore.SampleConfig(ctx, config)
	if err != nil {
		slog.ErrorContext(ctx, "Sampling OVS config failed", "err", err)

		return fmt.Errorf("sample OVS config: %w", err)
	}

	client := openflow.NewClient(libovs.New())

	if err := client.ValidateCompiledRules(ctx, sampled, true); err != nil {
		return fmt.Errorf("validate compiled OpenFlow rules: %w", err)
	}

	return nil
}

func validateExpressions(ctx context.Context, config ovsconfig.Config) error {
	if err := openflow.NewClient(libovs.New()).ValidateExpressions(ctx, config); err != nil {
		slog.ErrorContext(ctx, "Validating OpenFlow expressions failed", "err", err)

		return fmt.Errorf("validate OpenFlow expressions: %w", err)
	}

	return nil
}

func connect(ctx context.Context, socket string) (databaseClient, error) {
	client, err := ovsdb.Connect(ctx, socket)
	if err != nil {
		slog.ErrorContext(ctx, "Connecting to OVSDB failed", "socket", socket, "err", err)

		return databaseClient{}, fmt.Errorf("connect OVSDB: %w", err)
	}

	return client, nil
}

func closeOnContextDone(ctx context.Context, database databaseClient) func() bool {
	return ovsdb.CloseOnContextDone(ctx, database)
}

func isSocketCloseError(err error) bool {
	return ovsdb.IsSocketCloseError(err)
}

func startStartupTimeout(
	parent context.Context,
	timeout time.Duration,
) (context.Context, context.CancelFunc) {
	return ovsdb.StartStartupTimeout(parent, timeout)
}

func finishStartupError(
	parent context.Context,
	setupCtx context.Context,
	database databaseClient,
	notifySlow func(),
	err error,
) error {
	if wrapped := ovsdb.FinishStartupError(
		parent,
		setupCtx,
		database,
		notifySlow,
		err,
	); wrapped != nil {
		slog.ErrorContext(parent, "OVS startup failed", "err", wrapped)

		return fmt.Errorf("finish OVS startup error: %w", wrapped)
	}

	return nil
}

func snapshotBridgePorts(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
) (*portSnapshot, error) {
	snapshot, err := ovsdb.SnapshotBridgePorts(ctx, database, config)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"Snapshotting bridge ports failed",
			"bridge",
			config.Bridge,
			"err",
			err,
		)

		return nil, fmt.Errorf("snapshot bridge ports: %w", err)
	}

	return snapshot, nil
}

func snapshotOwnedPorts(bridge string, snapshot *portSnapshot) []ovsconfig.Port {
	return ovsdb.SnapshotOwnedPorts(bridge, snapshot)
}

func clonePortSnapshot(snapshot *portSnapshot) *portSnapshot {
	return ovsdb.ClonePortSnapshot(snapshot)
}

func hasBFD(ports []ovsconfig.Port) bool {
	return ovsdb.HasBFD(ports)
}

func reconcileBridge(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	alert slowAlert,
) error {
	hooks := ovsdb.ReconcileHooks{
		CheckMultiport:        nlbackend.RequireMultiport,
		EnsurePacketTrapVeths: nlbackend.EnsurePacketTrapVeths,
		ValidateExpressions:   validateExpressions,
	}

	if err := ovsdb.ReconcileBridge(ctx, database, config, alert.toOVSDB(), hooks); err != nil {
		slog.ErrorContext(ctx, "Reconciling OVS bridge failed", "bridge", config.Bridge, "err", err)

		return fmt.Errorf("reconcile OVS bridge: %w", err)
	}

	return nil
}

func startUpdateTimeout(
	parent context.Context,
	timeout time.Duration,
) (context.Context, context.CancelFunc) {
	return openflow.StartUpdateTimeout(parent, timeout)
}

func finishOpenFlowError(
	parent context.Context,
	updateCtx context.Context,
	notifySlow func(),
	err error,
) error {
	if wrapped := openflow.FinishOpenFlowError(
		parent,
		updateCtx,
		notifySlow,
		openflow.IsRejectionError,
		ovsdb.IsSocketCloseError,
		err,
	); wrapped != nil {
		slog.ErrorContext(parent, "OpenFlow operation failed", "err", wrapped)

		return fmt.Errorf("finish OpenFlow error: %w", wrapped)
	}

	return nil
}

func hasConditions(config ovsconfig.Config) bool {
	return openflow.HasConditions(config)
}

func isCTFlushError(err error) bool {
	return openflow.IsCTFlushError(err)
}

func checkExistingOpenFlowBridge(
	parent context.Context,
	bridgeName string,
	datapathID string,
	config *ovsconfig.OpenFlowConfig,
	notifySlow func(),
) error {
	if err := openflow.NewClient(libovs.New()).CheckExistingBridge(
		parent,
		bridgeName,
		datapathID,
		config,
		notifySlow,
		openflow.IsRejectionError,
		ovsdb.IsSocketCloseError,
	); err != nil {
		slog.ErrorContext(
			parent,
			"Checking existing OpenFlow bridge failed",
			"bridge",
			bridgeName,
			"err",
			err,
		)

		return fmt.Errorf("check existing OpenFlow bridge: %w", err)
	}

	return nil
}

func installOpenFlow(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
) error {
	_, err := ovsdb.ReadSwitch(ctx, database, config, nlbackend.RequireMultiport)
	if err != nil {
		return fmt.Errorf("read OVS switch: %w", err)
	}

	var bridge ovsdb.BridgeRow
	bridge.Name = config.Bridge
	if err := database.Get(ctx, &bridge); err != nil {
		return fmt.Errorf("read OVS bridge %s: %w", config.Bridge, err)
	}

	var ports []*ovsdb.PortRow
	if err := ovsdb.ReadRows(ctx, database, &ports); err != nil {
		slog.ErrorContext(ctx, "Read OVS ports failed", "err", err)

		return fmt.Errorf("read OVS ports: %w", err)
	}

	var interfaces []*ovsdb.InterfaceRow
	if err := ovsdb.ReadRows(ctx, database, &interfaces); err != nil {
		slog.ErrorContext(ctx, "Read OVS interfaces failed", "err", err)

		return fmt.Errorf("read OVS interfaces: %w", err)
	}

	numbers := ovsdb.BridgePortNumbers(&bridge, ports, interfaces, config.Ports)

	bridgeState := openflow.BridgeState{
		DatapathID:  "",
		PortNumbers: numbers,
		ApplyBFD:    nil,
	}
	if bridge.DatapathID != nil {
		bridgeState.DatapathID = *bridge.DatapathID
	}

	state := setupStateFromContext(ctx)
	var hooks *openflow.InstallHooks
	if state != nil {
		hooks = &openflow.InstallHooks{
			PendingOmitted:     state.pendingOmitted,
			PendingCTFlush:     state.pendingCTFlush,
			PreviousDesiredNAT: state.previousDesiredNAT,
			ReportOmitted:      state.reportOmitted,
			ReportDesiredNAT:   state.reportDesiredNAT,
			ReconcileTraps:     state.reconcileTraps,
			Watch:              state.watch,
			NotifySlow:         nil,
			IsRejection:        openflow.IsRejectionError,
			IsSocketClose:      ovsdb.IsSocketCloseError,
		}
	}

	if hasBFD(config.Ports) {
		bridgeState.ApplyBFD = func(target map[string]wanstate.MemberHealth) {
			ovsdb.ApplyBFD(target, config.Ports, numbers, interfaces)
		}
	}

	if err := openflow.NewClient(libovs.New()).Install(
		ctx,
		bridgeState,
		config,
		health,
		refreshTable0,
		hooks,
	); err != nil {
		return fmt.Errorf("install OpenFlow state: %w", err)
	}

	return nil
}

func lookupLinuxLocalMAC(ifaceName string) (net.HardwareAddr, error) {
	mac, err := nlbackend.LookupLocalMAC(ifaceName)
	if err != nil {
		slog.Error("Looking up local MAC failed", "iface", ifaceName, "err", err)

		return nil, fmt.Errorf("lookup local MAC %s: %w", ifaceName, err)
	}

	return mac, nil
}

func readOVSTunnelNeighbors(
	ctx context.Context,
	settings ovsconfig.Config,
) (map[netip.Addr]string, error) {
	neighbors, err := ovsctl.ReadOVSTunnelNeighbors(ctx, settings)
	if err != nil {
		slog.ErrorContext(ctx, "Reading OVS tunnel neighbors failed", "err", err)

		return nil, fmt.Errorf("read OVS tunnel neighbors: %w", err)
	}

	return neighbors, nil
}

func cloneOVSPorts(ports []ovsconfig.Port) []ovsconfig.Port {
	return ovscore.CloneOVSPorts(ports)
}

func cloneRouteConflicts(conflicts []routeConflict) []routeConflict {
	return ovscore.CloneRouteConflicts(conflicts)
}

func formatRouteConflicts(conflicts []routeConflict) string {
	return ovscore.FormatRouteConflicts(conflicts)
}

func equalLearnedRoutes(left, right []bgpsession.LearnedRoute) bool {
	var leftSnap wanstate.Snapshot
	leftSnap.LearnedRoutes = left
	var rightSnap wanstate.Snapshot
	rightSnap.LearnedRoutes = right

	return ovscore.EqualLearnedRoutes(leftSnap, rightSnap)
}

func cloneLearnedRoutes(routes []bgpsession.LearnedRoute) []bgpsession.LearnedRoute {
	var snap wanstate.Snapshot
	snap.LearnedRoutes = routes

	return ovscore.CloneLearnedRoutes(snap).LearnedRoutes
}

func hasPendingStartupPlaceholders(
	rules *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	now time.Time,
) bool {
	return ovscore.HasPendingStartupPlaceholders(rules, snapshot, leases, now)
}

func hasForEachRouteFlows(rules *ovsconfig.OpenFlowConfig) bool {
	return ovscore.HasForEachRouteFlows(rules)
}

func expandForEachRouteFlows(
	ctx context.Context,
	openFlow *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
) (*ovsconfig.OpenFlowConfig, []routeConflict) {
	return ovscore.ExpandForEachRouteFlows(ctx, openFlow, snapshot)
}

func resolveRouteNextHopMACs(
	openFlow *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
) map[netip.Addr]string {
	return ovscore.ResolveRouteNextHopMACs(openFlow, snapshot)
}

func referencedLocalMACPlaceholders(rules *ovsconfig.OpenFlowConfig) map[string]struct{} {
	return ovscore.ReferencedLocalMACPlaceholders(rules)
}

func referencedMappings(rules *ovsconfig.OpenFlowConfig) map[string]bool {
	return ovscore.ReferencedMappings(rules)
}

func forEachMatchString(match *ovsconfig.Match, visit func(*string)) {
	ovscore.ForEachMatchString(match, visit)
}

func forEachActionString(actions []ovsconfig.Action, visit func(*string)) {
	ovscore.ForEachActionString(actions, visit)
}

func filterTunnelNeighborEntries(
	entries map[netip.Addr]string,
	targets map[netip.Addr]struct{},
	watchAll bool,
) map[netip.Addr]string {
	return ovscore.FilterTunnelNeighborEntries(entries, targets, watchAll)
}

func ovsTunnelNeighborsLearned(
	previous map[netip.Addr]string,
	current map[netip.Addr]string,
) bool {
	return ovscore.TunnelNeighborsLearned(previous, current)
}

func resolveLeaseSnapshotWithLookup(
	connections map[string]wanstate.ConnectionState,
	now time.Time,
	localMACConns map[string]struct{},
	lookup func(string) (net.HardwareAddr, error),
) map[string]resolvedConnectionLeases {
	return ovscore.ResolveLeaseSnapshot(connections, now, localMACConns, lookup)
}

type leaseValues struct {
	connections    map[string]wanstate.ConnectionState
	now            time.Time
	lookupLocalMAC lookupLocalMACFunc
}

func (v leaseValues) openFlow(
	ctx context.Context,
	cfg ovsconfig.OpenFlowConfig,
) (ovsconfig.OpenFlowConfig, []OmittedRule, error) {
	bound, omitted, err := ovscore.BindOpenFlow(ctx, cfg, v.connections, v.now, v.lookupLocalMAC)
	if err != nil {
		slog.ErrorContext(ctx, "Binding OpenFlow config failed", "err", err)

		return ovsconfig.OpenFlowConfig{}, nil, fmt.Errorf("bind OpenFlow config: %w", err)
	}

	return bound, omitted, nil
}
