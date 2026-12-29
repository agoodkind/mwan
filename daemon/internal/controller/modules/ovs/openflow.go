package ovs

// Once bridge setup confirms the ports, the OpenFlow installer reads the
// bridge ID and live port numbers. It verifies that ID on the OpenFlow
// socket and sends a bundle when the rules or groups need an update.
//
// Example:
//
//	OVSDB reports port p0 at ofport 2 -> installer compiles output:2 in bundle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"os"
	"slices"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// installOpenFlow installs OpenFlow groups and
// flows on the bridge without a tableWatch.
//
// Callstack: OVS > bridge setup > [OpenFlow] > switch
//
// Called by:
//
//	setupMode / Setup -> setupWithAlert
//	(setup.go)
//
// Calls:
//   - tableWatch.install (openflow.go)
//
// What it does:
//  1. Clones health when BFD is enabled on any
//     port so caller maps stay untouched.
//  2. Installs the OpenFlow bundle with a nil
//     tableWatch.
func installOpenFlow(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
) error {
	var watch *tableWatch

	// A direct Setup caller owns its probe map. The daemon uses a private
	// snapshot and records the effective health after installation.
	if hasBFD(config.Ports) {
		health = maps.Clone(health)
	}

	return watch.install(ctx, database, config, health, refreshTable0)
}

// install reads OVSDB bridge and port numbers,
// applies BFD state, and sends the OpenFlow
// bundle over the switch socket.
//
// Callstack: OVS > bridge setup > [OpenFlow] > switch
//
// Called by:
//
//	setupMode / Setup -> installOpenFlow
//	(openflow.go)
//	module.applyWithMonitor -> setupWithAlert
//	(apply.go)
//
// Calls:
//   - selectRows, decodeRows, readOpenFlowBridge
//   - bridgePortNumbers, applyBFD
//   - withSwitch -> installOnSwitch (openflow.go)
//
// What it does:
//  1. Queries OVSDB interface, port, and bridge
//     rows for the configured bridge.
//  2. Resolves live OpenFlow port numbers and
//     overlays BFD status onto health.
//  3. Opens the switch socket and installs the
//     OpenFlow bundle.
func (watch *tableWatch) install(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
) error {
	operations, results, err := selectRows(
		ctx,
		database,
		new(interfaceRow),
		new(portRow),
		new(bridgeRow),
	)
	if err != nil {
		return err
	}

	interfaces, err := decodeRows[interfaceRow](ctx, database, operations, results)
	if err != nil {
		return err
	}

	ports, err := decodeRows[portRow](ctx, database, operations, results)
	if err != nil {
		return err
	}

	bridges, err := decodeRows[bridgeRow](ctx, database, operations, results)
	if err != nil {
		return err
	}

	bridge, err := readOpenFlowBridge(ctx, bridges, config.Bridge)
	if err != nil {
		return err
	}

	numbers := bridgePortNumbers(bridge, ports, interfaces, config.Ports)
	applyBFD(health, config.Ports, numbers, interfaces)
	traps := packettrap.ActiveTraps(config)

	if err := reconcilePacketTrapHandlers(ctx, traps); err != nil {
		return err
	}

	return withSwitch(
		ctx,
		config.OpenFlow.Socket,
		*bridge.DatapathID,
		func(conn net.Conn, installed *installedEntries) error {
			if watch != nil && watch.bridge == *bridge.DatapathID {
				installed.watch = watch
			}

			return installOnSwitch(
				ctx,
				conn,
				config.OpenFlow,
				numbers,
				health,
				*installed,
				refreshTable0,
				traps,
			)
		},
	)
}

func reconcilePacketTrapHandlers(ctx context.Context, traps []packettrap.Trap) error {
	if state := setupStateFromContext(ctx); state != nil && state.reconcileTraps != nil {
		return state.reconcileTraps(ctx, traps)
	}

	if len(traps) == 0 {
		return nil
	}

	reconciler := packettrap.NewReconciler()
	defer func() {
		if closeErr := reconciler.Close(); closeErr != nil {
			slog.DebugContext(ctx, "Packet trap reconciler close failed", "err", closeErr)
		}
	}()

	if err := reconciler.Reconcile(ctx, traps); err != nil {
		slog.ErrorContext(ctx, "Packet trap handler reconciliation failed", "err", err)

		return fmt.Errorf("reconcile packet trap handlers: %w", err)
	}

	return nil
}

func bridgePortNumbers(
	bridge *bridgeRow,
	ports []*portRow,
	interfaces []*interfaceRow,
	configured []ovsconfig.Port,
) map[string]uint32 {
	members := make(map[string]bool)

	for _, port := range ports {
		if slices.Contains(bridge.Ports, port.UUID) {
			for _, id := range port.Interfaces {
				members[id] = true
			}
		}
	}

	names := make(map[string]bool, len(configured))
	for _, port := range configured {
		names[port.Name] = true
	}

	numbers := make(map[string]uint32)

	for _, device := range interfaces {
		if members[device.UUID] && names[device.Name] && device.OpenFlow != nil &&
			*device.OpenFlow > 0 &&
			*device.OpenFlow <= math.MaxUint32 {
			numbers[device.Name] = uint32(*device.OpenFlow)
		}
	}

	return numbers
}

func startUpdateTimeout(
	parent context.Context,
	timeout time.Duration,
) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return parent, func() {}
	}

	return context.WithTimeout(parent, timeout)
}

func finishOpenFlowError(
	parent context.Context,
	updateCtx context.Context,
	notifySlow func(),
	err error,
) error {
	if err == nil {
		return nil
	}

	if errors.Is(context.Cause(updateCtx), context.DeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		if notifySlow != nil {
			notifySlow()
		}

		if !errors.Is(err, context.DeadlineExceeded) {
			slog.ErrorContext(updateCtx, "OpenFlow update timed out", "err", err)

			return errors.Join(context.DeadlineExceeded, err)
		}

		return err
	}

	if parent.Err() != nil {
		return err
	}

	if !isOVSRejection(err) && isSocketCloseError(err) {
		if notifySlow != nil {
			notifySlow()
		}

		slog.ErrorContext(updateCtx, "OpenFlow socket closed during update", "err", err)
	}

	return err
}

func checkExistingOpenFlowBridge(
	parent context.Context,
	bridge bridgeRow,
	config *ovsconfig.OpenFlowConfig,
	notifySlow func(),
) error {
	if bridge.DatapathID == nil {
		slog.ErrorContext(
			parent,
			"OVSDB did not report a datapath ID",
			"bridge",
			bridge.Name,
			"err",
			errOpenFlowBridge,
		)

		return fmt.Errorf(
			"%w: OVSDB did not report a datapath ID for %q",
			errOpenFlowBridge,
			bridge.Name,
		)
	}

	ctx, cancel := startUpdateTimeout(
		parent,
		time.Duration(config.UpdateTimeoutMillis)*time.Millisecond,
	)
	defer cancel()

	err := withSwitch(
		ctx,
		config.Socket,
		*bridge.DatapathID,
		func(net.Conn, *installedEntries) error {
			return nil
		},
	)

	return finishOpenFlowError(parent, ctx, notifySlow, err)
}

func readOpenFlowBridge(
	ctx context.Context,
	bridges []*bridgeRow,
	bridgeName string,
) (*bridgeRow, error) {
	for _, bridge := range bridges {
		if bridge.Name == bridgeName && bridge.DatapathID != nil {
			return bridge, nil
		}
	}

	slog.ErrorContext(
		ctx,
		"OVSDB did not report a datapath ID",
		"bridge",
		bridgeName,
		"err",
		errOpenFlowBridge,
	)

	return nil, fmt.Errorf(
		"%w: OVSDB did not report a datapath ID for %q",
		errOpenFlowBridge,
		bridgeName,
	)
}

func withSwitch(
	ctx context.Context,
	socket string,
	bridgeID string,
	apply func(net.Conn, *installedEntries) error,
) error {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.ErrorContext(ctx, "OpenFlow connection failed", "socket", socket, "err", err)

		return fmt.Errorf("connect to OpenFlow socket %s: %w", socket, err)
	}

	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.DebugContext(ctx, "OpenFlow connection close failed", "err", closeErr)
		}
	}()

	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		slog.ErrorContext(ctx, "OpenFlow deadline failed", "err", err)

		return fmt.Errorf("set OpenFlow deadline: %w", err)
	}

	stop := context.AfterFunc(
		ctx,
		func() {
			if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				slog.DebugContext(ctx, "OpenFlow cancellation close failed", "err", closeErr)
			}
		},
	)
	defer stop()

	var installed installedEntries
	if err := checkOpenFlowBridge(ctx, conn, bridgeID, &installed.references); err != nil {
		return err
	}

	return apply(conn, &installed)
}

// In NVIDIA OVS 3.6.0038, an ARP packet can match an explicit tunnel output
// rule before OVS learns the tunnel peer address. That packet fails the
// neighbor lookup in function tnl_neigh_lookup inside ofproto-dpif-xlate.c.
// That return at line 4074 skips recording cache entry XC_TNL_NEIGH at line
// 4080. When the peer address arrives later, selective revalidation runs in
// ofproto-dpif-xlate-cache.c at line 478 with reason REV_RECONFIGURE. Because
// the cached actions:drop entry lacks XC_TNL_NEIGH, OVS keeps that entry
// valid. One-second ARP retries reset the entry's 10-second idle timer. When
// WAN health status changes or the netlink neighbor watcher reports a changed
// tunnel endpoint or gateway hardware address, the worker requests this
// refresh. Deleting and adding one owned table-0 rule inside an atomic bundle
// increments the OVS flow-table version (REV_FLOW_TABLE). OVS then
// re-translates table-0 datapath entries and clears the stuck drop entry.
func table0RefreshFlows(flows []*openflow15.FlowMod) []*openflow15.FlowMod {
	for _, flow := range flows {
		if flow.TableId != 0 || flow.Cookie&mwanFlowMask != mwanFlowCookie {
			continue
		}

		remove := openflow15.NewFlowMod()
		remove.Cookie = flow.Cookie
		remove.CookieMask = ^uint64(0)
		remove.TableId = flow.TableId
		remove.Command = openflow15.FC_DELETE_STRICT
		remove.Priority = flow.Priority
		remove.OutPort = openflow15.P_ANY
		remove.OutGroup = openflow15.OFPG_ANY
		remove.Match = flow.Match

		add := openflow15.NewFlowMod()
		add.Cookie = flow.Cookie
		add.TableId = flow.TableId
		add.Command = openflow15.FC_ADD
		add.Priority = flow.Priority
		add.Flags = flow.Flags
		add.Match = flow.Match
		add.Instructions = flow.Instructions

		return []*openflow15.FlowMod{remove, add}
	}

	return nil
}

// installOnSwitch compares desired OpenFlow
// entries against the switch, checks conflicts,
// and commits updates in an atomic bundle.
//
// Callstack: OVS > OpenFlow > [bundle] > switch
//
// Called by:
//
//	tableWatch.install -> withSwitch
//	(openflow.go)
//
// Calls:
//   - readTranslationFlows or readManagedFlows
//   - readGroups, compileOpenFlow
//   - checkForeignFlowConflicts
//   - checkGroupDeletionReferences
//   - replaceEntries (transport.go)
//
// What it does:
//  1. Reads current flows and groups from the
//     switch and compiles desired entries.
//  2. Returns nil if flows, groups, and optional
//     table-0 refresh already match.
//  3. Rejects foreign flow conflicts and active
//     group delete references, then commits the
//     atomic bundle.
func readInstalledSwitchState(
	ctx context.Context,
	conn net.Conn,
	config *ovsconfig.OpenFlowConfig,
	installed *installedEntries,
) (*installedEntries, error) {
	var translations *installedEntries
	var err error
	if len(referencedMappings(config)) > 0 {
		translations = installed
		installed.dependencies = make(map[uint32][]bucketProgram)
		err = installed.readTranslationFlows(ctx, conn, config.Flows)
	} else {
		installed.flows, err = readManagedFlows(ctx, conn)
	}

	if err != nil {
		return nil, err
	}

	installed.groups, err = readGroups(ctx, conn, translations)
	if err != nil {
		return nil, err
	}

	if state := setupStateFromContext(ctx); state != nil && len(state.pendingOmitted) > 0 {
		installed.omitted = state.pendingOmitted
	}

	return translations, nil
}

func installOnSwitch(
	ctx context.Context,
	conn net.Conn,
	config *ovsconfig.OpenFlowConfig,
	numbers map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed installedEntries,
	refreshTable0 bool,
	traps []packettrap.Trap,
) error {
	translations, err := readInstalledSwitchState(ctx, conn, config, &installed)
	if err != nil {
		return err
	}

	staleMeters, err := reconcileTrapMeters(ctx, conn, traps)
	if err != nil {
		return err
	}

	compiled, err := compileOpenFlowForSwitch(ctx, config, numbers, health, &installed, traps)
	if err != nil {
		return err
	}

	flows := compiled.flows
	groups := compiled.groups
	effectiveOmitted := compiled.effectiveOmitted

	flowDiff, err := flowChangesWithPreserved(installed.flows, flows, installed.preservedFlows)
	if err != nil {
		return err
	}

	staleNAT, desiredNAT, err := computeStaleCTNAT(ctx, installed, compiled)
	if err != nil {
		return err
	}

	same := len(flowDiff) == 0

	var refresh []*openflow15.FlowMod
	if same && refreshTable0 {
		refresh = table0RefreshFlows(flows)
	}

	changes, err := groupChanges(installed.groups, groups)
	if err != nil || (same && len(changes) == 0 && len(refresh) == 0) {
		if err != nil {
			return err
		}

		if err := deleteStaleTrapMeters(ctx, conn, staleMeters); err != nil {
			return err
		}

		reportEffectiveOmitted(ctx, effectiveOmitted)
		reportDesiredNAT(ctx, desiredNAT)

		return flushStaleCTEntries(ctx, conn, staleNAT)
	}

	ruleNames, err := ovsconfig.RuleCookies(config.Flows)
	if err != nil {
		failure := fmt.Errorf("identify configured OpenFlow rules: %w", err)
		slog.ErrorContext(ctx, "OpenFlow rule identification failed", "err", failure)

		return failure
	}

	if !same && (translations == nil || installed.managedOnly) {
		if err := checkForeignFlowConflicts(ctx, conn, installed.flows, flows); err != nil {
			return err
		}
	}

	if err := checkGroupDeletionReferences(ctx, conn, flows, changes, ruleNames); err != nil {
		return err
	}

	if same {
		flowDiff = refresh
	}

	if err := replaceEntries(ctx, conn, flowDiff, changes, ruleNames); err != nil {
		return err
	}

	return finishSwitchInstall(ctx, conn, staleMeters, effectiveOmitted, desiredNAT, staleNAT)
}

func finishSwitchInstall(
	ctx context.Context,
	conn net.Conn,
	staleMeters []uint32,
	effectiveOmitted []OmittedRule,
	desiredNAT []ctNATBinding,
	staleNAT []ctNATBinding,
) error {
	if err := deleteStaleTrapMeters(ctx, conn, staleMeters); err != nil {
		return err
	}

	reportEffectiveOmitted(ctx, effectiveOmitted)
	reportDesiredNAT(ctx, desiredNAT)

	// Commit the bundle before flushing conntrack so old rules cannot recreate
	// stale entries. A daemon crash in the narrow window between bundle commit
	// and NXT_CT_FLUSH completion can leave old conntrack entries active until
	// they expire because the old NAT addresses are no longer present in the
	// installed OpenFlow rules after restart.
	return flushStaleCTEntries(ctx, conn, staleNAT)
}

func computeStaleCTNAT(
	ctx context.Context,
	installed installedEntries,
	compiled compiledOpenFlow,
) ([]ctNATBinding, []ctNATBinding, error) {
	installedNAT, err := collectInstalledCTNAT(installed)
	if err != nil {
		return nil, nil, err
	}

	if state := setupStateFromContext(ctx); state != nil {
		if len(state.pendingCTFlush) > 0 {
			installedNAT = append(installedNAT, state.pendingCTFlush...)
		}

		if len(state.previousDesiredNAT) > 0 {
			installedNAT = append(installedNAT, state.previousDesiredNAT...)
		}
	}

	desiredNAT, err := collectConfiguredCTNAT(compiled, installed)
	if err != nil {
		return nil, nil, err
	}

	return staleCTNATBindings(installedNAT, desiredNAT), desiredNAT, nil
}

func reportEffectiveOmitted(ctx context.Context, omitted []OmittedRule) {
	if state := setupStateFromContext(ctx); state != nil && state.reportOmitted != nil {
		state.reportOmitted(omitted)
	}
}

func reportDesiredNAT(ctx context.Context, desired []ctNATBinding) {
	if state := setupStateFromContext(ctx); state != nil && state.reportDesiredNAT != nil {
		state.reportDesiredNAT(desired)
	}
}
