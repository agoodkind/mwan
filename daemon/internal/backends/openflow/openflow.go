package openflow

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
	"net"
	"os"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
)

// BridgeState supplies the bridge datapath ID, live OpenFlow port numbers, and
// optional BFD health overlay resolved by the caller from OVSDB.
type BridgeState struct {
	DatapathID  string
	PortNumbers map[string]uint32
	ApplyBFD    func(health map[string]wanstate.MemberHealth)
}

// InstallHooks supplies optional runtime callbacks for packet-trap
// reconciliation, pending-entry preservation, and conntrack flush tracking.
type InstallHooks struct {
	Watch              *TableWatch
	ReconcileTraps     func(ctx context.Context, traps []packettrap.Trap) error
	PendingOmitted     []ovs.OmittedRule
	PendingCTFlush     []ovs.CTNATBinding
	PreviousDesiredNAT []ovs.CTNATBinding
	ReportOmitted      func([]ovs.OmittedRule)
	ReportDesiredNAT   func([]ovs.CTNATBinding)
	NotifySlow         func()
	IsRejection        func(error) bool
	IsSocketClose      func(error) bool
}

// Client compiles, reads back, and installs OpenFlow 1.5 flows, groups, and
// conntrack flush commands using an injected core/ovs.FlowParser.
type Client struct {
	parser ovs.FlowParser
}

// NewClient constructs an OpenFlow installer client backed by parser.
//
// What it does:
//  1. Stores parser on a new Client for Compile,
//     Readback, and Install calls.
//
// Example:
//
//	libovs.New() -> *Client
func NewClient(parser ovs.FlowParser) *Client {
	return &Client{parser: parser}
}

// Compile builds desired FlowMod and GroupMod messages from config, live port
// numbers, health verdicts, installed state, and active packet traps.
//
// What it does:
//  1. Compiles configured flows, groups, and trap rules
//     against live port numbers and health verdicts.
//
// Example:
//
//	valid config with 2 ports -> CompiledOpenFlow
func (c *Client) Compile(
	ctx context.Context,
	config *ovsconfig.OpenFlowConfig,
	ports map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed *InstalledEntries,
	traps []packettrap.Trap,
) (*CompiledOpenFlow, error) {
	compiled, err := compileOpenFlowForSwitch(
		ctx,
		c.parser,
		config,
		ports,
		health,
		installed,
		traps,
	)
	if err != nil {
		return nil, err
	}

	return &compiled, nil
}

// Readback reads the active flows, groups, and table references from conn.
//
// What it does:
//  1. Queries flows, groups, and table references from
//     the switch connected on conn.
//
// Example:
//
//	connected switch -> InstalledEntries
func (c *Client) Readback(
	ctx context.Context,
	conn net.Conn,
	config *ovsconfig.OpenFlowConfig,
	installed *InstalledEntries,
) (*InstalledEntries, error) {
	return readInstalledSwitchState(ctx, c.parser, conn, config, installed)
}

// ApplyBundle commits flows and groups to conn in an ordered atomic bundle.
//
// What it does:
//  1. Sends an OpenFlow 1.5 bundle containing the given
//     flows and groups over conn.
//  2. Maps rejected flow cookies back to ruleNames on
//     error.
//
// Example:
//
//	valid bundle of 2 flows -> nil error
func (*Client) ApplyBundle(
	ctx context.Context,
	conn net.Conn,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	ruleNames map[uint64]string,
) error {
	return replaceEntries(ctx, conn, flows, groups, ruleNames)
}

// CheckBridge validates the OpenFlow 1.5 handshake and datapath ID on conn.
//
// What it does:
//  1. Performs the OpenFlow 1.5 hello exchange and
//     verifies the switch datapath ID against bridgeID.
//  2. Marks reserved table IDs in reserved.
//
// Example:
//
//	matching datapath ID -> nil error
func (*Client) CheckBridge(
	ctx context.Context,
	conn net.Conn,
	bridgeID string,
	reserved *[256]byte,
) error {
	return checkOpenFlowBridge(ctx, conn, bridgeID, reserved)
}

// CheckExistingBridge verifies that an existing bridge responds on its
// OpenFlow management socket with the expected datapath ID.
//
// What it does:
//  1. Opens the management socket and verifies the
//     bridge datapath ID and table layout.
//  2. Classifies timeouts and socket errors with
//     notifySlow.
//
// Example:
//
//	bridge matching datapathID -> nil error
func (*Client) CheckExistingBridge(
	parent context.Context,
	bridgeName string,
	datapathID string,
	config *ovsconfig.OpenFlowConfig,
	notifySlow func(),
	isRejection func(error) bool,
	isSocketClose func(error) bool,
) error {
	return checkExistingOpenFlowBridge(
		parent,
		bridgeName,
		datapathID,
		config,
		notifySlow,
		isRejection,
		isSocketClose,
	)
}

// FlushStaleCT sends NXT_CT_FLUSH messages for stale NAT bindings followed by
// an OpenFlow barrier.
//
// What it does:
//  1. Encodes and sends one OpenFlow CT flush message
//     for each stale binding on conn.
//  2. Waits for an OpenFlow barrier reply.
//
// Example:
//
//	one stale SNAT binding -> one CT flush frame sent
func (c *Client) FlushStaleCT(
	ctx context.Context,
	conn net.Conn,
	stale []ovs.CTNATBinding,
) error {
	return flushStaleCTEntries(ctx, c.parser, conn, stale)
}

// Install applies BFD overlay, reconciles packet traps, verifies the switch
// datapath ID, and commits changed OpenFlow entries in an atomic bundle.
//
// What it does:
//  1. Connects to the OpenFlow socket and reads current
//     switch state.
//  2. Compiles and commits the desired bundle, then
//     flushes stale CT entries and meters.
//
// Example:
//
//	changed flow priority -> bundle committed
func (c *Client) Install(
	ctx context.Context,
	bridge BridgeState,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
	hooks *InstallHooks,
) error {
	if hooks != nil {
		ctx = withInstallHooks(ctx, hooks)
	}

	var watch *tableWatch
	if hooks != nil {
		watch = hooks.Watch
	}

	if bridge.ApplyBFD != nil {
		bridge.ApplyBFD(health)
	}

	return watch.install(ctx, c.parser, bridge, config, health, refreshTable0)
}

type installHooksKey struct{}

func withInstallHooks(ctx context.Context, hooks *InstallHooks) context.Context {
	if hooks == nil {
		return ctx
	}

	return context.WithValue(ctx, installHooksKey{}, hooks)
}

// WithInstallHooks attaches hooks to ctx for OpenFlow install and conntrack
// diff helpers.
//
// What it does:
//  1. Stores hooks in ctx using the internal install
//     hooks context key.
//
// Example:
//
//	ctx with previousDesiredNAT -> read by ComputeStaleCTNAT
func WithInstallHooks(ctx context.Context, hooks *InstallHooks) context.Context {
	return withInstallHooks(ctx, hooks)
}

func installHooksFromContext(ctx context.Context) *InstallHooks {
	if ctx == nil {
		return nil
	}

	hooks, _ := ctx.Value(installHooksKey{}).(*InstallHooks)

	return hooks
}

// install reconciles packet trap handlers and
// sends the OpenFlow bundle over the switch socket.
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
//   - withSwitch -> installOnSwitch (openflow.go)
//
// What it does:
//  1. Reconciles active packet trap handlers.
//  2. Opens the switch socket and installs the
//     OpenFlow bundle.
func (watch *tableWatch) install(
	ctx context.Context,
	parser ovs.FlowParser,
	bridge BridgeState,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
) error {
	if bridge.DatapathID == "" {
		slog.ErrorContext(
			ctx,
			"OVSDB did not report a datapath ID",
			"bridge",
			config.Bridge,
			"err",
			errOpenFlowBridge,
		)

		return fmt.Errorf(
			"%w: OVSDB did not report a datapath ID for %q",
			errOpenFlowBridge,
			config.Bridge,
		)
	}

	numbers := bridge.PortNumbers
	traps := packettrap.ActiveTraps(config)

	if err := reconcilePacketTrapHandlers(ctx, traps); err != nil {
		return err
	}

	return withSwitch(
		ctx,
		config.OpenFlow.Socket,
		bridge.DatapathID,
		func(conn net.Conn, installed *installedEntries) error {
			if watch != nil && watch.bridge == bridge.DatapathID {
				installed.watch = watch
			}

			return installOnSwitch(
				ctx,
				parser,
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
	if hooks := installHooksFromContext(ctx); hooks != nil && hooks.ReconcileTraps != nil {
		return hooks.ReconcileTraps(ctx, traps)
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
	isRejection func(error) bool,
	isSocketClose func(error) bool,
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

	rejected := IsRejectionError(err)
	if isRejection != nil {
		rejected = isRejection(err)
	}

	closed := errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)
	if isSocketClose != nil {
		closed = isSocketClose(err)
	}

	if !rejected && closed {
		if notifySlow != nil {
			notifySlow()
		}

		slog.ErrorContext(updateCtx, "OpenFlow socket closed during update", "err", err)
	}

	return err
}

func checkExistingOpenFlowBridge(
	parent context.Context,
	bridgeName string,
	datapathID string,
	config *ovsconfig.OpenFlowConfig,
	notifySlow func(),
	isRejection func(error) bool,
	isSocketClose func(error) bool,
) error {
	if datapathID == "" {
		slog.ErrorContext(
			parent,
			"OVSDB did not report a datapath ID",
			"bridge",
			bridgeName,
			"err",
			errOpenFlowBridge,
		)

		return fmt.Errorf(
			"%w: OVSDB did not report a datapath ID for %q",
			errOpenFlowBridge,
			bridgeName,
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
		datapathID,
		func(net.Conn, *installedEntries) error {
			return nil
		},
	)

	return finishOpenFlowError(parent, ctx, notifySlow, isRejection, isSocketClose, err)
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
	parser ovs.FlowParser,
	conn net.Conn,
	config *ovsconfig.OpenFlowConfig,
	installed *installedEntries,
) (*installedEntries, error) {
	var translations *installedEntries
	var err error
	if len(referencedMappings(config)) > 0 {
		translations = installed
		installed.dependencies = make(map[uint32][]bucketProgram)
		err = installed.readTranslationFlows(ctx, parser, conn, config.Flows)
	} else {
		installed.flows, err = readManagedFlows(ctx, conn)
	}

	if err != nil {
		return nil, err
	}

	installed.groups, err = readGroups(ctx, parser, conn, translations)
	if err != nil {
		return nil, err
	}

	if hooks := installHooksFromContext(ctx); hooks != nil && len(hooks.PendingOmitted) > 0 {
		installed.omitted = hooks.PendingOmitted
	}

	return translations, nil
}

func installOnSwitch(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
	config *ovsconfig.OpenFlowConfig,
	numbers map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed installedEntries,
	refreshTable0 bool,
	traps []packettrap.Trap,
) error {
	translations, err := readInstalledSwitchState(ctx, parser, conn, config, &installed)
	if err != nil {
		return err
	}

	staleMeters, err := reconcileTrapMeters(ctx, conn, traps)
	if err != nil {
		return err
	}

	compiled, err := compileOpenFlowForSwitch(
		ctx,
		parser,
		config,
		numbers,
		health,
		&installed,
		traps,
	)
	if err != nil {
		return err
	}

	flows := compiled.flows
	groups := compiled.groups
	effectiveOmitted := compiled.effectiveOmitted

	flowDiff, err := flowChangesWithPreserved(
		parser,
		installed.flows,
		flows,
		installed.preservedFlows,
	)
	if err != nil {
		return err
	}

	staleNAT, desiredNAT, err := computeStaleCTNAT(ctx, parser, installed, compiled)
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

		return finishSwitchInstall(
			ctx,
			parser,
			conn,
			staleMeters,
			effectiveOmitted,
			desiredNAT,
			staleNAT,
		)
	}

	return applySwitchDiff(
		ctx,
		parser,
		conn,
		config,
		translations,
		installed,
		flows,
		flowDiff,
		refresh,
		changes,
		same,
		staleMeters,
		effectiveOmitted,
		desiredNAT,
		staleNAT,
	)
}

func applySwitchDiff(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
	config *ovsconfig.OpenFlowConfig,
	translations *installedEntries,
	installed installedEntries,
	flows []*openflow15.FlowMod,
	flowDiff []*openflow15.FlowMod,
	refresh []*openflow15.FlowMod,
	changes []*openflow15.GroupMod,
	same bool,
	staleMeters []uint32,
	effectiveOmitted []ovs.OmittedRule,
	desiredNAT []ctNATBinding,
	staleNAT []ctNATBinding,
) error {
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

	if err := checkGroupDeletionReferences(
		ctx,
		parser,
		conn,
		flows,
		changes,
		ruleNames,
	); err != nil {
		return err
	}

	if same {
		flowDiff = refresh
	}

	if err := replaceEntries(ctx, conn, flowDiff, changes, ruleNames); err != nil {
		return err
	}

	return finishSwitchInstall(
		ctx,
		parser,
		conn,
		staleMeters,
		effectiveOmitted,
		desiredNAT,
		staleNAT,
	)
}

func finishSwitchInstall(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
	staleMeters []uint32,
	effectiveOmitted []ovs.OmittedRule,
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
	return flushStaleCTEntries(ctx, parser, conn, staleNAT)
}

func computeStaleCTNAT(
	ctx context.Context,
	parser ovs.FlowParser,
	installed installedEntries,
	compiled compiledOpenFlow,
) ([]ctNATBinding, []ctNATBinding, error) {
	installedNAT, err := collectInstalledCTNAT(parser, installed)
	if err != nil {
		return nil, nil, err
	}

	if hooks := installHooksFromContext(ctx); hooks != nil {
		if len(hooks.PendingCTFlush) > 0 {
			installedNAT = append(installedNAT, hooks.PendingCTFlush...)
		}

		if len(hooks.PreviousDesiredNAT) > 0 {
			installedNAT = append(installedNAT, hooks.PreviousDesiredNAT...)
		}
	}

	desiredNAT, err := collectConfiguredCTNAT(parser, compiled, installed)
	if err != nil {
		return nil, nil, err
	}

	return staleCTNATBindings(installedNAT, desiredNAT), desiredNAT, nil
}

func reportEffectiveOmitted(ctx context.Context, omitted []ovs.OmittedRule) {
	if hooks := installHooksFromContext(ctx); hooks != nil && hooks.ReportOmitted != nil {
		hooks.ReportOmitted(omitted)
	}
}

func reportDesiredNAT(ctx context.Context, desired []ctNATBinding) {
	if hooks := installHooksFromContext(ctx); hooks != nil && hooks.ReportDesiredNAT != nil {
		hooks.ReportDesiredNAT(desired)
	}
}
