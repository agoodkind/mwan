package ovs

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"

	ovscore "goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/libovs"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
	"goodkind.io/mwan/daemon/internal/backends/ovsctl"
	"goodkind.io/mwan/daemon/internal/backends/ovsdb"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
)

const (
	testChannelTimeout    = 5 * time.Second
	startupStateAcquiring = "acquiring"
	ovsPIDFileName        = ovsctl.PIDFileName

	mwanFlowCookie         = openflow.MwanFlowCookie
	mwanFlowMask           = openflow.MwanFlowMask
	groupNamespace         = openflow.GroupNamespace
	maxBucketID            = openflow.MaxBucketID
	bundleOverhead         = openflow.BundleOverhead
	flowHeaderLength       = openflow.FlowHeaderLength
	bundleID               = openflow.BundleID
	bundleFlags            = openflow.BundleFlags
	multipartHeaderLength  = openflow.MultipartHeaderLength
	flowUpdateLength       = openflow.FlowUpdateLength
	flowUpdateEvent        = openflow.FlowUpdateEvent
	flowUpdateTable        = openflow.FlowUpdateTable
	flowUpdateReason       = openflow.FlowUpdateReason
	flowUpdateCookie       = openflow.FlowUpdateCookie
	flowRemovedIdleTimeout = openflow.FlowRemovedIdleTimeout
	flowRemovedHardTimeout = openflow.FlowRemovedHardTimeout
	flowRemovedEviction    = openflow.FlowRemovedEviction

	instructionExpression = ovscore.InstructionExpression
	omitReasonNoLocalMAC  = ovscore.OmitReasonNoLocalMAC
	bucketExpression      = ovscore.BucketExpression
	familyIPv4Name        = ovscore.FamilyIPv4Name
	familyIPv6Name        = ovscore.FamilyIPv6Name
	ipv6NextHopMAC        = ovscore.IPv6NextHopMAC
	natDirectionSrc       = ovscore.NATDirectionSrc
	natDirectionDst       = ovscore.NATDirectionDst
	multiportParameter    = nlbackend.MultiportParameter
)

var (
	errTunnelControlPID    = ovsctl.ErrTunnelControlPID
	ControlSocketPath      = ovsctl.ControlSocketPath
	errIndirectLeaseBucket = ovscore.ErrIndirectLeaseBucket

	errCurrentTable         = openflow.ErrCurrentTable
	errFlowSize             = openflow.ErrFlowSize
	errExpression           = openflow.ErrExpression
	errDuplicateFlow        = openflow.ErrDuplicateFlow
	errGroupID              = openflow.ErrGroupID
	errGroupType            = openflow.ErrGroupType
	errBucketID             = openflow.ErrBucketID
	errNonSelectWeight      = openflow.ErrNonSelectWeight
	errFastFailoverWatch    = openflow.ErrFastFailoverWatch
	errNonFastFailoverWatch = openflow.ErrNonFastFailoverWatch
	errUnknownWatchPort     = openflow.ErrUnknownWatchPort
	errWatchGroupSelf       = openflow.ErrWatchGroupSelf
	errForeignFlow          = openflow.ErrForeignFlow
	errReferencedGroup      = openflow.ErrReferencedGroup
	errFlowDescription      = openflow.ErrFlowDescription
	errTableChange          = openflow.ErrTableChange
	errDOCASettings         = ovsdb.ErrDOCASettings
	errBFDOwner             = ovsdb.ErrBFDOwner
	errPortNumber           = ovsdb.ErrPortNumber

	readManagedFlows             = openflow.ReadManagedFlows
	checkForeignFlowConflicts    = openflow.CheckForeignFlowConflicts
	replaceEntries               = openflow.ReplaceEntries
	sendOpenFlow                 = openflow.SendOpenFlow
	readOpenFlow                 = openflow.ReadOpenFlow
	writeOpenFlow                = openflow.WriteOpenFlow
	stageBundle                  = openflow.StageBundle
	groupChanges                 = openflow.GroupChanges
	ruleKey                      = openflow.RuleKey
	groupDescriptionKey          = openflow.GroupDescriptionKey
	switchPreservesManagedConfig = openflow.SwitchPreservesManagedConfig
	table0RefreshFlows           = openflow.Table0RefreshFlows
	entryActive                  = openflow.EntryActive
	marshalComparison            = openflow.MarshalComparison
	mutuallyExclusiveConditions  = openflow.MutuallyExclusiveConditions
	withSwitch                   = openflow.WithSwitch
	checkOpenFlowBridge          = openflow.CheckOpenFlowBridge
	readDescriptions             = openflow.ReadDescriptions
	visitDescriptions            = openflow.VisitDescriptions
	isUnhealthyGated             = ovscore.IsUnhealthyGated
	checkMultiport               = nlbackend.CheckMultiport
	closeDatabase                = ovsdb.CloseDatabase
	newOVSDBBackoff              = ovsdb.NewOVSDBBackoff
	watchBFDDisconnect           = ovsdb.WatchBFDDisconnect
	readSwitch                   = ovsdb.ReadSwitch
	applyBFD                     = ovsdb.ApplyBFD
	bridgePortNumbers            = ovsdb.BridgePortNumbers
	cloneOptionalInt             = ovsdb.CloneOptionalInt
	portsDiffer                  = ovsdb.PortsDiffer
	OmitReasonNoLocalMAC         = omitReasonNoLocalMAC
)

type (
	neighborEvent          = nlbackend.NeighborUpdateEvent
	expressionType         = ovscore.ExpressionType
	installedEntries       = openflow.InstalledEntries
	flowIdentity           = openflow.FlowIdentity
	flowContents           = openflow.FlowContents
	installedGroup         = openflow.InstalledGroup
	wireInstruction        = openflow.WireInstruction
	openFlowRejectionError = openflow.RejectionError
	bridgeRow              = ovsdb.BridgeRow
	portRow                = ovsdb.PortRow
	interfaceRow           = ovsdb.InterfaceRow
	switchRow              = ovsdb.SwitchRow
)

func marshalText(
	kind ovscore.ExpressionType,
	expr string,
	numbers map[string]uint32,
) ([]byte, error) {
	return libovs.New().MarshalText(kind, expr, numbers)
}

func compileOpenFlow(
	ctx context.Context,
	cfg *ovsconfig.OpenFlowConfig,
	ports map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed *installedEntries,
) ([]*openflow15.FlowMod, []*openflow15.GroupMod, []OmittedRule, error) {
	return openflow.CompileOpenFlow(ctx, libovs.New(), cfg, ports, health, installed)
}

func compileGroups(
	ctx context.Context,
	groups []ovsconfig.Group,
	ports map[string]uint32,
) ([]*openflow15.GroupMod, error) {
	return openflow.CompileGroups(ctx, libovs.New(), groups, ports)
}

func compileGroup(
	ctx context.Context,
	group ovsconfig.Group,
	ports map[string]uint32,
) (*openflow15.GroupMod, error) {
	return openflow.CompileGroup(ctx, libovs.New(), group, ports)
}

func compileFlows(
	ctx context.Context,
	flows []ovsconfig.Flow,
	ports map[string]uint32,
) ([]*openflow15.FlowMod, error) {
	return openflow.CompileFlows(ctx, libovs.New(), flows, ports)
}

func flowChanges(
	installed map[flowIdentity]flowContents,
	desired []*openflow15.FlowMod,
) ([]*openflow15.FlowMod, error) {
	return openflow.FlowChanges(libovs.New(), installed, desired)
}

func flowChangesWithPreserved(
	installed map[flowIdentity]flowContents,
	desired []*openflow15.FlowMod,
	preserved map[flowIdentity]bool,
) ([]*openflow15.FlowMod, error) {
	return openflow.FlowChangesWithPreserved(libovs.New(), installed, desired, preserved)
}

func rulesMatch(
	installed map[flowIdentity]flowContents,
	desired []*openflow15.FlowMod,
) (bool, error) {
	return openflow.RulesMatch(libovs.New(), installed, desired)
}

func checkGroupDeletionReferences(
	ctx context.Context,
	conn net.Conn,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	ruleNames map[uint64]string,
) error {
	return openflow.CheckGroupDeletionReferences(ctx, libovs.New(), conn, flows, groups, ruleNames)
}

func sendChannel[Value any](t *testing.T, ch chan<- Value, value Value, label string) {
	t.Helper()

	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	select {
	case ch <- value:
	case <-timer.C:
		t.Fatalf("timed out sending %s", label)
	}
}

func receiveChannel[Value any](t *testing.T, ch <-chan Value, label string) Value {
	t.Helper()

	timer := time.NewTimer(testChannelTimeout)
	defer timer.Stop()

	select {
	case value := <-ch:
		return value
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", label)

		var zero Value

		return zero
	}
}

func assertPending(t *testing.T, done <-chan error, label string) {
	t.Helper()

	select {
	case err := <-done:
		t.Fatalf("%s exited early with %v", label, err)
	default:
	}
}

func resolveLeaseSnapshot(
	connections map[string]wanstate.ConnectionState,
	now time.Time,
) map[string]resolvedConnectionLeases {
	return ovscore.ResolveLeaseSnapshot(connections, now, nil, nil)
}

func testBridgeConfig(ports ...ovsconfig.Port) ovsconfig.Config {
	return ovsconfig.Config{
		Socket:           "/run/openvswitch/db.sock",
		Bridge:           "br-mwan",
		DatapathType:     "netdev",
		TimeoutMillis:    5000,
		StatusPollMillis: 50,
		Ports:            ports,
	}
}

func marshalFlow(
	ctx context.Context,
	flow ovsconfig.Flow,
	numbers map[string]uint32,
) (*openflow15.FlowMod, error) {
	return openflow.MarshalFlow(ctx, libovs.New(), flow, numbers)
}

func marshalMatchFields(match *ovsconfig.Match, numbers map[string]uint32) ([][]byte, error) {
	return ovscore.MarshalMatchFields(libovs.New(), match, numbers)
}

func marshalActionFields(
	kind expressionType,
	actions []ovsconfig.Action,
	numbers map[string]uint32,
) ([][]byte, error) {
	return ovscore.MarshalActionFields(libovs.New(), kind, actions, numbers)
}

func inspectActions(
	data []byte,
	bucket bool,
	tables *[256]byte,
) (ovscore.BucketProgram, error) {
	return libovs.New().InspectActions(data, bucket, tables)
}

func validateFlowWire(data []byte) error {
	return libovs.New().ValidateFlowWire(data)
}

func marshalCTFlush(zone uint16, addr netip.Addr, matchReplyDst bool) ([]byte, error) {
	return libovs.New().MarshalCTFlush(zone, addr, matchReplyDst)
}

func compileOpenFlowForSwitch(
	ctx context.Context,
	config *ovsconfig.OpenFlowConfig,
	ports map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed *installedEntries,
	traps []packettrap.Trap,
) (openflow.CompiledOpenFlow, error) {
	return openflow.CompileOpenFlowForSwitch(
		ctx,
		libovs.New(),
		config,
		ports,
		health,
		installed,
		traps,
	)
}

func computeStaleCTNAT(
	ctx context.Context,
	installed installedEntries,
	compiled openflow.CompiledOpenFlow,
) ([]openflow.CTNATBinding, []openflow.CTNATBinding, error) {
	if state := setupStateFromContext(ctx); state != nil {
		ctx = openflow.WithInstallHooks(
			ctx,
			&openflow.InstallHooks{
				PendingCTFlush:     state.pendingCTFlush,
				PreviousDesiredNAT: state.previousDesiredNAT,
			},
		)
	}

	return openflow.ComputeStaleCTNAT(ctx, libovs.New(), installed, compiled)
}

func collectInstalledCTNAT(installed installedEntries) ([]openflow.CTNATBinding, error) {
	return openflow.CollectInstalledCTNAT(libovs.New(), installed)
}

func collectDesiredCTNAT(
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	installed installedEntries,
) ([]openflow.CTNATBinding, error) {
	return openflow.CollectDesiredCTNAT(libovs.New(), flows, groups, installed)
}

func installWithWatch(watch *tableWatch) ruleInstaller {
	return func(
		ctx context.Context,
		database databaseClient,
		config ovsconfig.Config,
		health map[string]wanstate.MemberHealth,
		refreshTable0 bool,
	) error {
		state := setupStateFromContext(ctx)
		if state == nil {
			state = &setupContextState{}
			ctx = withSetupState(ctx, state)
		}

		state.watch = watch

		return installOpenFlow(ctx, database, config, health, refreshTable0)
	}
}
