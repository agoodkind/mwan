package openflow

// Exported OpenFlow wire types, constants, errors, and compiler helpers used
// by daemon/internal/dataplane/ovs white-box verification suites.

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"antrea.io/libOpenflow/common"
	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
)

type (
	// FlowIdentity identifies an OpenFlow rule by table, priority, and match.
	FlowIdentity = flowIdentity
	// FlowContents stores the cookie and encoded instructions of a flow.
	FlowContents = flowContents
	// FlowKey pairs a FlowIdentity with its FlowContents.
	FlowKey = flowKey
	// Occupancy snapshots table reference counts and verification state.
	Occupancy = occupancy
	// CTNATBinding records a conntrack NAT binding extracted from a rule.
	CTNATBinding = ctNATBinding
	// InstalledGroup stores group bucket state read from a switch.
	InstalledGroup = installedGroup
	// WireInstruction carries an encoded OpenFlow instruction.
	WireInstruction = wireInstruction
	// RejectionError reports an OpenFlow error reply from a switch.
	RejectionError = openFlowRejectionError
)

// Protocol and framing constants shared with dataplane/ovs tests.
const (
	MwanFlowCookie         = mwanFlowCookie
	MwanFlowMask           = mwanFlowMask
	GroupNamespace         = groupNamespace
	MaxBucketID            = maxBucketID
	BundleOverhead         = bundleOverhead
	FlowHeaderLength       = flowHeaderLength
	BundleID               = bundleID
	BundleFlags            = bundleFlags
	MultipartHeaderLength  = multipartHeaderLength
	FlowUpdateLength       = flowUpdateLength
	FlowUpdateEvent        = flowUpdateEvent
	FlowUpdateTable        = flowUpdateTable
	FlowUpdateReason       = flowUpdateReason
	FlowUpdateCookie       = flowUpdateCookie
	FlowRemovedIdleTimeout = flowRemovedIdleTimeout
	FlowRemovedHardTimeout = flowRemovedHardTimeout
	FlowRemovedEviction    = flowRemovedEviction
)

// Sentinel errors shared with dataplane/ovs tests.
var (
	ErrCurrentTable         = errCurrentTable
	ErrFlowSize             = errFlowSize
	ErrExpression           = ovs.ErrExpression
	ErrDuplicateFlow        = errDuplicateFlow
	ErrGroupID              = errGroupID
	ErrGroupType            = errGroupType
	ErrBucketID             = errBucketID
	ErrNonSelectWeight      = errNonSelectWeight
	ErrFastFailoverWatch    = errFastFailoverWatch
	ErrNonFastFailoverWatch = errNonFastFailoverWatch
	ErrUnknownWatchPort     = errUnknownWatchPort
	ErrWatchGroupSelf       = errWatchGroupSelf
	ErrForeignFlow          = errForeignFlow
	ErrReferencedGroup      = errReferencedGroup
	ErrFlowDescription      = errFlowDescription
	ErrTableChange          = errTableChange
)

// Exported compiler and wire helper functions.
var (
	CompileOpenFlow              = compileOpenFlow
	CompileGroups                = compileGroups
	CompileGroup                 = compileGroup
	CompileFlows                 = compileFlows
	FlowChanges                  = flowChanges
	FlowChangesWithPreserved     = flowChangesWithPreserved
	RulesMatch                   = rulesMatch
	ReadManagedFlows             = readManagedFlows
	CheckForeignFlowConflicts    = checkForeignFlowConflicts
	CheckGroupDeletionReferences = checkGroupDeletionReferences
	ReplaceEntries               = replaceEntries
	SendOpenFlow                 = sendOpenFlow
	ReadOpenFlow                 = readOpenFlow
	WriteOpenFlow                = writeOpenFlow
	StageBundle                  = stageBundle
	GroupChanges                 = groupChanges
	RuleKey                      = ruleKey
	GroupDescriptionKey          = groupDescriptionKey
	SwitchPreservesManagedConfig = switchPreservesManagedConfig
	Table0RefreshFlows           = table0RefreshFlows
	EntryActive                  = entryActive
	MarshalFlow                  = marshalFlow
	MarshalComparison            = marshalComparison
	CompileOpenFlowForSwitch     = compileOpenFlowForSwitch
	ComputeStaleCTNAT            = computeStaleCTNAT
	CollectInstalledCTNAT        = collectInstalledCTNAT
	CollectDesiredCTNAT          = collectDesiredCTNAT
	MutuallyExclusiveConditions  = mutuallyExclusiveConditions
	WithSwitch                   = withSwitch
	CheckOpenFlowBridge          = checkOpenFlowBridge
	ReadDescriptions             = readDescriptions
	VisitDescriptions            = visitDescriptions
)

// NewFlowIdentity constructs a flowIdentity for dataplane/ovs tests.
//
// What it does:
//  1. Packages table, priority, and match text into an
//     opaque FlowIdentity key.
//
// Example:
//
//	table=0, priority=100, match="ip" -> FlowIdentity
func NewFlowIdentity(table uint8, priority uint16, match string) FlowIdentity {
	return flowIdentity{table: table, priority: priority, match: match}
}

// NewFlowContents constructs a flowContents for dataplane/ovs tests.
//
// What it does:
//  1. Packages cookie and instructions into a
//     FlowContents value with an empty rawMatch.
//
// Example:
//
//	cookie=1, instructions="" -> FlowContents
func NewFlowContents(cookie uint64, instructions string) FlowContents {
	return flowContents{
		cookie:       cookie,
		instructions: instructions,
		rawMatch:     "",
	}
}

// Cookie returns the OpenFlow flow cookie.
//
// What it does:
//  1. Returns the stored 64-bit OpenFlow flow cookie.
//
// Example:
//
//	managed flow -> 0x6d77616e00000001
func (c FlowContents) Cookie() uint64 { return c.cookie }

// Instructions returns the encoded OpenFlow instructions string.
//
// What it does:
//  1. Provides test access to Instructions.
//
// Example:
//
//	dataplane/ovs white-box test calls Instructions
func (c FlowContents) Instructions() string { return c.instructions }

// Flows returns the compiled OpenFlow flow mods.
//
// What it does:
//  1. Provides test access to Flows.
//
// Example:
//
//	dataplane/ovs white-box test calls Flows
func (c CompiledOpenFlow) Flows() []*openflow15.FlowMod { return c.flows }

// Groups returns the compiled OpenFlow group mods.
//
// What it does:
//  1. Provides test access to Groups.
//
// Example:
//
//	dataplane/ovs white-box test calls Groups
func (c CompiledOpenFlow) Groups() []*openflow15.GroupMod { return c.groups }

// WithRawMatch returns a copy of c with rawMatch set for dataplane/ovs tests.
//
// What it does:
//  1. Provides test access to WithRawMatch.
//
// Example:
//
//	dataplane/ovs white-box test calls WithRawMatch
func (c FlowContents) WithRawMatch(rawMatch string) FlowContents {
	c.rawMatch = rawMatch

	return c
}

// Identity returns the flow identity portion of a flowKey.
//
// What it does:
//  1. Provides test access to Identity.
//
// Example:
//
//	dataplane/ovs white-box test calls Identity
func (k FlowKey) Identity() FlowIdentity { return k.identity }

// Contents returns the flow contents portion of a flowKey.
//
// What it does:
//  1. Provides test access to Contents.
//
// Example:
//
//	dataplane/ovs white-box test calls Contents
func (k FlowKey) Contents() FlowContents { return k.contents }

// NewInstalledGroup constructs an installedGroup for dataplane/ovs tests.
//
// What it does:
//  1. Provides test access to NewInstalledGroup.
//
// Example:
//
//	dataplane/ovs white-box test calls NewInstalledGroup
func NewInstalledGroup(
	key string,
	buckets map[uint32]bool,
	bucketWire map[uint32][]byte,
	bucketPos map[uint32]int,
) InstalledGroup {
	return installedGroup{
		key:        key,
		buckets:    buckets,
		bucketWire: bucketWire,
		bucketPos:  bucketPos,
	}
}

// NewInstalledEntries constructs an InstalledEntries value for dataplane/ovs
// tests.
//
// What it does:
//  1. Provides test access to NewInstalledEntries.
//
// Example:
//
//	dataplane/ovs white-box test calls NewInstalledEntries
func NewInstalledEntries(
	flows map[FlowIdentity]FlowContents,
	groups map[uint32]InstalledGroup,
) InstalledEntries {
	return InstalledEntries{
		flows:          flows,
		groups:         groups,
		watch:          nil,
		managedOnly:    false,
		dependencies:   nil,
		references:     [256]byte{},
		omitted:        nil,
		preservedFlows: nil,
	}
}

// Flows returns the installed flow map.
//
// What it does:
//  1. Provides test access to Flows.
//
// Example:
//
//	dataplane/ovs white-box test calls Flows
func (e *InstalledEntries) Flows() map[FlowIdentity]FlowContents { return e.flows }

// SetFlows sets the installed flow map.
//
// What it does:
//  1. Provides test access to SetFlows.
//
// Example:
//
//	dataplane/ovs white-box test calls SetFlows
func (e *InstalledEntries) SetFlows(flows map[FlowIdentity]FlowContents) { e.flows = flows }

// Groups returns the installed group map.
//
// What it does:
//  1. Provides test access to Groups.
//
// Example:
//
//	dataplane/ovs white-box test calls Groups
func (e *InstalledEntries) Groups() map[uint32]InstalledGroup { return e.groups }

// SetGroups sets the installed group map.
//
// What it does:
//  1. Provides test access to SetGroups.
//
// Example:
//
//	dataplane/ovs white-box test calls SetGroups
func (e *InstalledEntries) SetGroups(groups map[uint32]InstalledGroup) { e.groups = groups }

// Omitted returns pending omitted rules.
//
// What it does:
//  1. Provides test access to Omitted.
//
// Example:
//
//	dataplane/ovs white-box test calls Omitted
func (e *InstalledEntries) Omitted() []ovs.OmittedRule { return e.omitted }

// SetOmitted sets pending omitted rules.
//
// What it does:
//  1. Provides test access to SetOmitted.
//
// Example:
//
//	dataplane/ovs white-box test calls SetOmitted
func (e *InstalledEntries) SetOmitted(omitted []ovs.OmittedRule) { e.omitted = omitted }

// PreservedFlows returns the preserved flow identity set.
//
// What it does:
//  1. Provides test access to PreservedFlows.
//
// Example:
//
//	dataplane/ovs white-box test calls PreservedFlows
func (e *InstalledEntries) PreservedFlows() map[FlowIdentity]bool { return e.preservedFlows }

// SetPreservedFlows sets the preserved flow identity set.
//
// What it does:
//  1. Provides test access to SetPreservedFlows.
//
// Example:
//
//	dataplane/ovs white-box test calls SetPreservedFlows
func (e *InstalledEntries) SetPreservedFlows(preserved map[FlowIdentity]bool) {
	e.preservedFlows = preserved
}

// References returns the foreign table reference counts.
//
// What it does:
//  1. Provides test access to References.
//
// Example:
//
//	dataplane/ovs white-box test calls References
func (e *InstalledEntries) References() [256]byte { return e.references }

// ManagedOnly reports whether readback only scanned
// managed flows.
//
// What it does:
//  1. Provides test access to ManagedOnly.
//
// Example:
//
//	dataplane/ovs white-box test calls ManagedOnly
func (e *InstalledEntries) ManagedOnly() bool { return e.managedOnly }

// SetWatch attaches a TableWatch to e.
//
// What it does:
//  1. Provides test access to SetWatch.
//
// Example:
//
//	dataplane/ovs white-box test calls SetWatch
func (e *InstalledEntries) SetWatch(watch *TableWatch) { e.watch = watch }

// ReadTranslationFlows reads translation flows using the supplied parser.
//
// What it does:
//  1. Provides test access to ReadTranslationFlows.
//
// Example:
//
//	dataplane/ovs white-box test calls ReadTranslationFlows
func (e *InstalledEntries) ReadTranslationFlows(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
	rules []ovsconfig.Flow,
) error {
	return e.readTranslationFlows(ctx, parser, conn, rules)
}

// NewTableWatch constructs a TableWatch for dataplane/ovs tests.
//
// What it does:
//  1. Provides test access to NewTableWatch.
//
// Example:
//
//	dataplane/ovs white-box test calls NewTableWatch
func NewTableWatch(conn net.Conn, done chan struct{}, request func(string)) *TableWatch {
	return &tableWatch{
		conn:     conn,
		done:     done,
		request:  request,
		parser:   nil,
		bridge:   "",
		previous: nil,
		mu:       sync.Mutex{},
		state:    occupancy{tables: [256]byte{}, generation: 0, verified: false},
		revision: 0,
		barrier:  0,
		reply:    nil,
	}
}

// Seed initializes a TableWatch generation and table reference counts.
//
// What it does:
//  1. Provides test access to Seed.
//
// Example:
//
//	dataplane/ovs white-box test calls Seed
func (w *TableWatch) Seed(generation uint64, tables [256]byte) { w.seed(generation, tables) }

// SetState sets the TableWatch occupancy snapshot directly for tests.
//
// What it does:
//  1. Provides test access to SetState.
//
// Example:
//
//	dataplane/ovs white-box test calls SetState
func (w *TableWatch) SetState(tables [256]byte, generation uint64, verified bool) {
	w.state = occupancy{tables: tables, generation: generation, verified: verified}
}

// Observe handles a raw OpenFlow message for the TableWatch.
//
// What it does:
//  1. Provides test access to Observe.
//
// Example:
//
//	dataplane/ovs white-box test calls Observe
func (w *TableWatch) Observe(header common.Header, frame []byte) error {
	return w.observe(header, frame)
}

// Checkpoint returns the verified occupancy state from the TableWatch.
//
// What it does:
//  1. Provides test access to Checkpoint.
//
// Example:
//
//	dataplane/ovs white-box test calls Checkpoint
func (w *TableWatch) Checkpoint(ctx context.Context) (Occupancy, error) {
	return w.checkpoint(ctx)
}

// Verified reports whether the occupancy snapshot is verified.
//
// What it does:
//  1. Provides test access to Verified.
//
// Example:
//
//	dataplane/ovs white-box test calls Verified
func (o Occupancy) Verified() bool { return o.verified }

// Tables returns the occupancy snapshot table counts.
//
// What it does:
//  1. Provides test access to Tables.
//
// Example:
//
//	dataplane/ovs white-box test calls Tables
func (o Occupancy) Tables() [256]byte { return o.tables }

// Listen runs one monitor connection for target.
//
// What it does:
//  1. Converts target to internal monitorTarget and
//     runs listen until ctx cancels or socket closes.
//
// Example:
//
//	dataplane/ovs test calls target.Listen
func (target MonitorTarget) Listen(
	ctx context.Context,
	ready func(*TableWatch),
	request func(string),
) error {
	internal := monitorTarget{
		bridge:       target.Bridge,
		socket:       target.Socket,
		timeout:      target.Timeout,
		pollInterval: target.PollInterval,
		reconnectMax: target.ReconnectMax,
		translations: target.Translations,
		bfd:          target.BFD,
		connectDB:    target.ConnectDB,
		parser:       target.Parser,
	}

	return internal.listen(ctx, ready, request)
}

// Bridge returns the switch datapath ID for w.
//
// What it does:
//  1. Provides test access to Bridge.
//
// Example:
//
//	dataplane/ovs test calls watch.Bridge
func (w *TableWatch) Bridge() string { return w.bridge }

// Close closes the underlying OpenFlow monitor socket.
//
// What it does:
//  1. Closes the monitor connection owned by w.
//
// Example:
//
//	dataplane/ovs test calls watch.Close
func (w *TableWatch) Close() error {
	if err := w.conn.Close(); err != nil {
		slog.Warn("OpenFlow table watch close failed", "err", err)

		return fmt.Errorf("close OpenFlow table watch connection: %w", err)
	}

	return nil
}

// Done returns the channel closed when w stops.
//
// What it does:
//  1. Provides test access to Done.
//
// Example:
//
//	dataplane/ovs test waits on watch.Done
func (w *TableWatch) Done() <-chan struct{} { return w.done }

// Change applies a raw OpenFlow flow-monitor update record.
//
// What it does:
//  1. Provides test access to Change.
//
// Example:
//
//	dataplane/ovs white-box test calls Change
func (w *TableWatch) Change(record []byte) error { return w.change(record) }

// Verified reports whether the TableWatch occupancy snapshot is verified.
//
// What it does:
//  1. Provides test access to Verified.
//
// Example:
//
//	dataplane/ovs white-box test calls Verified
func (w *TableWatch) Verified() bool { return w.state.verified }

// Generation returns the current TableWatch invalidation generation.
//
// What it does:
//  1. Provides test access to Generation.
//
// Example:
//
//	dataplane/ovs white-box test calls Generation
func (w *TableWatch) Generation() uint64 { return w.state.generation }

// Tables returns the current TableWatch table occupancy counts.
//
// What it does:
//  1. Provides test access to Tables.
//
// Example:
//
//	dataplane/ovs white-box test calls Tables
func (w *TableWatch) Tables() [256]byte { return w.state.tables }

// NewRejectionError constructs a RejectionError for dataplane/ovs tests.
//
// What it does:
//  1. Provides test access to NewRejectionError.
//
// Example:
//
//	dataplane/ovs white-box test calls NewRejectionError
func NewRejectionError(xid uint32, kind, code uint16) *RejectionError {
	return &openFlowRejectionError{xid: xid, kind: kind, code: code}
}

// XID returns the rejected OpenFlow transaction ID.
//
// What it does:
//  1. Provides test access to XID.
//
// Example:
//
//	dataplane/ovs white-box test calls XID
func (r *RejectionError) XID() uint32 { return r.xid }

// Kind returns the rejected OpenFlow error type.
//
// What it does:
//  1. Provides test access to Kind.
//
// Example:
//
//	dataplane/ovs white-box test calls Kind
func (r *RejectionError) Kind() uint16 { return r.kind }

// Code returns the rejected OpenFlow error code.
//
// What it does:
//  1. Provides test access to Code.
//
// Example:
//
//	dataplane/ovs white-box test calls Code
func (r *RejectionError) Code() uint16 { return r.code }

// NewCTFlushError constructs a CTFlushError for dataplane/ovs tests.
//
// What it does:
//  1. Provides test access to NewCTFlushError.
//
// Example:
//
//	dataplane/ovs white-box test calls NewCTFlushError
func NewCTFlushError(stale []CTNATBinding, err error) *CTFlushError {
	return &ctFlushError{stale: stale, err: err}
}
