package ovs

import (
	"errors"
	"net/netip"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/ovsconfig"
)

// ModuleName identifies the OVS controller module.
const ModuleName = "ovs"

// Shared OpenFlow wire and expression constants.
const (
	OXMHeaderSize  = 4
	GroupNamespace = 0x6d770000
	MaxGroupID     = 65535
	MaxFlowSize    = 65535

	StartupStateUnknown = "unknown"
)

// Omission reasons reported when required live values are unavailable.
const (
	OmitReasonNoLease        = "no lease"
	OmitReasonNoPrefix       = "no delegated prefix"
	OmitReasonNoNextHop      = "no next-hop hardware address"
	OmitReasonNoLocalMAC     = "no local hardware address"
	OmitReasonAmbiguous      = "ambiguous live value"
	OmitReasonPrefixTooSmall = "delegated prefix too small"
)

// Sentinel errors shared across core/ovs and concrete backends.
var (
	ErrTextNUL         = errors.New("OpenFlow expressions and port names cannot contain NUL")
	ErrExpression      = errors.New("invalid OpenFlow expression entry")
	ErrFlowSize        = errors.New("OpenFlow expression exceeds maximum size")
	ErrUnknownFlowPort = errors.New("OpenFlow port name or number is invalid")
	ErrCTFlushFailed   = errors.New("OpenFlow conntrack flush failed")

	errTextNUL    = ErrTextNUL
	errExpression = ErrExpression
)

// ExpressionType selects the OpenFlow expression grammar for FlowParser.
type ExpressionType int

// Expression grammar kinds parsed by FlowParser.
const (
	MatchExpression ExpressionType = iota
	InstructionExpression
	BucketExpression
)

// BucketProgram stores compiled OpenFlow bucket action bytes and control flags.
type BucketProgram struct {
	Actions      []byte
	CurrentTable bool
	HasGroup     bool
	Group        uint32
}

// CTNATBinding stores a conntrack NAT address range bound to a zone.
type CTNATBinding struct {
	Zone    uint16
	IsSNAT  bool
	AddrMin netip.Addr
	AddrMax netip.Addr
}

// DeleteLearnedTarget identifies learned OpenFlow rules targeted for deletion.
type DeleteLearnedTarget struct {
	TableID uint8
	Cookie  uint64
}

// ApplyOutcome classifies the switch forwarding state
// after an OVS configuration apply attempt.
type ApplyOutcome int

// Switch forwarding outcomes reported by the OVS module.
const (
	// ApplyOutcomeUnknown means switch forwarding
	// state cannot be confirmed.
	ApplyOutcomeUnknown ApplyOutcome = iota
	// ApplyOutcomeApplied means the latest desired
	// rules committed on the active switch connection.
	ApplyOutcomeApplied
	// ApplyOutcomeRejectedRestored means OVS rejected
	// a change and prior ports were verified restored.
	ApplyOutcomeRejectedRestored
	// ApplyOutcomeRestorePending means OVS rejected a
	// change and rollback timed out or hit a socket
	// error while prior rules still forward.
	ApplyOutcomeRestorePending
)

// String returns a human-readable label for o.
//
// Callstack: logging > OVS > [outcome label]
//
// Called by:
//
//	test diagnostics and status formatting
//
// What it does:
//  1. Maps each ApplyOutcome constant to a short
//     kebab-case label for logs and assertions.
//
// Example:
//
//	ApplyOutcomeRestorePending.String() returns
//	"restore-pending".
func (o ApplyOutcome) String() string {
	switch o {
	case ApplyOutcomeApplied:
		return "applied"
	case ApplyOutcomeRejectedRestored:
		return "rejected-restored"
	case ApplyOutcomeRestorePending:
		return "restore-pending"
	case ApplyOutcomeUnknown:
		return StartupStateUnknown
	default:
		return StartupStateUnknown
	}
}

// ForwardingActive reports whether confirmed forwarding
// rules remain installed on the switch for o.
//
// Callstack: readiness > OVS > [outcome check]
//
// Called by:
//
//	module.OpenFlowApplied (module.go)
//	Dataplane.EvaluateReadiness (readiness.go)
//
// What it does:
//  1. Returns true when desired rules are applied,
//     when prior rules were restored after a
//     rejection, or while rollback verification is
//     still pending on an active switch connection.
//
// Example:
//
//	When a port edit is rejected and rollback times
//	out while prior rules still forward, returns
//	true so BGP routes stay announced.
func (o ApplyOutcome) ForwardingActive() bool {
	return o == ApplyOutcomeApplied ||
		o == ApplyOutcomeRejectedRestored ||
		o == ApplyOutcomeRestorePending
}

// LiveValueState classifies whether a dynamic OVS rule value is resolved,
// temporarily pending, or confirmed withdrawn.
type LiveValueState uint8

// Dynamic live-value states used for OpenFlow rule compilation.
const (
	// LiveValuePending means the value is not yet known or is temporarily
	// unresolved without a confirmed withdrawal event.
	LiveValuePending LiveValueState = iota
	// LiveValueKnown means a valid, unexpired value is available to bind.
	LiveValueKnown
	// LiveValueWithdrawn means a confirmed event removed or invalidated the
	// value, such as lease expiry, DHCP NAK, prefix withdrawal, or link loss.
	LiveValueWithdrawn
)

// String returns a human-readable label for state.
//
// Callstack: logging > OVS > [live value label]
//
// Called by:
//
//	diagnostics, alerts, and unit tests
//
// What it does:
//  1. Maps each LiveValueState to a short label.
//
// Example:
//
//	LiveValuePending.String() returns "pending".
func (state LiveValueState) String() string {
	switch state {
	case LiveValuePending:
		return "pending"
	case LiveValueKnown:
		return "known"
	case LiveValueWithdrawn:
		return "withdrawn"
	default:
		return StartupStateUnknown
	}
}

// OmittedRule records an OpenFlow flow, group bucket, or NPTv6 mapping that
// could not be compiled because a required live value was unavailable.
type OmittedRule struct {
	Rule       string
	Connection string
	Family     string
	Reason     string
	State      LiveValueState

	FlowCookie uint64
	FlowTable  uint8
	GroupID    uint32
	BucketID   uint32
	IsBucket   bool
	IsMapping  bool
}

// Loader returns the current OVS configuration snapshot from the active
// network document store.
type Loader func() (ovsconfig.Config, error)

var _ controller.ModuleConfig = Loader(nil)

// ModuleConfigName identifies this configuration for the controller registry.
//
// Example:
//
//	returns "ovs" so controller matches ModuleConfigs["ovs"].
func (Loader) ModuleConfigName() string {
	return ModuleName
}

// EqualSettings reports whether another module config is also an OVS loader.
//
// Example:
//
//	Input:  Loader(fn), Loader(other)
//	Output: true
func (Loader) EqualSettings(other controller.ModuleConfig) bool {
	_, ok := other.(Loader)

	return ok
}
