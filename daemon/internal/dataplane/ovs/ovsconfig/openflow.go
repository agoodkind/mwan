package ovsconfig

// Typed OpenFlow match and action models represent every YANG-validated rule
// without free-text field or action strings. Cloning methods isolate slices
// and pointers before lease binding or controller worker handoff.
//
// Example:
//
//	Input:  Action with PushVLAN VLANID 200 and Output "p0"
//	Output: independent deep copy for worker reconciliation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"goodkind.io/mwan/daemon/internal/nat64policy"
)

// OpenFlow protocol keywords, VLAN EtherTypes, and field bounds.
const (
	MinVLANID          = 1
	MaxVLANID          = 4094
	MaxRegisterIndex   = 15
	MaxRegisterBit     = 31
	MaxTableID         = 254
	MaxLogicalGroupID  = 65535
	MaxDSCP            = 63
	VLANEtherType8021Q = "0x8100"
	VLANEtherType8021A = "0x88a8"
	NAT64PrefixBits    = nat64policy.PrefixBits
	NAT64ModeSIIT      = nat64policy.ModeSIIT
	NAT64ModePool      = nat64policy.ModePool
	NAT64ModeBIB       = nat64policy.ModeBIB
	NAT64Dir6To4       = nat64policy.Dir6To4
	NAT64Dir4To6       = nat64policy.Dir4To6
)

var errInvalidFrameSize = errors.New(
	"check-pkt-larger bytes must be 1..65535 or ${link-mtu:<interface>}",
)

// Protocol identifies a canonical OpenFlow protocol match keyword.
type Protocol string

// Canonical OpenFlow protocol match keywords accepted by the YANG schema.
const (
	ProtocolARP   Protocol = "arp"
	ProtocolIP    Protocol = "ip"
	ProtocolIPv6  Protocol = "ipv6"
	ProtocolICMP  Protocol = "icmp"
	ProtocolICMP6 Protocol = "icmp6"
	ProtocolTCP   Protocol = "tcp"
	ProtocolTCP6  Protocol = "tcp6"
	ProtocolUDP   Protocol = "udp"
	ProtocolUDP6  Protocol = "udp6"
)

// Presence marks a zero-argument presence container action such as drop,
// dec-ttl, or strip-vlan.
type Presence struct{}

// Match defines typed packet and metadata match fields for an OpenFlow rule.
type Match struct {
	InPort       string          `json:"in-port,omitempty"`
	Protocol     Protocol        `json:"protocol,omitempty"`
	VLANID       *uint16         `json:"vlan-id,omitempty"`
	EthType      *uint16         `json:"eth-type,omitempty"`
	EthSrc       string          `json:"eth-src,omitempty"`
	EthSrcMask   string          `json:"eth-src-mask,omitempty"`
	EthDst       string          `json:"eth-dst,omitempty"`
	EthDstMask   string          `json:"eth-dst-mask,omitempty"`
	IPv4Src      string          `json:"ipv4-src,omitempty"`
	IPv4Dst      string          `json:"ipv4-dst,omitempty"`
	IPv6Src      string          `json:"ipv6-src,omitempty"`
	IPv6Dst      string          `json:"ipv6-dst,omitempty"`
	IPProto      *uint8          `json:"ip-proto,omitempty"`
	IPDSCP       *uint8          `json:"ip-dscp,omitempty"`
	TPSrc        *uint16         `json:"tp-src,omitempty"`
	TPDst        *uint16         `json:"tp-dst,omitempty"`
	ICMPType     *uint8          `json:"icmp-type,omitempty"`
	ICMPCode     *uint8          `json:"icmp-code,omitempty"`
	ICMPv6Type   *uint8          `json:"icmpv6-type,omitempty"`
	ICMPv6Code   *uint8          `json:"icmpv6-code,omitempty"`
	ARPOp        *uint16         `json:"arp-op,omitempty"`
	ARPSPA       string          `json:"arp-spa,omitempty"`
	ARPTPA       string          `json:"arp-tpa,omitempty"`
	CTState      *CTState        `json:"ct-state,omitempty"`
	CTMark       *uint32         `json:"ct-mark,omitempty"`
	CTMarkMask   *uint32         `json:"ct-mark-mask,omitempty"`
	CTZone       *uint16         `json:"ct-zone,omitempty"`
	TunnelID     *uint64         `json:"tunnel-id,string,omitempty"`
	TunnelIDMask *uint64         `json:"tunnel-id-mask,string,omitempty"`
	Metadata     *uint64         `json:"metadata,string,omitempty"`
	MetadataMask *uint64         `json:"metadata-mask,string,omitempty"`
	Registers    []RegisterMatch `json:"register,omitempty"`
}

// CTState matches connection-tracking state flags where true matches set
// (+flag) and false matches clear (-flag).
type CTState struct {
	Trk  *bool `json:"trk,omitempty"`
	New  *bool `json:"new,omitempty"`
	Est  *bool `json:"est,omitempty"`
	Rel  *bool `json:"rel,omitempty"`
	Rpl  *bool `json:"rpl,omitempty"`
	Inv  *bool `json:"inv,omitempty"`
	SNAT *bool `json:"snat,omitempty"`
	DNAT *bool `json:"dnat,omitempty"`
}

// RegisterMatch matches one OVS 32-bit register with an optional bitmask.
type RegisterMatch struct {
	Index uint8   `json:"index"`
	Value uint32  `json:"value"`
	Mask  *uint32 `json:"mask,omitempty"`
}

// Action specifies one typed OpenFlow operation in configured execution order.
// Exactly one operation field must be populated per action entry.
type Action struct {
	ID             uint32          `json:"id"`
	Output         string          `json:"output,omitempty"`
	Drop           *Presence       `json:"drop,omitempty"`
	DecTTL         *Presence       `json:"dec-ttl,omitempty"`
	StripVLAN      *Presence       `json:"strip-vlan,omitempty"`
	PushVLAN       *PushVLAN       `json:"push-vlan,omitempty"`
	SetEthSrc      string          `json:"set-eth-src,omitempty"`
	SetEthDst      string          `json:"set-eth-dst,omitempty"`
	SetField       *SetField       `json:"set-field,omitempty"`
	Resubmit       *Resubmit       `json:"resubmit,omitempty"`
	GotoTable      *uint8          `json:"goto-table,omitempty"`
	Group          *uint32         `json:"group,omitempty"`
	CT             *CTAction       `json:"ct,omitempty"`
	CheckPktLarger *CheckPktLarger `json:"check-pkt-larger,omitempty"`
	NAT64          *NAT64Action    `json:"nat64,omitempty"`
	Clone          *CloneAction    `json:"clone,omitempty"`
	Learn          *LearnAction    `json:"learn,omitempty"`
	SetQueue       *uint32         `json:"set-queue,omitempty"`
	Controller     *Controller     `json:"controller,omitempty"`
}

// PushVLAN pushes an 802.1Q or 802.1ad VLAN tag and sets its 12-bit VLAN ID.
type PushVLAN struct {
	VLANID    uint16 `json:"vlan-id"`
	EtherType string `json:"ethertype,omitempty"`
}

// SetField overwrites one packet or metadata field. Exactly one target field
// must be populated.
type SetField struct {
	IPv4Src  string         `json:"ipv4-src,omitempty"`
	IPv4Dst  string         `json:"ipv4-dst,omitempty"`
	IPv6Src  string         `json:"ipv6-src,omitempty"`
	IPv6Dst  string         `json:"ipv6-dst,omitempty"`
	CTMark   *MaskedUint32  `json:"ct-mark,omitempty"`
	TunnelID *uint64        `json:"tunnel-id,string,omitempty"`
	Metadata *MaskedUint64  `json:"metadata,omitempty"`
	Register *RegisterWrite `json:"register,omitempty"`
}

// MaskedUint32 pairs a 32-bit value with an optional bitmask.
type MaskedUint32 struct {
	Value uint32  `json:"value"`
	Mask  *uint32 `json:"mask,omitempty"`
}

// MaskedUint64 pairs a 64-bit value with an optional bitmask.
type MaskedUint64 struct {
	Value uint64  `json:"value,string"`
	Mask  *uint64 `json:"mask,string,omitempty"`
}

// RegisterWrite overwrites an OVS 32-bit register with an optional bitmask.
type RegisterWrite struct {
	Index uint8   `json:"index"`
	Value uint32  `json:"value"`
	Mask  *uint32 `json:"mask,omitempty"`
}

// Resubmit sends a packet back through OpenFlow lookup in another table or
// with another input port.
type Resubmit struct {
	InPort string `json:"in-port,omitempty"`
	Table  *uint8 `json:"table,omitempty"`
}

// CTAction invokes Open vSwitch connection tracking with optional NAT and
// nested exec actions.
type CTAction struct {
	Commit bool     `json:"commit,omitempty"`
	Force  bool     `json:"force,omitempty"`
	Zone   *uint16  `json:"zone,omitempty"`
	Table  *uint8   `json:"table,omitempty"`
	NAT    *CTNAT   `json:"nat,omitempty"`
	Exec   []Action `json:"exec,omitempty"`
}

// CTNAT configures connection-tracking NAT inside a ct action. An empty CTNAT
// performs reverse NAT lookup.
type CTNAT struct {
	Direction  string  `json:"direction,omitempty"`
	Address    string  `json:"address,omitempty"`
	AddressEnd string  `json:"address-end,omitempty"`
	PortMin    *uint16 `json:"port-min,omitempty"`
	PortMax    *uint16 `json:"port-max,omitempty"`
	Persistent bool    `json:"persistent,omitempty"`
	Random     bool    `json:"random,omitempty"`
	Hash       bool    `json:"hash,omitempty"`
}

// CheckPktLarger compares packet frame size against Bytes and stores the
// result bit in Register[Bit].
type CheckPktLarger struct {
	Bytes    FrameSize `json:"bytes"`
	Register uint8     `json:"register"`
	Bit      uint8     `json:"bit"`
}

// NAT64Action aliases the shared nat64policy.Rule domain type.
type NAT64Action = nat64policy.Rule

// FrameSize stores either a literal Ethernet frame length in bytes or a
// ${link-mtu:<interface>} placeholder resolved during configuration load.
type FrameSize struct {
	Bytes   uint16
	LinkMTU string
}

// UnmarshalJSON decodes a literal byte length (1..65535) or a
// "${link-mtu:<interface>}" placeholder string.
//
// JSON decoding calls UnmarshalJSON when reading check-pkt-larger actions
// from network documents.
//
// Example:
//
//	Input:  JSON number 1500 or JSON string "${link-mtu:ptb0}"
//	Output: FrameSize with Bytes 1500 or LinkMTU "${link-mtu:ptb0}"
func (f *FrameSize) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errInvalidFrameSize
	}

	if trimmed[0] == '"' {
		var text string
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return fmt.Errorf("decode check-pkt-larger bytes: %w", err)
		}

		if !strings.HasPrefix(text, "${link-mtu:") || !strings.HasSuffix(text, "}") {
			return fmt.Errorf("%w: %q", errInvalidFrameSize, text)
		}

		f.Bytes = 0
		f.LinkMTU = text

		return nil
	}

	var value uint16
	if err := json.Unmarshal(trimmed, &value); err != nil || value == 0 {
		return fmt.Errorf("%w: %s", errInvalidFrameSize, string(trimmed))
	}

	f.Bytes = value
	f.LinkMTU = ""

	return nil
}

// MarshalJSON encodes LinkMTU as a JSON string when set, or Bytes as a JSON
// integer otherwise.
//
// JSON encoding calls MarshalJSON when serializing check-pkt-larger actions.
//
// Example:
//
//	Input:  FrameSize with Bytes 1464 and empty LinkMTU
//	Output: JSON bytes "1464"
func (f FrameSize) MarshalJSON() ([]byte, error) {
	if f.LinkMTU != "" {
		encoded, err := json.Marshal(f.LinkMTU)
		if err != nil {
			return nil, fmt.Errorf("encode check-pkt-larger link-mtu: %w", err)
		}

		return encoded, nil
	}

	encoded, err := json.Marshal(f.Bytes)
	if err != nil {
		return nil, fmt.Errorf("encode check-pkt-larger bytes: %w", err)
	}

	return encoded, nil
}

// CloneAction executes nested actions on a copy of the packet.
type CloneAction struct {
	Actions []Action `json:"action"`
}

// LearnField names a typed packet or metadata field used in a learn action.
type LearnField string

// LearnField constants matching the ovs-learn-field YANG enumeration.
const (
	LearnFieldInPort   LearnField = "in-port"
	LearnFieldEthType  LearnField = "eth-type"
	LearnFieldEthSrc   LearnField = "eth-src"
	LearnFieldEthDst   LearnField = "eth-dst"
	LearnFieldVLANID   LearnField = "vlan-id"
	LearnFieldIPv4Src  LearnField = "ipv4-src"
	LearnFieldIPv4Dst  LearnField = "ipv4-dst"
	LearnFieldIPv6Src  LearnField = "ipv6-src"
	LearnFieldIPv6Dst  LearnField = "ipv6-dst"
	LearnFieldIPProto  LearnField = "ip-proto"
	LearnFieldTCPSrc   LearnField = "tcp-src"
	LearnFieldTCPDst   LearnField = "tcp-dst"
	LearnFieldUDPSrc   LearnField = "udp-src"
	LearnFieldUDPDst   LearnField = "udp-dst"
	LearnFieldTunnelID LearnField = "tunnel-id"
	LearnFieldMetadata LearnField = "metadata"
	LearnFieldCTMark   LearnField = "ct-mark"
	LearnFieldCTZone   LearnField = "ct-zone"
	LearnFieldReg0     LearnField = "reg0"
	LearnFieldReg1     LearnField = "reg1"
	LearnFieldReg2     LearnField = "reg2"
	LearnFieldReg3     LearnField = "reg3"
	LearnFieldReg4     LearnField = "reg4"
	LearnFieldReg5     LearnField = "reg5"
	LearnFieldReg6     LearnField = "reg6"
	LearnFieldReg7     LearnField = "reg7"
	LearnFieldReg8     LearnField = "reg8"
	LearnFieldReg9     LearnField = "reg9"
	LearnFieldReg10    LearnField = "reg10"
	LearnFieldReg11    LearnField = "reg11"
	LearnFieldReg12    LearnField = "reg12"
	LearnFieldReg13    LearnField = "reg13"
	LearnFieldReg14    LearnField = "reg14"
	LearnFieldReg15    LearnField = "reg15"
)

// LearnAction dynamically installs a learned flow in another OpenFlow table.
type LearnAction struct {
	Table          uint8        `json:"table"`
	Priority       *uint16      `json:"priority,omitempty"`
	IdleTimeout    *uint16      `json:"idle-timeout,omitempty"`
	HardTimeout    *uint16      `json:"hard-timeout,omitempty"`
	FinIdleTimeout *uint16      `json:"fin-idle-timeout,omitempty"`
	FinHardTimeout *uint16      `json:"fin-hard-timeout,omitempty"`
	Cookie         *uint64      `json:"cookie,string,omitempty"`
	Limit          *uint32      `json:"limit,omitempty"`
	DeleteLearned  bool         `json:"delete-learned,omitempty"`
	Protocol       Protocol     `json:"protocol,omitempty"`
	Match          []LearnMatch `json:"match,omitempty"`
	Load           []LearnLoad  `json:"load,omitempty"`
	OutputField    LearnField   `json:"output-field,omitempty"`
}

// LearnMatch defines one match criterion of a learned rule.
type LearnMatch struct {
	ID        uint32     `json:"id"`
	Field     LearnField `json:"field"`
	FromField LearnField `json:"from-field,omitempty"`
	Value     string     `json:"value,omitempty"`
}

// LearnLoad defines one field load action of a learned rule.
type LearnLoad struct {
	ID        uint32     `json:"id"`
	Field     LearnField `json:"field"`
	FromField LearnField `json:"from-field,omitempty"`
	Value     string     `json:"value,omitempty"`
}

// Controller sends matching packets to the OpenFlow controller.
type Controller struct {
	MaxLen   *uint16 `json:"max-len,omitempty"`
	Reason   string  `json:"reason,omitempty"`
	ID       *uint16 `json:"id,omitempty"`
	Userdata string  `json:"userdata,omitempty"`
	Pause    bool    `json:"pause,omitempty"`
}

// IsEmpty reports whether m specifies zero match constraints.
//
// OpenFlow validation calls IsEmpty to detect catch-all rules without match
// fields.
//
// Example:
//
//	Input:  nil or zero-value Match
//	Output: true
func (m *Match) IsEmpty() bool {
	if m == nil {
		return true
	}

	return m.InPort == "" && m.Protocol == "" && m.VLANID == nil && m.EthType == nil &&
		m.EthSrc == "" && m.EthDst == "" && m.IPv4Src == "" && m.IPv4Dst == "" &&
		m.IPv6Src == "" && m.IPv6Dst == "" && m.IPProto == nil && m.IPDSCP == nil &&
		m.TPSrc == nil && m.TPDst == nil && m.ICMPType == nil && m.ICMPCode == nil &&
		m.ICMPv6Type == nil && m.ICMPv6Code == nil && m.ARPOp == nil && m.ARPSPA == "" &&
		m.ARPTPA == "" && m.CTState == nil && m.CTMark == nil && m.CTZone == nil &&
		m.TunnelID == nil && m.Metadata == nil && len(m.Registers) == 0
}

// Copy returns a deep copy of m with independent slices and pointers.
//
// Controller reconciliation calls Copy before mutating placeholder fields
// during lease binding.
//
// Example:
//
//	Input:  Match with VLANID, CTState, and Registers
//	Output: independent Match copy safe to mutate during placeholder binding
func (m *Match) Copy() *Match {
	if m == nil {
		return nil
	}

	copied := *m
	copied.VLANID = cloneUint16Ptr(m.VLANID)
	copied.EthType = cloneUint16Ptr(m.EthType)
	copied.IPProto = cloneUint8Ptr(m.IPProto)
	copied.IPDSCP = cloneUint8Ptr(m.IPDSCP)
	copied.TPSrc = cloneUint16Ptr(m.TPSrc)
	copied.TPDst = cloneUint16Ptr(m.TPDst)
	copied.ICMPType = cloneUint8Ptr(m.ICMPType)
	copied.ICMPCode = cloneUint8Ptr(m.ICMPCode)
	copied.ICMPv6Type = cloneUint8Ptr(m.ICMPv6Type)
	copied.ICMPv6Code = cloneUint8Ptr(m.ICMPv6Code)
	copied.ARPOp = cloneUint16Ptr(m.ARPOp)
	copied.CTState = m.CTState.Copy()
	copied.CTMark = cloneUint32Ptr(m.CTMark)
	copied.CTMarkMask = cloneUint32Ptr(m.CTMarkMask)
	copied.CTZone = cloneUint16Ptr(m.CTZone)
	copied.TunnelID = cloneUint64Ptr(m.TunnelID)
	copied.TunnelIDMask = cloneUint64Ptr(m.TunnelIDMask)
	copied.Metadata = cloneUint64Ptr(m.Metadata)
	copied.MetadataMask = cloneUint64Ptr(m.MetadataMask)
	if m.Registers != nil {
		copied.Registers = make([]RegisterMatch, len(m.Registers))
		for index, reg := range m.Registers {
			reg.Mask = cloneUint32Ptr(reg.Mask)
			copied.Registers[index] = reg
		}
	}

	return &copied
}

// Copy returns a deep copy of state.
//
// Match.Copy calls Copy to isolate pointer flags across worker snapshots.
//
// Example:
//
//	Input:  CTState with Trk true and Est true
//	Output: independent CTState copy
func (state *CTState) Copy() *CTState {
	if state == nil {
		return nil
	}

	return &CTState{
		Trk:  cloneBoolPtr(state.Trk),
		New:  cloneBoolPtr(state.New),
		Est:  cloneBoolPtr(state.Est),
		Rel:  cloneBoolPtr(state.Rel),
		Rpl:  cloneBoolPtr(state.Rpl),
		Inv:  cloneBoolPtr(state.Inv),
		SNAT: cloneBoolPtr(state.SNAT),
		DNAT: cloneBoolPtr(state.DNAT),
	}
}

// CloneActions returns a deep copy of actions and all nested structures.
//
// Controller reconciliation calls CloneActions before binding runtime
// placeholders on flow and bucket action lists.
//
// Example:
//
//	Input:  slice of Action including CT and Clone entries
//	Output: independent slice safe to mutate during placeholder binding
func CloneActions(actions []Action) []Action {
	if actions == nil {
		return nil
	}

	copied := make([]Action, len(actions))
	for index, action := range actions {
		copied[index] = action.Copy()
	}

	return copied
}

// Copy returns a deep copy of action and all nested fields.
//
// CloneActions calls Copy for each element in an action list.
//
// Example:
//
//	Input:  Action containing CT with NAT and Exec
//	Output: independent Action copy
func (action Action) Copy() Action {
	copied := action
	copied.Drop = clonePresencePtr(action.Drop)
	copied.DecTTL = clonePresencePtr(action.DecTTL)
	copied.StripVLAN = clonePresencePtr(action.StripVLAN)
	copied.PushVLAN = clonePushVLANPtr(action.PushVLAN)
	copied.SetField = action.SetField.Copy()
	copied.Resubmit = cloneResubmitPtr(action.Resubmit)
	copied.GotoTable = cloneUint8Ptr(action.GotoTable)
	copied.Group = cloneUint32Ptr(action.Group)
	copied.CT = action.CT.Copy()
	copied.CheckPktLarger = cloneCheckPktLargerPtr(action.CheckPktLarger)
	copied.NAT64 = action.NAT64.Copy()
	copied.Clone = action.Clone.Copy()
	copied.Learn = action.Learn.Copy()
	copied.SetQueue = cloneUint32Ptr(action.SetQueue)
	copied.Controller = cloneControllerPtr(action.Controller)

	return copied
}

// Copy returns a deep copy of field.
//
// Action.Copy calls Copy to isolate set-field pointers across snapshots.
//
// Example:
//
//	Input:  SetField targeting CTMark with value 1
//	Output: independent SetField copy
func (field *SetField) Copy() *SetField {
	if field == nil {
		return nil
	}

	copied := *field
	if field.CTMark != nil {
		copied.CTMark = &MaskedUint32{
			Value: field.CTMark.Value,
			Mask:  cloneUint32Ptr(field.CTMark.Mask),
		}
	}

	copied.TunnelID = cloneUint64Ptr(field.TunnelID)
	if field.Metadata != nil {
		copied.Metadata = &MaskedUint64{
			Value: field.Metadata.Value,
			Mask:  cloneUint64Ptr(field.Metadata.Mask),
		}
	}

	if field.Register != nil {
		copied.Register = &RegisterWrite{
			Index: field.Register.Index,
			Value: field.Register.Value,
			Mask:  cloneUint32Ptr(field.Register.Mask),
		}
	}

	return &copied
}

// Copy returns a deep copy of ct.
//
// Action.Copy calls Copy to isolate NAT and exec actions across snapshots.
//
// Example:
//
//	Input:  CTAction with NAT and Exec actions
//	Output: independent CTAction copy
func (ct *CTAction) Copy() *CTAction {
	if ct == nil {
		return nil
	}

	copied := *ct
	copied.Zone = cloneUint16Ptr(ct.Zone)
	copied.Table = cloneUint8Ptr(ct.Table)
	if ct.NAT != nil {
		natCopy := *ct.NAT
		natCopy.PortMin = cloneUint16Ptr(ct.NAT.PortMin)
		natCopy.PortMax = cloneUint16Ptr(ct.NAT.PortMax)
		copied.NAT = &natCopy
	}

	copied.Exec = CloneActions(ct.Exec)

	return &copied
}

// Copy returns a deep copy of clone.
//
// Action.Copy calls Copy to isolate nested clone action lists across snapshots.
//
// Example:
//
//	Input:  CloneAction with two nested actions
//	Output: independent CloneAction copy
func (clone *CloneAction) Copy() *CloneAction {
	if clone == nil {
		return nil
	}

	return &CloneAction{Actions: CloneActions(clone.Actions)}
}

// Copy returns a deep copy of learn.
//
// Action.Copy calls Copy to isolate learn match and load slices.
//
// Example:
//
//	Input:  LearnAction with match and load entries
//	Output: independent LearnAction copy
func (learn *LearnAction) Copy() *LearnAction {
	if learn == nil {
		return nil
	}

	copied := *learn
	copied.Priority = cloneUint16Ptr(learn.Priority)
	copied.IdleTimeout = cloneUint16Ptr(learn.IdleTimeout)
	copied.HardTimeout = cloneUint16Ptr(learn.HardTimeout)
	copied.FinIdleTimeout = cloneUint16Ptr(learn.FinIdleTimeout)
	copied.FinHardTimeout = cloneUint16Ptr(learn.FinHardTimeout)
	copied.Cookie = cloneUint64Ptr(learn.Cookie)
	copied.Limit = cloneUint32Ptr(learn.Limit)
	copied.Match = slices.Clone(learn.Match)
	copied.Load = slices.Clone(learn.Load)

	return &copied
}

// OperationCount reports how many action choice branches are populated.
//
// Validation and rendering call OperationCount to enforce that each action
// selects exactly one operation.
//
// Example:
//
//	Input:  Action with Output "p0"
//	Output: 1
func (action Action) OperationCount() int {
	count := 0
	flags := []bool{
		action.Output != "",
		action.Drop != nil,
		action.DecTTL != nil,
		action.StripVLAN != nil,
		action.PushVLAN != nil,
		action.SetEthSrc != "",
		action.SetEthDst != "",
		action.SetField != nil,
		action.Resubmit != nil,
		action.GotoTable != nil,
		action.Group != nil,
		action.CT != nil,
		action.CheckPktLarger != nil,
		action.NAT64 != nil,
		action.Clone != nil,
		action.Learn != nil,
		action.SetQueue != nil,
		action.Controller != nil,
	}

	for _, present := range flags {
		if present {
			count++
		}
	}

	return count
}

// TargetCount reports how many set-field targets are populated.
//
// Validation and rendering call TargetCount to enforce that each set-field
// action selects exactly one target.
//
// Example:
//
//	Input:  SetField with IPv4Src "203.0.113.45"
//	Output: 1
func (field *SetField) TargetCount() int {
	if field == nil {
		return 0
	}

	count := 0
	flags := []bool{
		field.IPv4Src != "",
		field.IPv4Dst != "",
		field.IPv6Src != "",
		field.IPv6Dst != "",
		field.CTMark != nil,
		field.TunnelID != nil,
		field.Metadata != nil,
		field.Register != nil,
	}

	for _, present := range flags {
		if present {
			count++
		}
	}

	return count
}

func cloneBoolPtr(value *bool) *bool {
	if value == nil {
		return nil
	}

	return new(*value)
}

func cloneUint16Ptr(value *uint16) *uint16 {
	if value == nil {
		return nil
	}

	return new(*value)
}

func cloneUint64Ptr(value *uint64) *uint64 {
	if value == nil {
		return nil
	}

	return new(*value)
}

func clonePresencePtr(value *Presence) *Presence {
	if value == nil {
		return nil
	}

	return &Presence{}
}

func clonePushVLANPtr(value *PushVLAN) *PushVLAN {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func cloneResubmitPtr(value *Resubmit) *Resubmit {
	if value == nil {
		return nil
	}

	return &Resubmit{
		InPort: value.InPort,
		Table:  cloneUint8Ptr(value.Table),
	}
}

func cloneCheckPktLargerPtr(value *CheckPktLarger) *CheckPktLarger {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func cloneControllerPtr(value *Controller) *Controller {
	if value == nil {
		return nil
	}

	return &Controller{
		MaxLen:   cloneUint16Ptr(value.MaxLen),
		Reason:   value.Reason,
		ID:       cloneUint16Ptr(value.ID),
		Userdata: value.Userdata,
		Pause:    value.Pause,
	}
}
