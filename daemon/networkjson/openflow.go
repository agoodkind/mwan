package networkjson

// Typed OpenFlow validation checks structural invariants and runtime
// placeholder references across match containers, actions, and nested
// ct/exec and clone action lists.
//
// Example:
//
//	Input:  push-vlan action with vlan-id 200 and output "p0"
//	Output: nil error after validating bounds and placeholder references

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/ovsconfig"
)

var (
	errInvalidActionShape = errors.New("OpenFlow action must specify exactly one operation")
	errInvalidSetField    = errors.New("set-field action must specify exactly one target field")
	errInvalidPushVLAN    = errors.New(
		"push-vlan requires vlan-id 1..4094 and ethertype 0x8100 or 0x88a8",
	)
	errInvalidResubmit = errors.New("resubmit requires in-port or table")
	errInvalidCTAction = errors.New("invalid ct action")
	errInvalidCTState  = errors.New("ct-state requires at least one state flag")
	errInvalidRegister = errors.New("register index must be 0..15")
	errInvalidBit      = errors.New("check-pkt-larger register bit must be 0..31")
	errInvalidVLANID   = errors.New("match vlan-id must be 1..4094")
	errInvalidClone    = errors.New("clone action requires at least one nested action")
	errInvalidLearn    = errors.New("learn action requires a valid table and typed entries")
	errInvalidGroupID  = errors.New("group action requires a logical group ID in 1..65535")
	errInvalidTableID  = errors.New("table number must be in 0..254")
)

func validateOVSMatch(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	match *ovsconfig.Match,
) error {
	if match == nil {
		return nil
	}

	if match.VLANID != nil &&
		(*match.VLANID < ovsconfig.MinVLANID || *match.VLANID > ovsconfig.MaxVLANID) {
		return errInvalidVLANID
	}

	if match.CTState != nil && isCTStateEmpty(match.CTState) {
		return errInvalidCTState
	}

	for _, reg := range match.Registers {
		if reg.Index > ovsconfig.MaxRegisterIndex {
			return errInvalidRegister
		}
	}

	checks := []struct {
		field string
		value string
		kinds []string
	}{
		{"ipv4-src", match.IPv4Src, []string{ovsLeaseKindDHCPv4}},
		{"ipv4-dst", match.IPv4Dst, []string{ovsLeaseKindDHCPv4}},
		{"ipv6-src", match.IPv6Src, []string{ovsLeaseKindDHCPv6PD}},
		{"ipv6-dst", match.IPv6Dst, []string{ovsLeaseKindDHCPv6PD}},
	}
	for _, check := range checks {
		if err := validateTypedPlaceholder(
			loaded,
			connections,
			check.value,
			check.kinds,
		); err != nil {
			slog.Error("OpenFlow match placeholder rejected", "field", check.field, "err", err)

			return fmt.Errorf("match %q: %w", check.field, err)
		}
	}

	return nil
}

func isCTStateEmpty(state *ovsconfig.CTState) bool {
	return state.Trk == nil && state.New == nil && state.Est == nil && state.Rel == nil &&
		state.Rpl == nil && state.Inv == nil && state.SNAT == nil && state.DNAT == nil
}

func validateOVSActions(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	actions []ovsconfig.Action,
	inClone bool,
) error {
	for _, action := range actions {
		if err := validateOVSAction(loaded, connections, action, inClone); err != nil {
			slog.Error("OpenFlow action rejected", "action", action.ID, "err", err)

			return fmt.Errorf("action %d: %w", action.ID, err)
		}
	}

	return nil
}

func validateOVSAction(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	action ovsconfig.Action,
	inClone bool,
) error {
	if action.OperationCount() != 1 {
		return errInvalidActionShape
	}

	if action.PushVLAN != nil {
		return validatePushVLAN(action.PushVLAN)
	}

	if action.SetEthSrc != "" {
		return validateTypedPlaceholder(
			loaded,
			connections,
			action.SetEthSrc,
			[]string{ovsLeaseKindIPv4NextHopMAC, ovsLeaseKindIPv6NextHopMAC},
		)
	}

	if action.SetEthDst != "" {
		return validateTypedPlaceholder(
			loaded,
			connections,
			action.SetEthDst,
			[]string{ovsLeaseKindIPv4NextHopMAC, ovsLeaseKindIPv6NextHopMAC},
		)
	}

	if action.SetField != nil {
		return validateSetField(loaded, connections, action.SetField)
	}

	return validateOVSControlAction(loaded, connections, action, inClone)
}

func validateOVSControlAction(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	action ovsconfig.Action,
	inClone bool,
) error {
	if action.Resubmit != nil {
		if action.Resubmit.InPort == "" && action.Resubmit.Table == nil {
			return errInvalidResubmit
		}

		if action.Resubmit.Table != nil && *action.Resubmit.Table > ovsconfig.MaxTableID {
			return errInvalidTableID
		}
	}

	if action.GotoTable != nil &&
		(*action.GotoTable == 0 || *action.GotoTable > ovsconfig.MaxTableID) {
		return errInvalidTableID
	}

	if action.Group != nil &&
		(*action.Group == 0 || *action.Group > ovsconfig.MaxLogicalGroupID) {
		return errInvalidGroupID
	}

	if action.CT != nil {
		return validateCTAction(loaded, connections, action.CT)
	}

	if action.CheckPktLarger != nil {
		return validateCheckPktLarger(action.CheckPktLarger)
	}

	if action.Clone != nil {
		if inClone || len(action.Clone.Actions) == 0 {
			return errInvalidClone
		}

		return validateOVSActions(loaded, connections, action.Clone.Actions, true)
	}

	if action.Learn != nil {
		return validateLearnAction(action.Learn)
	}

	return nil
}

func validatePushVLAN(push *ovsconfig.PushVLAN) error {
	if push.VLANID < ovsconfig.MinVLANID || push.VLANID > ovsconfig.MaxVLANID {
		return errInvalidPushVLAN
	}

	if push.EtherType != "" &&
		push.EtherType != ovsconfig.VLANEtherType8021Q &&
		push.EtherType != ovsconfig.VLANEtherType8021A {
		return errInvalidPushVLAN
	}

	return nil
}

func validateSetField(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	field *ovsconfig.SetField,
) error {
	if field.TargetCount() != 1 {
		return errInvalidSetField
	}

	if field.Register != nil && field.Register.Index > ovsconfig.MaxRegisterIndex {
		return errInvalidRegister
	}

	checks := []struct {
		value string
		kinds []string
	}{
		{field.IPv4Src, []string{ovsLeaseKindDHCPv4}},
		{field.IPv4Dst, []string{ovsLeaseKindDHCPv4}},
		{field.IPv6Src, []string{ovsLeaseKindDHCPv6PD}},
		{field.IPv6Dst, []string{ovsLeaseKindDHCPv6PD}},
	}
	for _, check := range checks {
		if err := validateTypedPlaceholder(
			loaded,
			connections,
			check.value,
			check.kinds,
		); err != nil {
			return err
		}
	}

	return nil
}

func validateCTAction(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	conntrack *ovsconfig.CTAction,
) error {
	if !conntrack.Commit && conntrack.Zone == nil && conntrack.Table == nil &&
		conntrack.NAT == nil && len(conntrack.Exec) == 0 {
		return errInvalidCTAction
	}

	if conntrack.Force && !conntrack.Commit {
		return errInvalidCTAction
	}

	if conntrack.Table != nil && *conntrack.Table > ovsconfig.MaxTableID {
		return errInvalidTableID
	}

	if conntrack.NAT != nil {
		if err := validateCTNAT(loaded, connections, conntrack.NAT); err != nil {
			return err
		}
	}

	for _, execAction := range conntrack.Exec {
		if execAction.OperationCount() != 1 || execAction.SetField == nil {
			return errInvalidCTAction
		}

		if err := validateSetField(loaded, connections, execAction.SetField); err != nil {
			return err
		}
	}

	return nil
}

func validateCTNAT(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	nat *ovsconfig.CTNAT,
) error {
	if (nat.Direction == "") != (nat.Address == "") {
		return errInvalidCTAction
	}

	if nat.Direction != "" && nat.Direction != "src" && nat.Direction != "dst" {
		return errInvalidCTAction
	}

	if nat.AddressEnd != "" && nat.Address == "" {
		return errInvalidCTAction
	}

	if nat.PortMin != nil && (nat.Direction == "" || *nat.PortMin == 0) {
		return errInvalidCTAction
	}

	if nat.PortMax != nil && (nat.PortMin == nil || *nat.PortMax < *nat.PortMin) {
		return errInvalidCTAction
	}

	if err := validateTypedPlaceholder(
		loaded,
		connections,
		nat.Address,
		[]string{ovsLeaseKindDHCPv4},
	); err != nil {
		return err
	}

	return validateTypedPlaceholder(
		loaded,
		connections,
		nat.AddressEnd,
		[]string{ovsLeaseKindDHCPv4},
	)
}

func validateCheckPktLarger(check *ovsconfig.CheckPktLarger) error {
	if check.Bytes.Bytes == 0 && check.Bytes.LinkMTU == "" {
		return errMTUOperand
	}

	if check.Register > ovsconfig.MaxRegisterIndex {
		return errInvalidRegister
	}

	if check.Bit > ovsconfig.MaxRegisterBit {
		return errInvalidBit
	}

	return nil
}

func validateLearnAction(learn *ovsconfig.LearnAction) error {
	if learn.Table > ovsconfig.MaxTableID {
		return errInvalidLearn
	}

	for _, match := range learn.Match {
		if match.Field == "" || (match.FromField != "" && match.Value != "") {
			return errInvalidLearn
		}
	}

	for _, load := range learn.Load {
		if load.Field == "" || (load.FromField == "") == (load.Value == "") {
			return errInvalidLearn
		}
	}

	return nil
}

func validateTypedPlaceholder(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	value string,
	allowedKinds []string,
) error {
	if !strings.Contains(value, "${") && !strings.Contains(value, "}") {
		return nil
	}

	ref, hasPrefix := strings.CutPrefix(value, "${")
	ref, hasSuffix := strings.CutSuffix(ref, "}")
	if !hasPrefix || !hasSuffix || strings.ContainsAny(ref, "{}") {
		return errInvalidOVSLeaseOperand
	}

	if err := validateOVSLeasePlaceholder(loaded, connections, ref); err != nil {
		return err
	}

	kind, _, ok := strings.Cut(ref, ":")
	if !ok || !slices.Contains(allowedKinds, kind) {
		return errInvalidOVSLeaseOperand
	}

	return nil
}

func hasOVSRuntimePlaceholder(value string) bool {
	return strings.Contains(value, "${dhcpv4:") ||
		strings.Contains(value, "${dhcpv6-pd:") ||
		strings.Contains(value, "${ipv4-next-hop-mac:") ||
		strings.Contains(value, "${ipv6-next-hop-mac:")
}

func actionUsesRuntimePlaceholder(action ovsconfig.Action) bool {
	if hasOVSRuntimePlaceholder(action.SetEthSrc) || hasOVSRuntimePlaceholder(action.SetEthDst) {
		return true
	}

	if action.SetField != nil {
		if hasOVSRuntimePlaceholder(action.SetField.IPv4Src) ||
			hasOVSRuntimePlaceholder(action.SetField.IPv4Dst) ||
			hasOVSRuntimePlaceholder(action.SetField.IPv6Src) ||
			hasOVSRuntimePlaceholder(action.SetField.IPv6Dst) {
			return true
		}
	}

	if action.CT != nil {
		if action.CT.NAT != nil &&
			(hasOVSRuntimePlaceholder(action.CT.NAT.Address) ||
				hasOVSRuntimePlaceholder(action.CT.NAT.AddressEnd)) {
			return true
		}

		if slices.ContainsFunc(action.CT.Exec, actionUsesRuntimePlaceholder) {
			return true
		}
	}

	if action.Clone != nil &&
		slices.ContainsFunc(action.Clone.Actions, actionUsesRuntimePlaceholder) {
		return true
	}

	return false
}
