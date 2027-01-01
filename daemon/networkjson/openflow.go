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
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/nat64policy"
)

const (
	decimalBase            = 10
	ethTypeIPv4Code uint16 = 0x0800
	ethTypeARPCode  uint16 = 0x0806
	ethTypeIPv6Code uint16 = 0x86dd
	ipProtoICMP     uint8  = 1
	ipProtoTCP      uint8  = 6
	ipProtoUDP      uint8  = 17
	ipProtoICMPv6   uint8  = 58
	ipProtoSCTP     uint8  = 132
)

var (
	errInvalidActionShape = errors.New(
		"OpenFlow action must specify exactly one operation",
	)
	errInvalidSetField = errors.New(
		"set-field action must specify exactly one target field",
	)
	errInvalidPushVLAN = errors.New(
		"push-vlan requires vlan-id 1..4094 and ethertype 0x8100 or 0x88a8",
	)
	errInvalidResubmit = errors.New("resubmit requires in-port or table")
	errInvalidCTAction = errors.New("invalid ct action")
	errInvalidCTState  = errors.New("ct-state requires at least one state flag")
	errInvalidRegister = errors.New("register index must be 0..15")
	errInvalidBit      = errors.New("check-pkt-larger register bit must be 0..31")
	errInvalidVLANID   = errors.New("match vlan-id must be 1..4094")
	errInvalidClone    = errors.New(
		"clone action requires at least one nested action",
	)
	errInvalidLearn = errors.New(
		"learn action requires a valid table and typed entries",
	)
	errInvalidGroupID = errors.New(
		"group action requires a logical group ID in 1..65535",
	)
	errInvalidTableID      = errors.New("table number must be in 0..254")
	errUnknownRulePort     = errors.New("OpenFlow rule references unknown OVS port")
	errMissingPrerequisite = errors.New(
		"OpenFlow field is missing its required protocol match",
	)
	errDuplicateOVSFlow = errors.New(
		"OpenFlow rules have identical tables, priorities, and matches",
	)
	errInvalidForEachRouteFamily   = errors.New("for-each-route family must be ipv4 or ipv6")
	errForEachRouteBothCommunities = errors.New(
		"for-each-route accepts at most one of community or large-community",
	)
	errInvalidForEachRouteCommunity = errors.New(
		"for-each-route community must use canonical ASN:value format",
	)
	errInvalidForEachRouteLargeCommunity = errors.New(
		"for-each-route large-community must use canonical global:data1:data2 format",
	)
	errRoutePlaceholderRequiresForEach = errors.New(
		"route placeholder requires flow for-each-route",
	)
	errRoutePlaceholderFamilyMismatch = errors.New(
		"route placeholder does not match for-each-route family",
	)
)

func validateForEachRoute(template *ovsconfig.ForEachRoute) error {
	if template == nil {
		return nil
	}

	if template.Family != ovsconfig.RouteFamilyIPv4 &&
		template.Family != ovsconfig.RouteFamilyIPv6 {
		err := fmt.Errorf("%w: %q", errInvalidForEachRouteFamily, template.Family)
		slog.Error("Invalid OpenFlow for-each-route family", "family", template.Family, "err", err)

		return err
	}

	if template.Community != "" && template.LargeCommunity != "" {
		return errForEachRouteBothCommunities
	}

	if template.Community != "" {
		if _, ok := bgpsession.ParseCommunity(template.Community); !ok {
			err := fmt.Errorf("%w: %q", errInvalidForEachRouteCommunity, template.Community)
			slog.Error(
				"Invalid OpenFlow for-each-route community",
				"community",
				template.Community,
				"err",
				err,
			)

			return err
		}
	}

	if template.LargeCommunity != "" {
		if _, ok := bgpsession.ParseLargeCommunity(template.LargeCommunity); !ok {
			err := fmt.Errorf(
				"%w: %q",
				errInvalidForEachRouteLargeCommunity,
				template.LargeCommunity,
			)
			slog.Error(
				"Invalid OpenFlow for-each-route large-community",
				"large_community",
				template.LargeCommunity,
				"err",
				err,
			)

			return err
		}
	}

	return nil
}

func validateOVSMatch(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	match *ovsconfig.Match,
	forEachRoute *ovsconfig.ForEachRoute,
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

	routeAddressTokens := []string{
		ovsconfig.PlaceholderRoutePrefix,
		ovsconfig.PlaceholderRouteAddr,
	}

	checks := []struct {
		field  string
		value  string
		kinds  []string
		family string
	}{
		{"ipv4-src", match.IPv4Src, []string{ovsLeaseKindDHCPv4}, ovsconfig.RouteFamilyIPv4},
		{"ipv4-dst", match.IPv4Dst, []string{ovsLeaseKindDHCPv4}, ovsconfig.RouteFamilyIPv4},
		{"ipv6-src", match.IPv6Src, []string{ovsLeaseKindDHCPv6PD}, ovsconfig.RouteFamilyIPv6},
		{"ipv6-dst", match.IPv6Dst, []string{ovsLeaseKindDHCPv6PD}, ovsconfig.RouteFamilyIPv6},
	}
	for _, check := range checks {
		if err := validateTypedPlaceholder(
			loaded,
			connections,
			check.value,
			check.kinds,
			forEachRoute,
			routeAddressTokens,
			check.family,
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
	forEachRoute *ovsconfig.ForEachRoute,
) error {
	for _, action := range actions {
		if err := validateOVSAction(
			loaded,
			connections,
			action,
			inClone,
			forEachRoute,
		); err != nil {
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
	forEachRoute *ovsconfig.ForEachRoute,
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
			[]string{
				ovsLeaseKindIPv4NextHopMAC,
				ovsLeaseKindIPv6NextHopMAC,
				ovsLeaseKindLocalMAC,
			},
			forEachRoute,
			[]string{ovsconfig.PlaceholderRouteNextHopMAC},
			"",
		)
	}

	if action.SetEthDst != "" {
		return validateTypedPlaceholder(
			loaded,
			connections,
			action.SetEthDst,
			[]string{ovsLeaseKindIPv4NextHopMAC, ovsLeaseKindIPv6NextHopMAC},
			forEachRoute,
			[]string{ovsconfig.PlaceholderRouteNextHopMAC},
			"",
		)
	}

	if action.SetField != nil {
		return validateSetField(loaded, connections, action.SetField, forEachRoute)
	}

	return validateOVSControlAction(loaded, connections, action, inClone, forEachRoute)
}

func validateOVSControlAction(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	action ovsconfig.Action,
	inClone bool,
	forEachRoute *ovsconfig.ForEachRoute,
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
		return validateCTAction(loaded, connections, action.CT, forEachRoute)
	}

	if action.CheckPktLarger != nil {
		return validateCheckPktLarger(action.CheckPktLarger)
	}

	if action.NAT64 != nil {
		return validateNAT64Action(loaded, connections, action.NAT64, forEachRoute)
	}

	if action.Clone != nil {
		if inClone || len(action.Clone.Actions) == 0 {
			return errInvalidClone
		}

		return validateOVSActions(loaded, connections, action.Clone.Actions, true, forEachRoute)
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
	forEachRoute *ovsconfig.ForEachRoute,
) error {
	if field.TargetCount() != 1 {
		return errInvalidSetField
	}

	if field.Register != nil && field.Register.Index > ovsconfig.MaxRegisterIndex {
		return errInvalidRegister
	}

	routeAddressTokens := []string{
		ovsconfig.PlaceholderRoutePrefix,
		ovsconfig.PlaceholderRouteAddr,
	}

	checks := []struct {
		value  string
		kinds  []string
		family string
	}{
		{field.IPv4Src, []string{ovsLeaseKindDHCPv4}, ovsconfig.RouteFamilyIPv4},
		{field.IPv4Dst, []string{ovsLeaseKindDHCPv4}, ovsconfig.RouteFamilyIPv4},
		{field.IPv6Src, []string{ovsLeaseKindDHCPv6PD}, ovsconfig.RouteFamilyIPv6},
		{field.IPv6Dst, []string{ovsLeaseKindDHCPv6PD}, ovsconfig.RouteFamilyIPv6},
	}
	for _, check := range checks {
		if err := validateTypedPlaceholder(
			loaded,
			connections,
			check.value,
			check.kinds,
			forEachRoute,
			routeAddressTokens,
			check.family,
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
	forEachRoute *ovsconfig.ForEachRoute,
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
		if err := validateCTNAT(loaded, connections, conntrack.NAT, forEachRoute); err != nil {
			return err
		}
	}

	for _, execAction := range conntrack.Exec {
		if execAction.OperationCount() != 1 || execAction.SetField == nil {
			return errInvalidCTAction
		}

		if err := validateSetField(
			loaded,
			connections,
			execAction.SetField,
			forEachRoute,
		); err != nil {
			return err
		}
	}

	return nil
}

func validateCTNAT(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	nat *ovsconfig.CTNAT,
	forEachRoute *ovsconfig.ForEachRoute,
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
		forEachRoute,
		[]string{ovsconfig.PlaceholderRouteAddr},
		"",
	); err != nil {
		return err
	}

	return validateTypedPlaceholder(
		loaded,
		connections,
		nat.AddressEnd,
		[]string{ovsLeaseKindDHCPv4},
		forEachRoute,
		[]string{ovsconfig.PlaceholderRouteAddr},
		"",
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

func validateNAT64Action(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	nat64 *ovsconfig.NAT64Action,
	forEachRoute *ovsconfig.ForEachRoute,
) error {
	validator := nat64policy.AddressValidatorFunc(func(_ string, raw string) error {
		return validateTypedPlaceholder(
			loaded,
			connections,
			raw,
			[]string{ovsLeaseKindDHCPv4},
			forEachRoute,
			[]string{ovsconfig.PlaceholderRouteAddr},
			"",
		)
	})

	if err := nat64policy.Validate(*nat64, validator); err != nil {
		slog.Error("Invalid OpenFlow nat64 action", "mode", nat64.Mode, "err", err)

		return fmt.Errorf("validate nat64 action: %w", err)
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

func isRoutePlaceholder(value string) bool {
	return value == ovsconfig.PlaceholderRoutePrefix ||
		value == ovsconfig.PlaceholderRouteAddr ||
		value == ovsconfig.PlaceholderRouteNextHopMAC
}

func validateTypedPlaceholder(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	value string,
	allowedKinds []string,
	forEachRoute *ovsconfig.ForEachRoute,
	allowedRouteTokens []string,
	expectedRouteFamily string,
) error {
	if !strings.Contains(value, "${") && !strings.Contains(value, "}") {
		return nil
	}

	if isRoutePlaceholder(value) {
		if forEachRoute == nil {
			err := fmt.Errorf("%w: %s", errRoutePlaceholderRequiresForEach, value)
			slog.Error("Route placeholder used without for-each-route", "value", value, "err", err)

			return err
		}

		if !slices.Contains(allowedRouteTokens, value) {
			err := fmt.Errorf("%w: %s", errInvalidOVSLeaseOperand, value)
			slog.Error("Unsupported route placeholder for field", "value", value, "err", err)

			return err
		}

		if expectedRouteFamily != "" && forEachRoute.Family != expectedRouteFamily {
			err := fmt.Errorf(
				"%w: %s requires %s, got %s",
				errRoutePlaceholderFamilyMismatch,
				value,
				expectedRouteFamily,
				forEachRoute.Family,
			)
			slog.Error(
				"Route placeholder family mismatch",
				"value",
				value,
				"expected",
				expectedRouteFamily,
				"got",
				forEachRoute.Family,
				"err",
				err,
			)

			return err
		}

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
		strings.Contains(value, "${ipv6-next-hop-mac:") ||
		strings.Contains(value, "${local-mac:")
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

func isReservedOpenFlowPort(name string) bool {
	return slices.Contains(
		[]string{"LOCAL", "IN_PORT", "NORMAL", "ALL", "FLOOD", "CONTROLLER", "TABLE"},
		name,
	)
}

func validateOVSPortName(ports map[string]bool, name string) error {
	if name == "" || ports[name] || isReservedOpenFlowPort(name) {
		return nil
	}

	err := fmt.Errorf("%w %q", errUnknownRulePort, name)
	slog.Error("OpenFlow rule references unknown port", "port", name, "err", err)

	return err
}

func validateOVSActionPorts(ports map[string]bool, actions []ovsconfig.Action) error {
	for _, action := range actions {
		if err := validateOVSPortName(ports, action.Output); err != nil {
			return err
		}

		if action.Resubmit != nil {
			if err := validateOVSPortName(ports, action.Resubmit.InPort); err != nil {
				return err
			}
		}

		if action.Clone != nil {
			if err := validateOVSActionPorts(ports, action.Clone.Actions); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateOVSMatchPrerequisites(match *ovsconfig.Match) error {
	if match == nil {
		return nil
	}

	isIPv4 := matchIsIPv4(match)
	isIPv6 := matchIsIPv6(match)

	if (match.IPv4Src != "" || match.IPv4Dst != "") && !isIPv4 {
		return missingPrereqError("ipv4 address match requires IPv4 protocol")
	}

	if (match.IPv6Src != "" || match.IPv6Dst != "") && !isIPv6 {
		return missingPrereqError("ipv6 address match requires IPv6 protocol")
	}

	if (match.IPProto != nil || match.IPDSCP != nil) && !isIPv4 && !isIPv6 {
		return missingPrereqError("ip-proto and ip-dscp require IPv4 or IPv6 protocol")
	}

	if (match.TPSrc != nil || match.TPDst != nil) && !matchIsTransport(match) {
		return missingPrereqError("tp-src and tp-dst require TCP, UDP, or SCTP protocol")
	}

	if (match.ICMPType != nil || match.ICMPCode != nil) && !matchIsICMPv4(match) {
		return missingPrereqError("icmp-type and icmp-code require icmp protocol")
	}

	if (match.ICMPv6Type != nil || match.ICMPv6Code != nil) && !matchIsICMPv6(match) {
		return missingPrereqError("icmpv6-type and icmpv6-code require icmp6 protocol")
	}

	if (match.ARPOp != nil || match.ARPSPA != "" || match.ARPTPA != "") && !matchIsARP(match) {
		return missingPrereqError("arp fields require arp protocol")
	}

	return nil
}

func validateOVSFlowActionPrerequisites(
	match *ovsconfig.Match,
	actions []ovsconfig.Action,
	forEachRoute *ovsconfig.ForEachRoute,
) error {
	for _, action := range actions {
		if action.SetField != nil {
			if err := validateSetFieldPrerequisites(match, action.SetField); err != nil {
				return err
			}
		}

		if action.CT != nil {
			if err := validateCTNATRouteFamily(match, action.CT.NAT, forEachRoute); err != nil {
				return err
			}
		}

		if action.Clone != nil {
			if err := validateOVSFlowActionPrerequisites(
				match,
				action.Clone.Actions,
				forEachRoute,
			); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateSetFieldPrerequisites(match *ovsconfig.Match, field *ovsconfig.SetField) error {
	if (field.IPv4Src != "" || field.IPv4Dst != "") && !matchIsIPv4(match) {
		return missingPrereqError("set-field ipv4 target requires IPv4 match")
	}

	if (field.IPv6Src != "" || field.IPv6Dst != "") && !matchIsIPv6(match) {
		return missingPrereqError("set-field ipv6 target requires IPv6 match")
	}

	return nil
}

func validateCTNATRouteFamily(
	match *ovsconfig.Match,
	nat *ovsconfig.CTNAT,
	forEachRoute *ovsconfig.ForEachRoute,
) error {
	if nat == nil || forEachRoute == nil {
		return nil
	}

	usesRouteAddr := nat.Address == ovsconfig.PlaceholderRouteAddr ||
		nat.AddressEnd == ovsconfig.PlaceholderRouteAddr
	if !usesRouteAddr {
		return nil
	}

	if matchIsIPv4(match) && forEachRoute.Family != ovsconfig.RouteFamilyIPv4 {
		err := fmt.Errorf(
			"%w: IPv4 match cannot use ipv6 %s in ct nat",
			errRoutePlaceholderFamilyMismatch,
			ovsconfig.PlaceholderRouteAddr,
		)
		slog.Error(
			"CT NAT route placeholder family mismatch",
			"family",
			forEachRoute.Family,
			"err",
			err,
		)

		return err
	}

	if matchIsIPv6(match) && forEachRoute.Family != ovsconfig.RouteFamilyIPv6 {
		err := fmt.Errorf(
			"%w: IPv6 match cannot use ipv4 %s in ct nat",
			errRoutePlaceholderFamilyMismatch,
			ovsconfig.PlaceholderRouteAddr,
		)
		slog.Error(
			"CT NAT route placeholder family mismatch",
			"family",
			forEachRoute.Family,
			"err",
			err,
		)

		return err
	}

	return nil
}

func missingPrereqError(detail string) error {
	err := fmt.Errorf("%w: %s", errMissingPrerequisite, detail)
	slog.Error("OpenFlow rule missing protocol prerequisite", "detail", detail, "err", err)

	return err
}

func matchIsIPv4(match *ovsconfig.Match) bool {
	if match == nil {
		return false
	}

	switch match.Protocol {
	case ovsconfig.ProtocolIP, ovsconfig.ProtocolICMP, ovsconfig.ProtocolTCP, ovsconfig.ProtocolUDP:
		return true
	case ovsconfig.ProtocolARP,
		ovsconfig.ProtocolIPv6,
		ovsconfig.ProtocolICMP6,
		ovsconfig.ProtocolTCP6,
		ovsconfig.ProtocolUDP6:
		return false
	}

	return match.EthType != nil && *match.EthType == ethTypeIPv4Code
}

func matchIsIPv6(match *ovsconfig.Match) bool {
	if match == nil {
		return false
	}

	switch match.Protocol {
	case ovsconfig.ProtocolIPv6,
		ovsconfig.ProtocolICMP6,
		ovsconfig.ProtocolTCP6,
		ovsconfig.ProtocolUDP6:
		return true
	case ovsconfig.ProtocolARP,
		ovsconfig.ProtocolIP,
		ovsconfig.ProtocolICMP,
		ovsconfig.ProtocolTCP,
		ovsconfig.ProtocolUDP:
		return false
	}

	return match.EthType != nil && *match.EthType == ethTypeIPv6Code
}

func matchIsARP(match *ovsconfig.Match) bool {
	if match == nil {
		return false
	}

	if match.Protocol == ovsconfig.ProtocolARP {
		return true
	}

	return match.EthType != nil && *match.EthType == ethTypeARPCode
}

func matchIsTransport(match *ovsconfig.Match) bool {
	if match == nil {
		return false
	}

	switch match.Protocol {
	case ovsconfig.ProtocolTCP,
		ovsconfig.ProtocolTCP6,
		ovsconfig.ProtocolUDP,
		ovsconfig.ProtocolUDP6:
		return true
	case ovsconfig.ProtocolARP,
		ovsconfig.ProtocolIP,
		ovsconfig.ProtocolIPv6,
		ovsconfig.ProtocolICMP,
		ovsconfig.ProtocolICMP6:
	}

	if (matchIsIPv4(match) || matchIsIPv6(match)) && match.IPProto != nil {
		proto := *match.IPProto

		return proto == ipProtoTCP || proto == ipProtoUDP || proto == ipProtoSCTP
	}

	return false
}

func matchIsICMPv4(match *ovsconfig.Match) bool {
	if match == nil {
		return false
	}

	if match.Protocol == ovsconfig.ProtocolICMP {
		return true
	}

	return matchIsIPv4(match) && match.IPProto != nil && *match.IPProto == ipProtoICMP
}

func matchIsICMPv6(match *ovsconfig.Match) bool {
	if match == nil {
		return false
	}

	if match.Protocol == ovsconfig.ProtocolICMP6 {
		return true
	}

	return matchIsIPv6(match) && match.IPProto != nil && *match.IPProto == ipProtoICMPv6
}

func validateOVSFlowDuplicates(flows []ovsconfig.Flow) error {
	seen := make(map[string][]ovsconfig.Flow, len(flows))

	for _, flow := range flows {
		if flow.Match.IsEmpty() && len(flow.Actions) == 0 {
			continue
		}

		key, err := canonicalOVSFlowKey(flow)
		if err != nil {
			return err
		}

		for _, existing := range seen[key] {
			if mutuallyExclusiveOVSConditions(existing.Condition, flow.Condition) {
				continue
			}

			dupErr := fmt.Errorf("%w: %q and %q", errDuplicateOVSFlow, existing.Name, flow.Name)
			slog.Error(
				"Duplicate OpenFlow rule",
				"first",
				existing.Name,
				"second",
				flow.Name,
				"err",
				dupErr,
			)

			return dupErr
		}

		seen[key] = append(seen[key], flow)
	}

	return nil
}

func canonicalOVSFlowKey(flow ovsconfig.Flow) (string, error) {
	var matchJSON []byte

	if !flow.Match.IsEmpty() {
		copied := flow.Match.Copy()
		slices.SortFunc(
			copied.Registers,
			func(left ovsconfig.RegisterMatch, right ovsconfig.RegisterMatch) int {
				return cmp.Compare(left.Index, right.Index)
			},
		)

		encoded, err := json.Marshal(copied)
		if err != nil {
			slog.Error("Marshal OpenFlow match for duplicate check", "flow", flow.Name, "err", err)

			return "", fmt.Errorf("encode OpenFlow flow %q match: %w", flow.Name, err)
		}

		matchJSON = encoded
	}

	templateKey := ""
	if flow.ForEachRoute != nil {
		templateKey = "for-each-route:" + flow.ForEachRoute.Family + ":" +
			flow.ForEachRoute.Community + ":" + flow.ForEachRoute.LargeCommunity + ":"
	}

	return templateKey + strconv.FormatUint(uint64(flow.Table), decimalBase) + ":" +
		strconv.FormatUint(uint64(flow.Priority), decimalBase) + ":" + string(matchJSON), nil
}

func mutuallyExclusiveOVSConditions(left *ovsconfig.Condition, right *ovsconfig.Condition) bool {
	if left == nil || right == nil || left.Family != right.Family {
		return false
	}

	if left.HealthyConnection != "" && left.HealthyConnection == right.UnhealthyConnection {
		return true
	}

	return left.UnhealthyConnection != "" && left.UnhealthyConnection == right.HealthyConnection
}
