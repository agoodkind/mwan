package ovs

// Typed OpenFlow actions render deterministically into canonical ovs-ofctl
// action expressions before libopenvswitch encodes them to OpenFlow 1.5 wire
// bytes.
//
// Example:
//
//	Input:  push-vlan with vlan-id 200 and default ethertype
//	Output: "push_vlan:0x8100,set_field:4296->vlan_vid"

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/nat64policy"
)

func renderActions(actions []ovsconfig.Action) (string, error) {
	entries := make([]string, 0, len(actions))

	for _, action := range actions {
		text, err := renderAction(action)
		if err != nil {
			return "", err
		}

		entries = append(entries, text)
	}

	return strings.Join(entries, ","), nil
}

func renderAction(action ovsconfig.Action) (string, error) {
	if action.OperationCount() != 1 {
		err := fmt.Errorf("%w: action %d must set one operation", errExpression, action.ID)
		slog.Error("Invalid OpenFlow action", "action_id", action.ID, "err", err)

		return "", err
	}

	if text, handled, err := renderSimpleAction(action); handled || err != nil {
		return text, err
	}

	return renderComplexAction(action)
}

func renderSimpleAction(action ovsconfig.Action) (string, bool, error) {
	switch {
	case action.Output != "":
		if err := renderToken("output", action.Output); err != nil {
			return "", true, err
		}

		return "output:" + action.Output, true, nil
	case action.Drop != nil:
		return "drop", true, nil
	case action.DecTTL != nil:
		return "dec_ttl", true, nil
	case action.StripVLAN != nil:
		return "strip_vlan", true, nil
	case action.PushVLAN != nil:
		text, err := renderPushVLAN(action.PushVLAN)

		return text, true, err
	case action.SetEthSrc != "":
		if err := renderAddressToken("set-eth-src", action.SetEthSrc); err != nil {
			return "", true, err
		}

		return "set_field:" + action.SetEthSrc + "->eth_src", true, nil
	case action.SetEthDst != "":
		if err := renderAddressToken("set-eth-dst", action.SetEthDst); err != nil {
			return "", true, err
		}

		return "set_field:" + action.SetEthDst + "->eth_dst", true, nil
	case action.GotoTable != nil:
		return "goto_table:" + strconv.FormatUint(uint64(*action.GotoTable), decimalBase), true, nil
	case action.Group != nil:
		return "group:" + strconv.FormatUint(uint64(*action.Group), decimalBase), true, nil
	case action.SetQueue != nil:
		return "set_queue:" + strconv.FormatUint(uint64(*action.SetQueue), decimalBase), true, nil
	default:
		return "", false, nil
	}
}

func renderComplexAction(action ovsconfig.Action) (string, error) {
	switch {
	case action.SetField != nil:
		return renderSetField(action.SetField)
	case action.Resubmit != nil:
		return renderResubmit(action.Resubmit)
	case action.CT != nil:
		return renderCT(action.CT)
	case action.CheckPktLarger != nil:
		return renderCheckPktLarger(action.CheckPktLarger)
	case action.NAT64 != nil:
		return renderNAT64(action.NAT64)
	case action.Clone != nil:
		if len(action.Clone.Actions) == 0 {
			err := fmt.Errorf("%w: empty clone action", errExpression)
			slog.Error("Invalid OpenFlow clone action", "action_id", action.ID, "err", err)

			return "", err
		}

		nested, err := renderActions(action.Clone.Actions)
		if err != nil {
			return "", err
		}

		return "clone(" + nested + ")", nil
	case action.Learn != nil:
		return renderLearn(action.Learn)
	case action.Controller != nil:
		return renderController(action.Controller)
	default:
		err := fmt.Errorf("%w: action %d has no operation", errExpression, action.ID)
		slog.Error("Missing OpenFlow action operation", "action_id", action.ID, "err", err)

		return "", err
	}
}

func renderPushVLAN(push *ovsconfig.PushVLAN) (string, error) {
	if push.VLANID < ovsconfig.MinVLANID || push.VLANID > ovsconfig.MaxVLANID {
		err := fmt.Errorf("%w: push-vlan vlan-id %d out of range", errExpression, push.VLANID)
		slog.Error("Invalid OpenFlow push-vlan ID", "vlan_id", push.VLANID, "err", err)

		return "", err
	}

	etherType := push.EtherType
	if etherType == "" {
		etherType = ovsconfig.VLANEtherType8021Q
	}

	if etherType != ovsconfig.VLANEtherType8021Q && etherType != ovsconfig.VLANEtherType8021A {
		err := fmt.Errorf("%w: unsupported push-vlan ethertype %q", errExpression, etherType)
		slog.Error("Invalid OpenFlow push-vlan ethertype", "ethertype", etherType, "err", err)

		return "", err
	}

	vidWithPresent := vlanPresentBit | push.VLANID

	return "push_vlan:" + etherType + ",set_field:" +
		strconv.FormatUint(uint64(vidWithPresent), decimalBase) + "->vlan_vid", nil
}

func renderSetField(field *ovsconfig.SetField) (string, error) {
	if field.TargetCount() != 1 {
		err := fmt.Errorf("%w: set-field must set one target", errExpression)
		slog.Error("Invalid OpenFlow set-field target count", "err", err)

		return "", err
	}

	switch {
	case field.IPv4Src != "":
		if err := renderAddressToken("ipv4-src", field.IPv4Src); err != nil {
			return "", err
		}

		return "set_field:" + field.IPv4Src + "->ip_src", nil
	case field.IPv4Dst != "":
		if err := renderAddressToken("ipv4-dst", field.IPv4Dst); err != nil {
			return "", err
		}

		return "set_field:" + field.IPv4Dst + "->ip_dst", nil
	case field.IPv6Src != "":
		if err := renderAddressToken("ipv6-src", field.IPv6Src); err != nil {
			return "", err
		}

		return "set_field:" + field.IPv6Src + "->ipv6_src", nil
	case field.IPv6Dst != "":
		if err := renderAddressToken("ipv6-dst", field.IPv6Dst); err != nil {
			return "", err
		}

		return "set_field:" + field.IPv6Dst + "->ipv6_dst", nil
	case field.CTMark != nil:
		return "set_field:" + formatMaskedHex32(field.CTMark.Value, field.CTMark.Mask) +
			"->ct_mark", nil
	case field.TunnelID != nil:
		return "set_field:" + hexPrefix + strconv.FormatUint(
			*field.TunnelID,
			hexBase,
		) + "->tun_id", nil
	case field.Metadata != nil:
		return "set_field:" + formatMaskedHex64(field.Metadata.Value, field.Metadata.Mask) +
			"->metadata", nil
	case field.Register != nil:
		if field.Register.Index > ovsconfig.MaxRegisterIndex {
			err := fmt.Errorf(
				"%w: register index %d out of range",
				errExpression,
				field.Register.Index,
			)
			slog.Error(
				"Invalid OpenFlow register target",
				"register",
				field.Register.Index,
				"err",
				err,
			)

			return "", err
		}

		return "set_field:" + formatMaskedHex32(field.Register.Value, field.Register.Mask) +
			"->reg" + strconv.FormatUint(uint64(field.Register.Index), decimalBase), nil
	default:
		err := fmt.Errorf("%w: empty set-field", errExpression)
		slog.Error("Empty OpenFlow set-field action", "err", err)

		return "", err
	}
}

func renderResubmit(resubmit *ovsconfig.Resubmit) (string, error) {
	if resubmit.InPort == "" && resubmit.Table == nil {
		err := fmt.Errorf("%w: resubmit requires in-port or table", errExpression)
		slog.Error("Invalid OpenFlow resubmit action", "err", err)

		return "", err
	}

	if resubmit.InPort != "" {
		if err := renderToken("resubmit in-port", resubmit.InPort); err != nil {
			return "", err
		}
	}

	tableText := ""
	if resubmit.Table != nil {
		tableText = strconv.FormatUint(uint64(*resubmit.Table), decimalBase)
	}

	return "resubmit(" + resubmit.InPort + "," + tableText + ")", nil
}

func renderCT(conntrack *ovsconfig.CTAction) (string, error) {
	var parts []string

	if conntrack.Commit {
		parts = append(parts, "commit")
	}

	if conntrack.Force {
		parts = append(parts, "force")
	}

	if conntrack.Zone != nil {
		parts = append(parts, "zone="+strconv.FormatUint(uint64(*conntrack.Zone), decimalBase))
	}

	if conntrack.Table != nil {
		parts = append(parts, "table="+strconv.FormatUint(uint64(*conntrack.Table), decimalBase))
	}

	if conntrack.NAT != nil {
		natText, err := renderCTNAT(conntrack.NAT)
		if err != nil {
			return "", err
		}

		parts = append(parts, natText)
	}

	if len(conntrack.Exec) > 0 {
		execText, err := renderActions(conntrack.Exec)
		if err != nil {
			return "", err
		}

		parts = append(parts, "exec("+execText+")")
	}

	if len(parts) == 0 {
		err := fmt.Errorf("%w: empty ct action", errExpression)
		slog.Error("Empty OpenFlow ct action", "err", err)

		return "", err
	}

	return "ct(" + strings.Join(parts, ",") + ")", nil
}

func renderCTNAT(nat *ovsconfig.CTNAT) (string, error) {
	if nat.Direction == "" && nat.Address == "" {
		return "nat", nil
	}

	if nat.Direction != natDirectionSrc && nat.Direction != natDirectionDst {
		err := fmt.Errorf("%w: invalid ct nat direction %q", errExpression, nat.Direction)
		slog.Error("Invalid OpenFlow ct nat direction", "direction", nat.Direction, "err", err)

		return "", err
	}

	if err := renderAddressToken("ct nat address", nat.Address); err != nil {
		return "", err
	}

	var spec strings.Builder
	spec.WriteString(nat.Direction)
	spec.WriteByte('=')

	bracketIPv6 := strings.Contains(nat.Address, ":") && nat.PortMin != nil
	if bracketIPv6 {
		spec.WriteByte('[')
	}

	spec.WriteString(nat.Address)

	if bracketIPv6 {
		spec.WriteByte(']')
	}

	if nat.AddressEnd != "" {
		if err := renderAddressToken("ct nat address-end", nat.AddressEnd); err != nil {
			return "", err
		}

		spec.WriteByte('-')

		if bracketIPv6 {
			spec.WriteByte('[')
		}

		spec.WriteString(nat.AddressEnd)

		if bracketIPv6 {
			spec.WriteByte(']')
		}
	}

	if nat.PortMin != nil {
		spec.WriteByte(':')
		spec.WriteString(strconv.FormatUint(uint64(*nat.PortMin), decimalBase))

		if nat.PortMax != nil {
			spec.WriteByte('-')
			spec.WriteString(strconv.FormatUint(uint64(*nat.PortMax), decimalBase))
		}
	}

	parts := []string{spec.String()}
	if nat.Persistent {
		parts = append(parts, "persistent")
	}

	if nat.Random {
		parts = append(parts, "random")
	}

	if nat.Hash {
		parts = append(parts, "hash")
	}

	return "nat(" + strings.Join(parts, ",") + ")", nil
}

func renderCheckPktLarger(check *ovsconfig.CheckPktLarger) (string, error) {
	if check.Bytes.LinkMTU != "" {
		err := fmt.Errorf(
			"%w: unresolved link-mtu placeholder %q",
			errExpression,
			check.Bytes.LinkMTU,
		)
		slog.Error(
			"Unresolved OpenFlow check-pkt-larger placeholder",
			"placeholder",
			check.Bytes.LinkMTU,
			"err",
			err,
		)

		return "", err
	}

	if check.Bytes.Bytes == 0 {
		err := fmt.Errorf("%w: check-pkt-larger bytes must be positive", errExpression)
		slog.Error("Invalid OpenFlow check-pkt-larger byte count", "err", err)

		return "", err
	}

	if check.Register > ovsconfig.MaxRegisterIndex || check.Bit > ovsconfig.MaxRegisterBit {
		err := fmt.Errorf("%w: invalid check-pkt-larger register destination", errExpression)
		slog.Error(
			"Invalid OpenFlow check-pkt-larger destination",
			"register",
			check.Register,
			"bit",
			check.Bit,
			"err",
			err,
		)

		return "", err
	}

	return "check_pkt_larger(" +
		strconv.FormatUint(uint64(check.Bytes.Bytes), decimalBase) +
		"->reg" + strconv.FormatUint(uint64(check.Register), decimalBase) +
		"[" + strconv.FormatUint(uint64(check.Bit), decimalBase) + "])", nil
}

func renderNAT64(nat64 *ovsconfig.NAT64Action) (string, error) {
	tokenValidator := nat64policy.AddressValidatorFunc(func(field string, raw string) error {
		return renderAddressToken("nat64 "+field, raw)
	})
	if err := nat64policy.Validate(*nat64, tokenValidator); err != nil {
		wrapped := fmt.Errorf("%w: %w", errExpression, err)
		slog.Error("Invalid OpenFlow nat64 action", "mode", nat64.Mode, "err", wrapped)

		return "", wrapped
	}

	if err := renderAddressToken("nat64 prefix", nat64.Prefix); err != nil {
		return "", err
	}

	parts := []string{
		"mode=" + nat64.Mode,
		"dir=" + nat64.Direction,
	}
	if nat64.Zone != nil {
		parts = append(parts, "zone="+strconv.FormatUint(uint64(*nat64.Zone), decimalBase))
	}

	parts = append(parts, "prefix="+nat64.Prefix)

	extra, err := renderNAT64ModeOperands(nat64)
	if err != nil {
		return "", err
	}

	parts = append(parts, extra...)

	return "nat64(" + strings.Join(parts, ",") + ")", nil
}

func renderNAT64ModeOperands(nat64 *ovsconfig.NAT64Action) ([]string, error) {
	if nat64.Mode == ovsconfig.NAT64ModeSIIT {
		return renderNAT64SIITOperands(nat64)
	}

	if nat64.Direction != ovsconfig.NAT64Dir6To4 {
		return nil, nil
	}

	if err := renderAddressToken("nat64 pool-start", nat64.PoolStart); err != nil {
		return nil, err
	}

	var spec strings.Builder
	spec.WriteString("pool=")
	spec.WriteString(nat64.PoolStart)

	if nat64.PoolEnd != "" {
		if err := renderAddressToken("nat64 pool-end", nat64.PoolEnd); err != nil {
			return nil, err
		}

		spec.WriteByte('-')
		spec.WriteString(nat64.PoolEnd)
	}

	if nat64.PortMin != nil {
		spec.WriteByte(':')
		spec.WriteString(strconv.FormatUint(uint64(*nat64.PortMin), decimalBase))

		if nat64.PortMax != nil {
			spec.WriteByte('-')
			spec.WriteString(strconv.FormatUint(uint64(*nat64.PortMax), decimalBase))
		}
	}

	return []string{spec.String()}, nil
}

func renderNAT64SIITOperands(nat64 *ovsconfig.NAT64Action) ([]string, error) {
	if nat64.Direction == ovsconfig.NAT64Dir6To4 {
		if err := renderAddressToken("nat64 source-ipv4", nat64.SourceIPv4); err != nil {
			return nil, err
		}

		return []string{"src=" + nat64.SourceIPv4}, nil
	}

	if err := renderAddressToken("nat64 destination-ipv6", nat64.DestinationIPv6); err != nil {
		return nil, err
	}

	return []string{"dst=" + nat64.DestinationIPv6}, nil
}

func renderLearn(learn *ovsconfig.LearnAction) (string, error) {
	parts := []string{"table=" + strconv.FormatUint(uint64(learn.Table), decimalBase)}

	appendUint16Match(&parts, "priority", learn.Priority)
	appendUint16Match(&parts, "idle_timeout", learn.IdleTimeout)
	appendUint16Match(&parts, "hard_timeout", learn.HardTimeout)
	appendUint16Match(&parts, "fin_idle_timeout", learn.FinIdleTimeout)
	appendUint16Match(&parts, "fin_hard_timeout", learn.FinHardTimeout)

	if learn.Cookie != nil {
		parts = append(parts, "cookie="+hexPrefix+strconv.FormatUint(*learn.Cookie, hexBase))
	}

	if learn.Limit != nil {
		parts = append(parts, "limit="+strconv.FormatUint(uint64(*learn.Limit), decimalBase))
	}

	if learn.DeleteLearned {
		parts = append(parts, "delete_learned")
	}

	if learn.Protocol != "" {
		prereqs, err := renderLearnProtocol(learn.Protocol)
		if err != nil {
			return "", err
		}

		parts = append(parts, prereqs...)
	}

	if err := renderLearnEntries(&parts, learn); err != nil {
		return "", err
	}

	if learn.OutputField != "" {
		nxm, _, err := renderLearnFieldNames(learn.OutputField)
		if err != nil {
			return "", err
		}

		parts = append(parts, "output:"+nxm)
	}

	return "learn(" + strings.Join(parts, ",") + ")", nil
}

func renderLearnEntries(parts *[]string, learn *ovsconfig.LearnAction) error {
	for _, entry := range learn.Match {
		nxm, matchField, err := renderLearnFieldNames(entry.Field)
		if err != nil {
			return err
		}

		switch {
		case entry.FromField != "":
			fromNXM, _, err := renderLearnFieldNames(entry.FromField)
			if err != nil {
				return err
			}

			*parts = append(*parts, nxm+"="+fromNXM)
		case entry.Value != "":
			if err := renderAddressToken("learn match value", entry.Value); err != nil {
				return err
			}

			*parts = append(*parts, matchField+"="+entry.Value)
		default:
			*parts = append(*parts, nxm)
		}
	}

	for _, entry := range learn.Load {
		dstNXM, _, err := renderLearnFieldNames(entry.Field)
		if err != nil {
			return err
		}

		if entry.FromField != "" {
			srcNXM, _, err := renderLearnFieldNames(entry.FromField)
			if err != nil {
				return err
			}

			*parts = append(*parts, "load:"+srcNXM+"->"+dstNXM)

			continue
		}

		if err := renderAddressToken("learn load value", entry.Value); err != nil {
			return err
		}

		*parts = append(*parts, "load:"+entry.Value+"->"+dstNXM)
	}

	return nil
}

func renderLearnProtocol(protocol ovsconfig.Protocol) ([]string, error) {
	switch protocol {
	case ovsconfig.ProtocolARP:
		return []string{"eth_type=0x0806"}, nil
	case ovsconfig.ProtocolIP:
		return []string{ethTypeIPv4}, nil
	case ovsconfig.ProtocolIPv6:
		return []string{ethTypeIPv6}, nil
	case ovsconfig.ProtocolICMP:
		return []string{
			ethTypeIPv4,
			"nw_proto=" + strconv.Itoa(learnIPProtoICMP),
		}, nil
	case ovsconfig.ProtocolICMP6:
		return []string{
			ethTypeIPv6,
			"nw_proto=" + strconv.Itoa(learnIPProtoICMP6),
		}, nil
	case ovsconfig.ProtocolTCP:
		return []string{
			ethTypeIPv4,
			"nw_proto=" + strconv.Itoa(learnIPProtoTCP),
		}, nil
	case ovsconfig.ProtocolTCP6:
		return []string{
			ethTypeIPv6,
			"nw_proto=" + strconv.Itoa(learnIPProtoTCP),
		}, nil
	case ovsconfig.ProtocolUDP:
		return []string{
			ethTypeIPv4,
			"nw_proto=" + strconv.Itoa(learnIPProtoUDP),
		}, nil
	case ovsconfig.ProtocolUDP6:
		return []string{
			ethTypeIPv6,
			"nw_proto=" + strconv.Itoa(learnIPProtoUDP),
		}, nil
	default:
		err := fmt.Errorf("%w: %q", errInvalidProtocol, protocol)
		slog.Error("Invalid OpenFlow learn protocol", "protocol", protocol, "err", err)

		return nil, err
	}
}

func renderLearnFieldNames(field ovsconfig.LearnField) (string, string, error) {
	if nxm, matchField, ok := renderLearnPacketFieldNames(field); ok {
		return nxm, matchField, nil
	}

	return renderLearnRegisterFieldNames(field)
}

func renderLearnPacketFieldNames(field ovsconfig.LearnField) (string, string, bool) {
	switch field {
	case ovsconfig.LearnFieldInPort:
		return "NXM_OF_IN_PORT[]", "in_port", true
	case ovsconfig.LearnFieldEthType:
		return "NXM_OF_ETH_TYPE[]", "eth_type", true
	case ovsconfig.LearnFieldEthSrc:
		return "NXM_OF_ETH_SRC[]", "eth_src", true
	case ovsconfig.LearnFieldEthDst:
		return "NXM_OF_ETH_DST[]", "eth_dst", true
	case ovsconfig.LearnFieldVLANID:
		return "NXM_OF_VLAN_TCI[0..11]", "dl_vlan", true
	case ovsconfig.LearnFieldIPv4Src:
		return "NXM_OF_IP_SRC[]", "nw_src", true
	case ovsconfig.LearnFieldIPv4Dst:
		return "NXM_OF_IP_DST[]", "nw_dst", true
	case ovsconfig.LearnFieldIPv6Src:
		return "NXM_NX_IPV6_SRC[]", ofFieldIPv6Src, true
	case ovsconfig.LearnFieldIPv6Dst:
		return "NXM_NX_IPV6_DST[]", ofFieldIPv6Dst, true
	case ovsconfig.LearnFieldIPProto:
		return "NXM_OF_IP_PROTO[]", "ip_proto", true
	case ovsconfig.LearnFieldTCPSrc:
		return "NXM_OF_TCP_SRC[]", "tcp_src", true
	case ovsconfig.LearnFieldTCPDst:
		return "NXM_OF_TCP_DST[]", "tcp_dst", true
	case ovsconfig.LearnFieldUDPSrc:
		return "NXM_OF_UDP_SRC[]", "udp_src", true
	case ovsconfig.LearnFieldUDPDst:
		return "NXM_OF_UDP_DST[]", "udp_dst", true
	case ovsconfig.LearnFieldTunnelID:
		return "NXM_NX_TUN_ID[]", "tun_id", true
	case ovsconfig.LearnFieldMetadata:
		return "OXM_OF_METADATA[]", "metadata", true
	case ovsconfig.LearnFieldCTMark:
		return "NXM_NX_CT_MARK[]", "ct_mark", true
	case ovsconfig.LearnFieldCTZone:
		return "NXM_NX_CT_ZONE[]", "ct_zone", true
	case ovsconfig.LearnFieldReg0,
		ovsconfig.LearnFieldReg1,
		ovsconfig.LearnFieldReg2,
		ovsconfig.LearnFieldReg3,
		ovsconfig.LearnFieldReg4,
		ovsconfig.LearnFieldReg5,
		ovsconfig.LearnFieldReg6,
		ovsconfig.LearnFieldReg7,
		ovsconfig.LearnFieldReg8,
		ovsconfig.LearnFieldReg9,
		ovsconfig.LearnFieldReg10,
		ovsconfig.LearnFieldReg11,
		ovsconfig.LearnFieldReg12,
		ovsconfig.LearnFieldReg13,
		ovsconfig.LearnFieldReg14,
		ovsconfig.LearnFieldReg15:
		return "", "", false
	default:
		return "", "", false
	}
}

func renderLearnRegisterFieldNames(field ovsconfig.LearnField) (string, string, error) {
	switch field {
	case ovsconfig.LearnFieldReg0:
		return "NXM_NX_REG0[]", "reg0", nil
	case ovsconfig.LearnFieldReg1:
		return "NXM_NX_REG1[]", "reg1", nil
	case ovsconfig.LearnFieldReg2:
		return "NXM_NX_REG2[]", "reg2", nil
	case ovsconfig.LearnFieldReg3:
		return "NXM_NX_REG3[]", "reg3", nil
	case ovsconfig.LearnFieldReg4:
		return "NXM_NX_REG4[]", "reg4", nil
	case ovsconfig.LearnFieldReg5:
		return "NXM_NX_REG5[]", "reg5", nil
	case ovsconfig.LearnFieldReg6:
		return "NXM_NX_REG6[]", "reg6", nil
	case ovsconfig.LearnFieldReg7:
		return "NXM_NX_REG7[]", "reg7", nil
	case ovsconfig.LearnFieldReg8:
		return "NXM_NX_REG8[]", "reg8", nil
	case ovsconfig.LearnFieldReg9:
		return "NXM_NX_REG9[]", "reg9", nil
	case ovsconfig.LearnFieldReg10:
		return "NXM_NX_REG10[]", "reg10", nil
	case ovsconfig.LearnFieldReg11:
		return "NXM_NX_REG11[]", "reg11", nil
	case ovsconfig.LearnFieldReg12:
		return "NXM_NX_REG12[]", "reg12", nil
	case ovsconfig.LearnFieldReg13:
		return "NXM_NX_REG13[]", "reg13", nil
	case ovsconfig.LearnFieldReg14:
		return "NXM_NX_REG14[]", "reg14", nil
	case ovsconfig.LearnFieldReg15:
		return "NXM_NX_REG15[]", "reg15", nil
	case ovsconfig.LearnFieldInPort,
		ovsconfig.LearnFieldEthType,
		ovsconfig.LearnFieldEthSrc,
		ovsconfig.LearnFieldEthDst,
		ovsconfig.LearnFieldVLANID,
		ovsconfig.LearnFieldIPv4Src,
		ovsconfig.LearnFieldIPv4Dst,
		ovsconfig.LearnFieldIPv6Src,
		ovsconfig.LearnFieldIPv6Dst,
		ovsconfig.LearnFieldIPProto,
		ovsconfig.LearnFieldTCPSrc,
		ovsconfig.LearnFieldTCPDst,
		ovsconfig.LearnFieldUDPSrc,
		ovsconfig.LearnFieldUDPDst,
		ovsconfig.LearnFieldTunnelID,
		ovsconfig.LearnFieldMetadata,
		ovsconfig.LearnFieldCTMark,
		ovsconfig.LearnFieldCTZone:
		err := fmt.Errorf("%w: %q", errInvalidLearnField, field)
		slog.Error("Invalid OpenFlow learn field", "field", field, "err", err)

		return "", "", err
	default:
		err := fmt.Errorf("%w: %q", errInvalidLearnField, field)
		slog.Error("Invalid OpenFlow learn field", "field", field, "err", err)

		return "", "", err
	}
}

func renderController(ctrl *ovsconfig.Controller) (string, error) {
	var parts []string

	appendUint16Match(&parts, "max_len", ctrl.MaxLen)

	if ctrl.Reason != "" {
		if err := renderToken("controller reason", ctrl.Reason); err != nil {
			return "", err
		}

		parts = append(parts, "reason="+ctrl.Reason)
	}

	appendUint16Match(&parts, "id", ctrl.ID)

	if ctrl.Userdata != "" {
		if err := renderToken("controller userdata", ctrl.Userdata); err != nil {
			return "", err
		}

		parts = append(parts, "userdata="+ctrl.Userdata)
	}

	if ctrl.Pause {
		parts = append(parts, "pause")
	}

	if len(parts) == 0 {
		return "controller", nil
	}

	return "controller(" + strings.Join(parts, ",") + ")", nil
}
