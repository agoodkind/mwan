package ovs

// Typed OpenFlow matches render deterministically into canonical ovs-ofctl
// match expressions before libopenvswitch encodes them to OpenFlow 1.5 wire
// bytes.
//
// Example:
//
//	Input:  in-port "wan0", protocol "ipv6", vlan-id 200
//	Output: "in_port=wan0,dl_vlan=200,ipv6"

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const (
	vlanPresentBit    uint16 = 0x1000
	learnIPProtoICMP         = 1
	learnIPProtoTCP          = 6
	learnIPProtoUDP          = 17
	learnIPProtoICMP6        = 58
	hexBase                  = 16
	decimalBase              = 10
	hexPrefix                = "0x"
	ethTypeIPv4              = "eth_type=0x0800"
	ethTypeIPv6              = "eth_type=0x86dd"
	ofFieldIPv6Src           = "ipv6_src"
	ofFieldIPv6Dst           = "ipv6_dst"
	invalidFieldChars        = "():=, \t\r\n\x00"
	natDirectionSrc          = "src"
	natDirectionDst          = "dst"
)

var (
	errInvalidProtocol   = errors.New("unknown OpenFlow protocol keyword")
	errInvalidLearnField = errors.New("unknown OpenFlow learn field")
)

func renderToken(name string, value string) error {
	if value == "" {
		err := fmt.Errorf("%w: empty %s", errExpression, name)
		slog.Error("Invalid OpenFlow token", "field", name, "err", err)

		return err
	}

	if strings.IndexByte(value, 0) >= 0 {
		return errTextNUL
	}

	if strings.ContainsAny(value, invalidFieldChars) {
		err := fmt.Errorf("%w: invalid %s %q", errExpression, name, value)
		slog.Error("Invalid OpenFlow token", "field", name, "value", value, "err", err)

		return err
	}

	return nil
}

func renderAddressToken(name string, value string) error {
	if value == "" {
		err := fmt.Errorf("%w: empty %s", errExpression, name)
		slog.Error("Invalid OpenFlow address token", "field", name, "err", err)

		return err
	}

	if strings.IndexByte(value, 0) >= 0 {
		return errTextNUL
	}

	if strings.ContainsAny(value, "()=, \t\r\n\x00") {
		err := fmt.Errorf("%w: invalid %s %q", errExpression, name, value)
		slog.Error("Invalid OpenFlow address token", "field", name, "value", value, "err", err)

		return err
	}

	return nil
}

func renderMatch(match *ovsconfig.Match) (string, error) {
	if match == nil {
		return "", nil
	}

	var entries []string

	if err := renderL2Match(&entries, match); err != nil {
		return "", err
	}

	if err := renderL3L4Match(&entries, match); err != nil {
		return "", err
	}

	if err := renderMetadataMatch(&entries, match); err != nil {
		return "", err
	}

	return strings.Join(entries, ","), nil
}

func renderL2Match(entries *[]string, match *ovsconfig.Match) error {
	if match.InPort != "" {
		if err := renderToken("in-port", match.InPort); err != nil {
			return err
		}

		*entries = append(*entries, "in_port="+match.InPort)
	}

	if match.VLANID != nil {
		if *match.VLANID < ovsconfig.MinVLANID || *match.VLANID > ovsconfig.MaxVLANID {
			err := fmt.Errorf("%w: vlan-id %d out of range", errExpression, *match.VLANID)
			slog.Error("Invalid OpenFlow VLAN match", "vlan_id", *match.VLANID, "err", err)

			return err
		}

		*entries = append(
			*entries,
			"dl_vlan="+strconv.FormatUint(uint64(*match.VLANID), decimalBase),
		)
	}

	if match.Protocol != "" {
		keyword, err := renderProtocol(match.Protocol)
		if err != nil {
			return err
		}

		*entries = append(*entries, keyword)
	}

	if match.EthType != nil {
		*entries = append(*entries, fmt.Sprintf("eth_type=0x%04x", *match.EthType))
	}

	if err := renderMaskedAddress(entries, "eth_src", match.EthSrc, match.EthSrcMask); err != nil {
		return err
	}

	return renderMaskedAddress(entries, "eth_dst", match.EthDst, match.EthDstMask)
}

func renderL3L4Match(entries *[]string, match *ovsconfig.Match) error {
	for _, field := range []struct {
		key   string
		value string
	}{
		{"nw_src", match.IPv4Src},
		{"nw_dst", match.IPv4Dst},
		{ofFieldIPv6Src, match.IPv6Src},
		{ofFieldIPv6Dst, match.IPv6Dst},
		{"arp_spa", match.ARPSPA},
		{"arp_tpa", match.ARPTPA},
	} {
		if field.value == "" {
			continue
		}

		if err := renderAddressToken(field.key, field.value); err != nil {
			return err
		}

		*entries = append(*entries, field.key+"="+field.value)
	}

	appendUint8Match(entries, "ip_proto", match.IPProto)
	appendUint8Match(entries, "ip_dscp", match.IPDSCP)
	appendUint16Match(entries, "tp_src", match.TPSrc)
	appendUint16Match(entries, "tp_dst", match.TPDst)
	appendUint8Match(entries, "icmp_type", match.ICMPType)
	appendUint8Match(entries, "icmp_code", match.ICMPCode)
	appendUint8Match(entries, "icmpv6_type", match.ICMPv6Type)
	appendUint8Match(entries, "icmpv6_code", match.ICMPv6Code)
	appendUint16Match(entries, "arp_op", match.ARPOp)

	return nil
}

func renderMetadataMatch(entries *[]string, match *ovsconfig.Match) error {
	if match.CTState != nil {
		rendered, err := renderCTState(match.CTState)
		if err != nil {
			return err
		}

		*entries = append(*entries, "ct_state="+rendered)
	}

	appendHexUint32Match(entries, "ct_mark", match.CTMark, match.CTMarkMask)
	appendUint16Match(entries, "ct_zone", match.CTZone)
	appendHexUint64Match(entries, "tun_id", match.TunnelID, match.TunnelIDMask)
	appendHexUint64Match(entries, "metadata", match.Metadata, match.MetadataMask)

	if len(match.Registers) == 0 {
		return nil
	}

	regs := slices.Clone(match.Registers)
	slices.SortFunc(
		regs,
		func(left ovsconfig.RegisterMatch, right ovsconfig.RegisterMatch) int {
			return cmp.Compare(left.Index, right.Index)
		},
	)

	for index, reg := range regs {
		if reg.Index > ovsconfig.MaxRegisterIndex {
			err := fmt.Errorf("%w: register index %d out of range", errExpression, reg.Index)
			slog.Error("Invalid OpenFlow register match", "register", reg.Index, "err", err)

			return err
		}

		if index > 0 && regs[index-1].Index == reg.Index {
			err := fmt.Errorf("%w: duplicate register reg%d", errExpression, reg.Index)
			slog.Error("Duplicate OpenFlow register match", "register", reg.Index, "err", err)

			return err
		}

		key := "reg" + strconv.FormatUint(uint64(reg.Index), decimalBase)
		*entries = append(*entries, key+"="+formatMaskedHex32(reg.Value, reg.Mask))
	}

	return nil
}

func renderMaskedAddress(entries *[]string, key string, value string, mask string) error {
	if value == "" {
		if mask != "" {
			err := fmt.Errorf("%w: %s mask without value", errExpression, key)
			slog.Error("Invalid OpenFlow masked address", "field", key, "err", err)

			return err
		}

		return nil
	}

	if err := renderAddressToken(key, value); err != nil {
		return err
	}

	if mask == "" {
		*entries = append(*entries, key+"="+value)

		return nil
	}

	if err := renderAddressToken(key+"_mask", mask); err != nil {
		return err
	}

	*entries = append(*entries, key+"="+value+"/"+mask)

	return nil
}

func appendUint8Match(entries *[]string, key string, value *uint8) {
	if value != nil {
		*entries = append(*entries, key+"="+strconv.FormatUint(uint64(*value), decimalBase))
	}
}

func appendUint16Match(entries *[]string, key string, value *uint16) {
	if value != nil {
		*entries = append(*entries, key+"="+strconv.FormatUint(uint64(*value), decimalBase))
	}
}

func appendHexUint32Match(entries *[]string, key string, value *uint32, mask *uint32) {
	if value != nil {
		*entries = append(*entries, key+"="+formatMaskedHex32(*value, mask))
	}
}

func appendHexUint64Match(entries *[]string, key string, value *uint64, mask *uint64) {
	if value != nil {
		*entries = append(*entries, key+"="+formatMaskedHex64(*value, mask))
	}
}

func formatMaskedHex32(value uint32, mask *uint32) string {
	text := hexPrefix + strconv.FormatUint(uint64(value), hexBase)
	if mask != nil {
		return text + "/" + hexPrefix + strconv.FormatUint(uint64(*mask), hexBase)
	}

	return text
}

func formatMaskedHex64(value uint64, mask *uint64) string {
	text := hexPrefix + strconv.FormatUint(value, hexBase)
	if mask != nil {
		return text + "/" + hexPrefix + strconv.FormatUint(*mask, hexBase)
	}

	return text
}

func renderProtocol(protocol ovsconfig.Protocol) (string, error) {
	switch protocol {
	case ovsconfig.ProtocolARP,
		ovsconfig.ProtocolIP,
		ovsconfig.ProtocolIPv6,
		ovsconfig.ProtocolICMP,
		ovsconfig.ProtocolICMP6,
		ovsconfig.ProtocolTCP,
		ovsconfig.ProtocolTCP6,
		ovsconfig.ProtocolUDP,
		ovsconfig.ProtocolUDP6:
		return string(protocol), nil
	default:
		err := fmt.Errorf("%w: %q", errInvalidProtocol, protocol)
		slog.Error("Invalid OpenFlow protocol", "protocol", protocol, "err", err)

		return "", err
	}
}

func renderCTState(state *ovsconfig.CTState) (string, error) {
	var builder strings.Builder

	flags := []struct {
		name  string
		value *bool
	}{
		{"trk", state.Trk},
		{"new", state.New},
		{"est", state.Est},
		{"rel", state.Rel},
		{"rpl", state.Rpl},
		{"inv", state.Inv},
		{"snat", state.SNAT},
		{"dnat", state.DNAT},
	}

	for _, flag := range flags {
		if flag.value == nil {
			continue
		}

		if *flag.value {
			builder.WriteByte('+')
		} else {
			builder.WriteByte('-')
		}

		builder.WriteString(flag.name)
	}

	if builder.Len() == 0 {
		err := fmt.Errorf("%w: empty ct-state", errExpression)
		slog.Error("Empty OpenFlow ct-state match", "err", err)

		return "", err
	}

	return builder.String(), nil
}
