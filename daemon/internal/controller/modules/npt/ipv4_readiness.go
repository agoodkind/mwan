package npt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	ipv4HostPrefixBits    = 32
	ipv4AddrByteLen       = 4
	ipv4SaddrOffset       = 12
	ipv4DaddrOffset       = 16
	bitsPerByte           = 8
	minIPv4MatchExprLen   = 3
	ipv4MaskedCompareIdx  = 2
	ipv4ExplicitNATLength = 2
)

var (
	errIPv4NATBaseChain       = errors.New("IPv4 chain is not the required NAT base chain")
	errIPv4RuleUnverifiable   = errors.New("IPv4 chain contains an unverifiable rule")
	errIPv4RuleUnsupportedNAT = errors.New("IPv4 chain contains an unsupported translation rule")
)

type ipv4NATRule struct {
	match      netip.Prefix
	target     netip.Addr
	kind       expr.NATType
	masquerade bool
}

// IPv4TranslationReadiness verifies one WAN's IPv4 translation rules against
// the live kernel ip mwan_nat table during npt.Module reconciliation.
//
// Native mode reports Ready immediately without opening netlink. NAPT44 mode
// inspects the ip mwan_nat postrouting chain for masquerade and source mappings
// and the prerouting chain for destination mappings, returning Ready=false
// with a diagnostic Reason when any required rule is missing or overridden.
//
// For example, on provider enwan0 using NAPT44 for internal net 10.0.0.0/24:
//
//   - Present masquerade and static SNAT/DNAT rules: returns Ready=true.
//   - Missing masquerade rule: returns Ready=false with a diagnostic reason.
func IPv4TranslationReadiness(
	ctx context.Context,
	wan WAN,
	internal netip.Prefix,
) wanstate.FamilyTranslation {
	var state wanstate.FamilyTranslation
	if wan.TranslationV4 == nil {
		return state
	}

	state.Mode = string(wan.TranslationV4.Mode)
	if wan.TranslationV4.Mode == config.TranslationNative {
		state.Ready = true

		return state
	}

	if wan.TranslationV4.Mode != config.TranslationNAPT44 {
		state.Reason = "IPv4 translation mode is unsupported"

		return state
	}

	if !internal.IsValid() || !internal.Addr().Is4() {
		state.Reason = "internal IPv4 source network is unavailable"

		return state
	}

	if err := ctx.Err(); err != nil {
		state.Reason = "IPv4 translation readback was canceled"

		return state
	}

	conn, err := nftables.New()
	if err != nil {
		state.Reason = "IPv4 translation rules could not be read: " + err.Error()

		return state
	}

	table := &nftables.Table{Name: firewall.NATTableName, Family: nftables.TableFamilyIPv4}
	post, err := readIPv4NATChain(conn, table, chainPostrouting, wan.Iface)
	if err != nil {
		state.Reason = err.Error()

		return state
	}

	if reason := verifyIPv4Postrouting(wan, internal, post); reason != "" {
		state.Reason = reason

		return state
	}

	if reason := verifyIPv4Prerouting(conn, table, wan); reason != "" {
		state.Reason = reason

		return state
	}

	if err := ctx.Err(); err != nil {
		state.Reason = "IPv4 translation readback was canceled"

		return state
	}

	state.Ready = true

	return state
}

func verifyIPv4Postrouting(wan WAN, internal netip.Prefix, post []ipv4NATRule) string {
	masquerade := false

	for _, rule := range post {
		if rule.masquerade && rule.match == internal.Masked() {
			masquerade = true

			break
		}
	}

	if !masquerade {
		return fmt.Sprintf("IPv4 masquerade for %s from %s is absent", wan.Iface, internal.Masked())
	}

	for _, mapping := range wan.TranslationV4.StaticMappings {
		if !ipv4MappingReady(post, mapping.Internal, mapping.External, expr.NATTypeSourceNAT) {
			return fmt.Sprintf(
				"IPv4 source mapping %s to %s on %s is absent or overridden",
				mapping.Internal,
				mapping.External,
				wan.Iface,
			)
		}
	}

	return ""
}

func verifyIPv4Prerouting(conn *nftables.Conn, table *nftables.Table, wan WAN) string {
	if len(wan.TranslationV4.StaticMappings) == 0 {
		return ""
	}

	pre, err := readIPv4NATChain(conn, table, chainPrerouting, wan.Iface)
	if err != nil {
		return err.Error()
	}

	for _, mapping := range wan.TranslationV4.StaticMappings {
		if !ipv4MappingReady(pre, mapping.External, mapping.Internal, expr.NATTypeDestNAT) {
			return fmt.Sprintf(
				"IPv4 destination mapping %s to %s on %s is absent or overridden",
				mapping.External,
				mapping.Internal,
				wan.Iface,
			)
		}
	}

	return ""
}

func ipv4MappingReady(rules []ipv4NATRule, source, target netip.Addr, kind expr.NATType) bool {
	for _, rule := range rules {
		if rule.match.Contains(source) {
			return !rule.masquerade && rule.kind == kind &&
				rule.match.Bits() == ipv4HostPrefixBits &&
				rule.match.Addr() == source &&
				rule.target == target
		}
	}

	return false
}

func readIPv4NATChain(
	conn *nftables.Conn,
	table *nftables.Table,
	direction ruleChain,
	iface string,
) ([]ipv4NATRule, error) {
	chain, err := conn.ListChain(table, direction.String())
	if err != nil {
		slog.Warn(
			"npt: read IPv4 NAT chain failed",
			"chain",
			direction.String(),
			"iface",
			iface,
			"err",
			err,
		)

		return nil, fmt.Errorf("IPv4 %s chain could not be read: %w", direction, err)
	}

	hook, priority := nftables.ChainHookPostrouting, nftables.ChainPriorityNATSource
	if direction == chainPrerouting {
		hook, priority = nftables.ChainHookPrerouting, nftables.ChainPriorityNATDest
	}

	if chain.Type != nftables.ChainTypeNAT || chain.Hooknum == nil || *chain.Hooknum != *hook ||
		chain.Priority == nil ||
		*chain.Priority != *priority ||
		chain.Policy == nil ||
		*chain.Policy != nftables.ChainPolicyAccept {
		return nil, fmt.Errorf("%s: %w", direction, errIPv4NATBaseChain)
	}

	rules, err := conn.GetRules(table, chain)
	if err != nil {
		slog.Warn(
			"npt: read IPv4 NAT rules failed",
			"chain",
			direction.String(),
			"iface",
			iface,
			"err",
			err,
		)

		return nil, fmt.Errorf("IPv4 %s rules could not be read: %w", direction, err)
	}

	var decoded []ipv4NATRule

	for _, rule := range rules {
		expressions := make([]expr.Any, 0, len(rule.Exprs))
		for _, expression := range rule.Exprs {
			if _, counter := expression.(*expr.Counter); !counter {
				expressions = append(expressions, expression)
			}
		}

		if len(expressions) == 0 {
			continue
		}

		matchedDirection, matchedIface, matched := decodeInterfaceMatch(
			ifaceNameByIndex,
			expressions,
		)
		if matched && matchedDirection == direction && matchedIface != iface {
			continue
		}

		if direction == chainPrerouting && ipv4MarkOnlyRule(expressions) {
			continue
		}

		if !matched || matchedDirection != direction {
			return nil, fmt.Errorf("%s on %s: %w", direction, iface, errIPv4RuleUnverifiable)
		}

		entry, ok := decodeIPv4NATRule(expressions[ifaceMatchExprLen:], direction)
		if !ok {
			return nil, fmt.Errorf("%s on %s: %w", direction, iface, errIPv4RuleUnsupportedNAT)
		}

		decoded = append(decoded, entry)
	}

	return decoded, nil
}

// The Configs prerouting pin changes only the packet mark, which cannot bypass
// an unconditional address mapping.
func ipv4MarkOnlyRule(expressions []expr.Any) bool {
	for _, expression := range expressions {
		switch value := expression.(type) {
		case *expr.Meta:
			if value.SourceRegister && value.Key != expr.MetaKeyMARK {
				return false
			}
		case *expr.Payload:
			if value.OperationType != expr.PayloadLoad {
				return false
			}
		case *expr.Ct:
			if value.SourceRegister {
				return false
			}
		case *expr.Cmp, *expr.Bitwise, *expr.Immediate:
		default:
			return false
		}
	}

	return true
}

func decodeIPv4AddressMatch(expressions []expr.Any, direction ruleChain) (netip.Prefix, int, bool) {
	if len(expressions) < minIPv4MatchExprLen {
		return netip.Prefix{}, 0, false
	}

	payload, isPayload := expressions[0].(*expr.Payload)
	offset := uint32(ipv4SaddrOffset)
	if direction == chainPrerouting {
		offset = ipv4DaddrOffset
	}

	if !isPayload || payload.OperationType != expr.PayloadLoad ||
		payload.Base != expr.PayloadBaseNetworkHeader ||
		payload.Offset != offset ||
		payload.Len < 1 ||
		payload.Len > ipv4AddrByteLen {
		return netip.Prefix{}, 0, false
	}

	bits, compareIndex := int(payload.Len)*bitsPerByte, 1
	if bitwise, isBitwise := expressions[1].(*expr.Bitwise); isBitwise {
		if bitwise.SourceRegister != payload.DestRegister ||
			bitwise.DestRegister != payload.DestRegister ||
			bitwise.Len != payload.Len ||
			len(bitwise.Xor) != int(payload.Len) ||
			!allZero(bitwise.Xor) {
			return netip.Prefix{}, 0, false
		}

		ones, width := net.IPMask(bitwise.Mask).Size()
		if width != int(payload.Len)*bitsPerByte {
			return netip.Prefix{}, 0, false
		}

		bits, compareIndex = ones, ipv4MaskedCompareIdx
	}

	if len(expressions) <= compareIndex+1 {
		return netip.Prefix{}, 0, false
	}

	compare, isCmp := expressions[compareIndex].(*expr.Cmp)
	if !isCmp || compare.Op != expr.CmpOpEq || compare.Register != payload.DestRegister ||
		len(compare.Data) != int(payload.Len) {
		return netip.Prefix{}, 0, false
	}

	var address [ipv4AddrByteLen]byte
	copy(address[:], compare.Data)
	prefix := netip.PrefixFrom(netip.AddrFrom4(address), bits)
	if prefix != prefix.Masked() {
		return netip.Prefix{}, 0, false
	}

	return prefix, compareIndex + 1, true
}

func decodeIPv4NATRule(expressions []expr.Any, direction ruleChain) (ipv4NATRule, bool) {
	var result ipv4NATRule
	prefix, consumed, matched := decodeIPv4AddressMatch(expressions, direction)
	if !matched {
		return result, false
	}

	result.match = prefix
	action := expressions[consumed:]
	if len(action) == 1 {
		masquerade, isMasq := action[0].(*expr.Masq)
		if !isMasq || direction != chainPostrouting || masquerade.ToPorts ||
			masquerade.RegProtoMin != 0 ||
			masquerade.RegProtoMax != 0 {
			return result, false
		}

		result.masquerade = true

		return result, true
	}

	if len(action) != ipv4ExplicitNATLength {
		return result, false
	}

	immediate, isImm := action[0].(*expr.Immediate)
	if !isImm || len(immediate.Data) != ipv4AddrByteLen {
		return result, false
	}

	nat, isNAT := action[1].(*expr.NAT)
	if !isNAT || nat.Family != unix.NFPROTO_IPV4 || nat.Prefix || !natHasNoExtraFlags(nat) ||
		nat.RegAddrMin != immediate.Register ||
		(nat.RegAddrMax != 0 && nat.RegAddrMax != immediate.Register) {
		return result, false
	}

	expectedKind := expr.NATTypeSourceNAT
	if direction == chainPrerouting {
		expectedKind = expr.NATTypeDestNAT
	}

	if nat.Type != expectedKind {
		return result, false
	}

	result.kind = nat.Type
	result.target = netip.AddrFrom4([4]byte(immediate.Data))

	return result, true
}
