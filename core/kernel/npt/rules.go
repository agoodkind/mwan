package npt

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"goodkind.io/mwan/core/config"
)

// NATOp is the NAT primitive one desired rule applies. It stays independent of
// nftables encoding so the builder is unit-testable against the shell's exact
// rule set; the applier translates each op into google/nftables expressions.
type NATOp int

const (
	// OpGuard matches conntrack status dnat and returns, applying no address
	// translation. It protects a hairpinned DNAT flow from being re-SNATed.
	OpGuard NATOp = iota
	// OpSNAT rewrites the source address to a single /128 (ToAddr).
	OpSNAT
	// OpDNAT rewrites the destination address to a single /128 (ToAddr).
	OpDNAT
	// OpSNATPrefix NETMAP-translates the matched source prefix onto ToPfx.
	OpSNATPrefix
	// OpDNATPrefix NETMAP-translates the matched destination prefix onto ToPfx.
	OpDNATPrefix
	// OpMasquerade dynamically selects the outgoing interface address.
	OpMasquerade
)

// String formats one NATOp for diagnostics and logs.
//
// Callstack: npt > rules > [NATOp.String]
//
// Called by:
//
//	NATRule.String (rules.go)
//
// What it does:
//  1. Maps each NATOp enum value to a human-readable verb.
//
// Example:
//
//	OpSNAT.String() -> "snat"
func (o NATOp) String() string {
	switch o {
	case OpGuard:
		return "guard"
	case OpSNAT:
		return "snat"
	case OpDNAT:
		return "dnat"
	case OpSNATPrefix:
		return "snat-prefix"
	case OpDNATPrefix:
		return "dnat-prefix"
	case OpMasquerade:
		return "masquerade"
	}

	return fmt.Sprintf("op(%d)", int(o))
}

// RuleChain selects the ip6 nat base chain a rule belongs to. Postrouting rules
// match ip6 saddr and key on oif; prerouting rules match ip6 daddr and key on
// iif.
type RuleChain int

const (
	// ChainPostrouting matches outbound traffic in the ip6 nat postrouting hook.
	ChainPostrouting RuleChain = iota
	// ChainPrerouting matches inbound traffic in the ip6 nat prerouting hook.
	ChainPrerouting
)

// String formats one RuleChain as "prerouting" or "postrouting".
//
// Callstack: npt > rules > [RuleChain.String]
//
// Called by:
//
//	NATRule.String (rules.go)
//
// What it does:
//  1. Maps ChainPrerouting to "prerouting" and ChainPostrouting to
//     "postrouting".
//
// Example:
//
//	ChainPrerouting.String() -> "prerouting"
func (c RuleChain) String() string {
	if c == ChainPrerouting {
		return "prerouting"
	}

	return "postrouting"
}

// NATRule is one desired ip6 nat rule in typed form, independent of the
// nftables wire encoding. Match is the ip6 saddr prefix (postrouting) or ip6
// daddr prefix (prerouting); a single-address match is a /128. ToAddr carries
// the target for OpSNAT/OpDNAT; ToPfx carries the target for the NETMAP ops.
type NATRule struct {
	Chain  RuleChain
	Iface  string
	Match  netip.Prefix
	Op     NATOp
	ToAddr netip.Addr
	ToPfx  netip.Prefix
}

// String formats one NATRule as a readable summary for diagnostics.
//
// Callstack: npt > rules > [NATRule.String]
//
// Called by:
//
//	nftables.NPTApplier.ApplyNAT (in nftables)
//
// What it does:
//  1. Renders chain, interface, match prefix, and NAT target.
//
// Example:
//
//	NATRule{Chain: ChainPostrouting, Iface: "enwan0", Op: OpMasquerade} ->
//	"postrouting enwan0 match=::/0 masquerade"
func (r NATRule) String() string {
	switch r.Op {
	case OpGuard:
		return fmt.Sprintf("%s %s match=%s guard(ct dnat return)", r.Chain, r.Iface, r.Match)
	case OpSNAT, OpDNAT:
		return fmt.Sprintf("%s %s match=%s %s to %s", r.Chain, r.Iface, r.Match, r.Op, r.ToAddr)
	case OpSNATPrefix, OpDNATPrefix:
		return fmt.Sprintf("%s %s match=%s %s to %s", r.Chain, r.Iface, r.Match, r.Op, r.ToPfx)
	case OpMasquerade:
		return fmt.Sprintf("%s %s match=%s masquerade", r.Chain, r.Iface, r.Match)
	}

	return fmt.Sprintf("%s %s match=%s %s", r.Chain, r.Iface, r.Match, r.Op)
}

type wanRuleInput struct {
	Iface    string
	Mappings []resolvedAddressMapping
}

func buildWANRules(input wanRuleInput) []NATRule {
	var rules []NATRule
	outbound := make(map[netip.Addr]bool, len(input.Mappings))

	for _, mapping := range input.Mappings {
		internal := netip.PrefixFrom(mapping.Internal, mapping.Internal.BitLen())
		if mapping.Direction != config.AddressMappingOutbound {
			rules = append(
				rules,
				NATRule{
					Chain:  ChainPrerouting,
					Iface:  input.Iface,
					Match:  netip.PrefixFrom(mapping.External, mapping.External.BitLen()),
					Op:     OpDNAT,
					ToAddr: mapping.Internal,
					ToPfx:  netip.Prefix{},
				},
			)
		}

		if mapping.Direction == config.AddressMappingInbound || outbound[mapping.Internal] {
			continue
		}

		outbound[mapping.Internal] = true
		rules = append(
			rules,
			NATRule{
				Chain:  ChainPostrouting,
				Iface:  input.Iface,
				Match:  internal,
				Op:     OpGuard,
				ToAddr: netip.Addr{},
				ToPfx:  netip.Prefix{},
			},
			NATRule{
				Chain:  ChainPostrouting,
				Iface:  input.Iface,
				Match:  internal,
				Op:     OpSNAT,
				ToAddr: mapping.External,
				ToPfx:  netip.Prefix{},
			},
		)
	}

	return rules
}

// DesiredRules is the full contents of the two ip6 nat chains for one
// reconcile: the union of every successful WAN's rules, in WAN order. The
// applier replaces each chain's whole contents with these in one atomic
// transaction.
type DesiredRules struct {
	Postrouting []NATRule
	Prerouting  []NATRule
}

// RenderedTable contains readable rules from the NPT base chains.
type RenderedTable struct {
	Prerouting         []string
	Postrouting        []string
	UnrecognizedIfaces []string
}

// HasInterface reports whether either rendered chain contains an exact
// interface match for iface.
//
// Callstack: npt > translation > [rules]
//
// Called by:
//
//	RenderedTable.interfaceAbsent (rules.go)
//
// What it does:
//  1. Searches Prerouting for quoted iif matches and Postrouting for
//     quoted oif matches so prefix substrings do not match.
//
// Example:
//
//	Prerouting: [`iif "enwan0" ip6 daddr ...`] -> HasInterface("enwan0") == true
func (table RenderedTable) HasInterface(iface string) bool {
	inputToken := fmt.Sprintf(`iif %q`, iface)
	outputToken := fmt.Sprintf(`oif %q`, iface)

	for _, line := range table.Prerouting {
		if strings.Contains(line, inputToken) {
			return true
		}
	}

	for _, line := range table.Postrouting {
		if strings.Contains(line, outputToken) {
			return true
		}
	}

	return false
}

func (table RenderedTable) interfaceAbsent(iface string) bool {
	if table.HasInterface(iface) {
		return false
	}

	for _, unrecognized := range table.UnrecognizedIfaces {
		if unrecognized == "" || unrecognized == iface {
			return false
		}
	}

	return true
}

func (table RenderedTable) matchesMappingRules(iface string, desired DesiredRules) bool {
	if slices.Contains(
		table.UnrecognizedIfaces,
		iface,
	) || slices.Contains(table.UnrecognizedIfaces, "") {
		return false
	}

	return matchingInterfaceRules(table.Prerouting, desired.Prerouting, iface, "iif") &&
		matchingInterfaceRules(table.Postrouting, desired.Postrouting, iface, "oif")
}

func matchingInterfaceRules(live []string, desired []NATRule, iface, selector string) bool {
	token := fmt.Sprintf(`%s %q`, selector, iface)
	var actual, expected []string

	for _, rule := range live {
		if strings.HasPrefix(rule, token+" ") {
			actual = append(actual, rule)
		}
	}

	for _, rule := range desired {
		if rule.Iface == iface {
			expected = append(expected, FormatRule(rule))
		}
	}

	return slices.Equal(actual, expected)
}

const ipv6HostPrefixBits = 128

// FormatRule renders one NATRule in canonical nftables-like form.
//
// Callstack: npt > rules > [FormatRule]
//
// Called by:
//
//	renderIntended (rules.go)
//	matchingInterfaceRules (rules.go)
//	nftables.RenderNPTTable (in nftables)
//
// What it does:
//  1. Formats interface selector, address match, and NAT action into
//     one canonical line matching nftables readback output.
//
// Example:
//
//	NATRule{Chain: ChainPostrouting, Iface: "enwan0", Op: OpMasquerade} ->
//	`oif "enwan0" ip6 saddr ::/0 masquerade`
func FormatRule(rule NATRule) string {
	ifaceKeyword := "oif"
	addressKeyword := "saddr"
	if rule.Chain == ChainPrerouting {
		ifaceKeyword = "iif"
		addressKeyword = "daddr"
	}

	match := rule.Match.String()
	if rule.Match.Bits() == ipv6HostPrefixBits {
		match = rule.Match.Addr().String()
	}

	action := "ct status dnat return"
	switch rule.Op {
	case OpSNAT:
		action = "snat to " + rule.ToAddr.String()
	case OpDNAT:
		action = "dnat to " + rule.ToAddr.String()
	case OpSNATPrefix:
		action = "snat prefix to " + rule.ToPfx.String()
	case OpDNATPrefix:
		action = "dnat prefix to " + rule.ToPfx.String()
	case OpMasquerade:
		action = "masquerade"
	case OpGuard:
	}

	return fmt.Sprintf(
		`%s %q ip6 %s %s %s`,
		ifaceKeyword,
		rule.Iface,
		addressKeyword,
		match,
		action,
	)
}

// renderIntended renders one reconcile's desired rule set as text, one
// chain heading per chain with the rules in program order, for the
// management surface's intended-ruleset leaf.
func renderIntended(desired DesiredRules) string {
	var rendered strings.Builder
	rendered.WriteString("chain prerouting:\n")

	for _, rule := range desired.Prerouting {
		rendered.WriteString("  " + FormatRule(rule) + "\n")
	}

	rendered.WriteString("chain postrouting:\n")

	for _, rule := range desired.Postrouting {
		rendered.WriteString("  " + FormatRule(rule) + "\n")
	}

	return rendered.String()
}

// add appends one WAN's rules into the per-chain desired contents, preserving
// per-WAN order (guard first within each WAN's postrouting rules).
func (d *DesiredRules) add(rules []NATRule) {
	for _, rule := range rules {
		if rule.Chain == ChainPrerouting {
			d.Prerouting = append(d.Prerouting, rule)

			continue
		}

		d.Postrouting = append(d.Postrouting, rule)
	}
}
