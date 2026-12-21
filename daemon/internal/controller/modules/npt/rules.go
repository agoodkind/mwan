package npt

import (
	"fmt"
	"net/netip"
	"strings"

	"goodkind.io/mwan/daemon/internal/config"
)

// natOp is the NAT primitive one desired rule applies. It stays independent of
// nftables encoding so the builder is unit-testable against the shell's exact
// rule set; the applier translates each op into google/nftables expressions.
type natOp int

const (
	// opGuard matches conntrack status dnat and returns, applying no address
	// translation. It protects a hairpinned DNAT flow from being re-SNATed.
	opGuard natOp = iota
	// opSNAT rewrites the source address to a single /128 (ToAddr).
	opSNAT
	// opDNAT rewrites the destination address to a single /128 (ToAddr).
	opDNAT
	// opSNATPrefix NETMAP-translates the matched source prefix onto ToPfx.
	opSNATPrefix
	// opDNATPrefix NETMAP-translates the matched destination prefix onto ToPfx.
	opDNATPrefix
	opMasquerade
)

func (o natOp) String() string {
	switch o {
	case opGuard:
		return "guard"
	case opSNAT:
		return "snat"
	case opDNAT:
		return "dnat"
	case opSNATPrefix:
		return "snat-prefix"
	case opDNATPrefix:
		return "dnat-prefix"
	case opMasquerade:
		return "masquerade"
	}

	return fmt.Sprintf("op(%d)", int(o))
}

// ruleChain names the ip6 nat base chain a rule belongs to. Postrouting rules
// match ip6 saddr and key on oif; prerouting rules match ip6 daddr and key on
// iif.
type ruleChain int

const (
	chainPostrouting ruleChain = iota
	chainPrerouting
)

func (c ruleChain) String() string {
	if c == chainPrerouting {
		return "prerouting"
	}

	return "postrouting"
}

// natRule is one desired ip6 nat rule in typed form, independent of the
// nftables wire encoding. Match is the ip6 saddr prefix (postrouting) or ip6
// daddr prefix (prerouting); a single-address match is a /128. ToAddr carries
// the target for opSNAT/opDNAT; ToPfx carries the target for the NETMAP ops.
type natRule struct {
	Chain  ruleChain
	Iface  string
	Match  netip.Prefix
	Op     natOp
	ToAddr netip.Addr
	ToPfx  netip.Prefix
}

func (r natRule) String() string {
	switch r.Op {
	case opGuard:
		return fmt.Sprintf("%s %s match=%s guard(ct dnat return)", r.Chain, r.Iface, r.Match)
	case opSNAT, opDNAT:
		return fmt.Sprintf("%s %s match=%s %s to %s", r.Chain, r.Iface, r.Match, r.Op, r.ToAddr)
	case opSNATPrefix, opDNATPrefix:
		return fmt.Sprintf("%s %s match=%s %s to %s", r.Chain, r.Iface, r.Match, r.Op, r.ToPfx)
	case opMasquerade:
		return fmt.Sprintf("%s %s match=%s masquerade", r.Chain, r.Iface, r.Match)
	}

	return fmt.Sprintf("%s %s match=%s %s", r.Chain, r.Iface, r.Match, r.Op)
}

type wanRuleInput struct {
	Iface    string
	Mappings []resolvedAddressMapping
}

func buildWANRules(input wanRuleInput) []natRule {
	var rules []natRule
	outbound := make(map[netip.Addr]bool, len(input.Mappings))

	for _, mapping := range input.Mappings {
		internal := netip.PrefixFrom(mapping.Internal, mapping.Internal.BitLen())
		if mapping.Direction != config.AddressMappingOutbound {
			rules = append(
				rules,
				natRule{
					Chain:  chainPrerouting,
					Iface:  input.Iface,
					Match:  netip.PrefixFrom(mapping.External, mapping.External.BitLen()),
					Op:     opDNAT,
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
			natRule{
				Chain:  chainPostrouting,
				Iface:  input.Iface,
				Match:  internal,
				Op:     opGuard,
				ToAddr: netip.Addr{},
				ToPfx:  netip.Prefix{},
			},
			natRule{
				Chain:  chainPostrouting,
				Iface:  input.Iface,
				Match:  internal,
				Op:     opSNAT,
				ToAddr: mapping.External,
				ToPfx:  netip.Prefix{},
			},
		)
	}

	return rules
}

// desiredRules is the full contents of the two ip6 nat chains for one
// reconcile: the union of every successful WAN's rules, in WAN order. The
// applier replaces each chain's whole contents with these in one atomic
// transaction.
type desiredRules struct {
	Postrouting []natRule
	Prerouting  []natRule
}

// renderIntended renders one reconcile's desired rule set as text, one
// chain heading per chain with the rules in program order, for the
// management surface's intended-ruleset leaf.
func renderIntended(desired desiredRules) string {
	var rendered strings.Builder
	rendered.WriteString("chain prerouting:\n")

	for _, rule := range desired.Prerouting {
		rendered.WriteString("  " + formatRule(rule) + "\n")
	}

	rendered.WriteString("chain postrouting:\n")

	for _, rule := range desired.Postrouting {
		rendered.WriteString("  " + formatRule(rule) + "\n")
	}

	return rendered.String()
}

// add appends one WAN's rules into the per-chain desired contents, preserving
// per-WAN order (guard first within each WAN's postrouting rules).
func (d *desiredRules) add(rules []natRule) {
	for _, rule := range rules {
		if rule.Chain == chainPrerouting {
			d.Prerouting = append(d.Prerouting, rule)

			continue
		}

		d.Postrouting = append(d.Postrouting, rule)
	}
}
