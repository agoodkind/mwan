package networkjson

// Management readers use these keys to identify compiled nftables entries
// while preserving each chain's rule order. An OVS host plan uses the
// host baseline from the same compiler as the daemon.

import (
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/firewall"
)

var (
	errFirewallChainDup = errors.New("firewall chain is compiled twice")
	errFirewallRuleDup  = errors.New("firewall rule is compiled twice")
	errFirewallSetDup   = errors.New("firewall set is compiled twice")
)

// FirewallChainKey identifies a chain by family, table, and chain name.
type FirewallChainKey struct {
	Family string
	Table  string
	Chain  string
}

// String joins the encoded family, table, and chain with "|".
//
// Management readers and plan diffing use String to build stable map keys
// that distinguish nftables chains across families and tables.
//
// Example:
//
//	Chain input in table filter of family inet formats as
//	"inet|mwan_filter|input" for comparison across compiled firewall plans.
func (k FirewallChainKey) String() string {
	return encodeKey(k.Family, k.Table, k.Chain)
}

// FirewallRuleKey identifies a rule by family, table, chain, purpose, and
// scope.
type FirewallRuleKey struct {
	Family  string
	Table   string
	Chain   string
	Purpose firewall.RulePurpose
	Scope   string
}

// String joins the encoded family, table, chain, purpose, and scope
// with "|".
//
// Management readers and plan diffing use String to key compiled nftables
// rules uniquely inside each chain.
//
// Example:
//
//	Rule loopback in chain input of inet mwan_filter formats as
//	"inet|mwan_filter|input|loopback|all".
func (k FirewallRuleKey) String() string {
	return encodeKey(k.Family, k.Table, k.Chain, string(k.Purpose), k.Scope)
}

// FirewallSetKey identifies a set by family, table, and set name.
type FirewallSetKey struct {
	Family string
	Table  string
	Set    string
}

// String joins the encoded family, table, and set with "|".
//
// Management readers and plan diffing use String to key compiled nftables
// destination sets across families and tables.
//
// Example:
//
//	Set pinned_v4 in table mangle of family inet formats as
//	"inet|mwan_mangle|pinned_v4".
func (k FirewallSetKey) String() string {
	return encodeKey(k.Family, k.Table, k.Set)
}

// FirewallChain includes a compiled chain and its rule keys in compiler order.
type FirewallChain struct {
	firewall.Chain

	RuleOrder []FirewallRuleKey
}

// FirewallPlan indexes compiled chains, rules, and sets by their keys.
type FirewallPlan struct {
	Chains map[FirewallChainKey]FirewallChain
	Rules  map[FirewallRuleKey]firewall.Rule
	Sets   map[FirewallSetKey]firewall.Set
}

// FirewallPlan compiles and indexes nftables chains, rules, and sets.
//
// FirewallPlan returns empty maps when firewall ownership is disabled and
// returns an error when the compiler emits duplicate chain, rule, or set
// keys.
//
// Example:
//
//	Management inspection calls FirewallPlan to verify that the compiled
//	inet mwan_filter input chain contains each expected SSH rule in order.
func (c *Config) FirewallPlan() (FirewallPlan, error) {
	plan := FirewallPlan{
		Chains: make(map[FirewallChainKey]FirewallChain),
		Rules:  make(map[FirewallRuleKey]firewall.Rule),
		Sets:   make(map[FirewallSetKey]firewall.Set),
	}
	compiled, err := c.Firewall.Ruleset()
	if err != nil {
		slog.Error("networkjson: firewall compile failed", "err", err)

		return FirewallPlan{}, fmt.Errorf("steering-group/firewall: %w", err)
	}

	for _, chain := range compiled.Chains {
		chainKey := FirewallChainKey{
			Family: chain.Table.Family,
			Table:  chain.Table.Name,
			Chain:  chain.Name,
		}
		if _, duplicated := plan.Chains[chainKey]; duplicated {
			return FirewallPlan{}, fmt.Errorf("%w: %s", errFirewallChainDup, chainKey)
		}

		order := make([]FirewallRuleKey, 0, len(chain.Rules))
		for _, rule := range chain.Rules {
			ruleKey := FirewallRuleKey{
				Family:  chainKey.Family,
				Table:   chainKey.Table,
				Chain:   chainKey.Chain,
				Purpose: rule.Purpose,
				Scope:   rule.Scope,
			}
			if _, duplicated := plan.Rules[ruleKey]; duplicated {
				return FirewallPlan{}, fmt.Errorf("%w: %s", errFirewallRuleDup, ruleKey)
			}

			plan.Rules[ruleKey] = rule
			order = append(order, ruleKey)
		}

		plan.Chains[chainKey] = FirewallChain{Chain: chain, RuleOrder: order}
	}

	for _, set := range compiled.Sets {
		setKey := FirewallSetKey{Family: set.Table.Family, Table: set.Table.Name, Set: set.Name}
		if _, duplicated := plan.Sets[setKey]; duplicated {
			return FirewallPlan{}, fmt.Errorf("%w: %s", errFirewallSetDup, setKey)
		}

		plan.Sets[setKey] = set
	}

	return plan, nil
}
