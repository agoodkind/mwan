//go:build linux

// Package firewall compiles and installs the gateway's nftables rules.
package firewall

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// Apply installs the desired chains and sets in one nftables transaction.
//
// Daemon startup, reload, and firewall CLI commands call Apply after
// Compile or CompileBaseline produces a Ruleset. Apply reads the live kernel
// ruleset, checks that existing chains and sets match the desired types,
// hooks, priorities, and policies, then executes one atomic nft -f script.
//
// Example:
//
//	When an operator adds a management SSH rule for 192.0.2.0/24, Apply
//	installs the updated inet filter input chain atomically without
//	dropping established TCP sessions.
func Apply(ctx context.Context, desired Ruleset) error {
	readback, err := readKernel(ctx)
	if err != nil {
		return err
	}

	for _, chain := range desired.Chains {
		if item, found := kernelChain(readback.Items, chain); found {
			if err := checkDefinitions(
				kernelRuleset{Items: []kernelItem{item}},
				Ruleset{Chains: []Chain{chain}, Sets: nil},
			); err != nil {
				return err
			}
		}
	}

	for _, set := range desired.Sets {
		if item, found := kernelSet(readback.Items, set); found {
			if err := checkDefinitions(
				kernelRuleset{Items: []kernelItem{item}},
				Ruleset{Chains: nil, Sets: []Set{set}},
			); err != nil {
				return err
			}
		}
	}

	var script strings.Builder
	tables := make(map[Table]bool)

	for _, chain := range desired.Chains {
		if !tables[chain.Table] {
			fmt.Fprintf(&script, "add table %s %s\n", chain.Table.Family, chain.Table.Name)
			tables[chain.Table] = true
		}

		fmt.Fprintf(
			&script,
			"add chain %s %s %s { type %s hook %s priority %s; policy %s; }\n",
			chain.Table.Family,
			chain.Table.Name,
			chain.Name,
			chain.Type,
			chain.Hook,
			chain.Priority,
			chain.Policy,
		)
	}

	for _, set := range desired.Sets {
		if !tables[set.Table] {
			fmt.Fprintf(&script, "add table %s %s\n", set.Table.Family, set.Table.Name)
			tables[set.Table] = true
		}

		writeSet(&script, set, readback.Items)
	}

	for _, chain := range desired.Chains {
		fmt.Fprintf(
			&script,
			"flush chain %s %s %s\n",
			chain.Table.Family,
			chain.Table.Name,
			chain.Name,
		)

		for _, rule := range chain.Rules {
			fmt.Fprintf(
				&script,
				"add rule %s %s %s %s\n",
				chain.Table.Family,
				chain.Table.Name,
				chain.Name,
				rule.Expression,
			)
		}
	}

	deleteObsoletePolicySets(&script, readback.Items, desired.Sets, tables[mangleTable()])

	if _, err := runNFT(ctx, []byte(script.String()), "-f", "-"); err != nil {
		slog.ErrorContext(ctx, "apply firewall rules failed", "err", err)

		return fmt.Errorf("apply firewall rules: %w", err)
	}

	return nil
}

func writeSet(script *strings.Builder, set Set, existing []kernelItem) {
	fmt.Fprintf(
		script,
		"add set %s %s %s { type %s; flags interval; auto-merge; }\n",
		set.Table.Family,
		set.Table.Name,
		set.Name,
		set.KeyType,
	)
	if _, found := kernelSet(existing, set); found {
		fmt.Fprintf(script, "flush set %s %s %s\n", set.Table.Family, set.Table.Name, set.Name)
	}

	if len(set.Elements) == 0 {
		return
	}

	values := make([]string, 0, len(set.Elements))
	for _, prefix := range set.Elements {
		values = append(values, prefix.String())
	}

	fmt.Fprintf(
		script,
		"add element %s %s %s { %s }\n",
		set.Table.Family,
		set.Table.Name,
		set.Name,
		strings.Join(values, ", "),
	)
}

func deleteObsoletePolicySets(
	script *strings.Builder,
	existing []kernelItem,
	desired []Set,
	ownsMangle bool,
) {
	if !ownsMangle {
		return
	}

	table := mangleTable()
	names := make(map[string]bool, len(desired))

	for _, set := range desired {
		names[set.Name] = true
	}

	for _, item := range existing {
		set := item.Set
		if set != nil && set.Family == table.Family && set.Table == table.Name &&
			strings.HasPrefix(set.Name, policySetPrefix) && !names[set.Name] {
			fmt.Fprintf(script, "delete set %s %s %s\n", table.Family, table.Name, set.Name)
		}
	}
}
