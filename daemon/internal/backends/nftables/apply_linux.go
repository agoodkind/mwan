//go:build linux

// Package nftables installs and inspects nftables rulesets compiled by
// core/firewall.
package nftables

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/mdlayher/netlink"

	"goodkind.io/mwan/core/firewall"
)

const firewallReceiveBufferBytes = 8 << 20

func openNFTConn() (*nftables.Conn, error) {
	conn, err := nftables.New(
		nftables.WithSockOptions(func(socket *netlink.Conn) error {
			return socket.SetReadBuffer(firewallReceiveBufferBytes)
		}),
	)
	if err != nil {
		slog.Error("open nftables netlink connection failed", "err", err)

		return nil, fmt.Errorf("open nftables netlink connection: %w", err)
	}

	return conn, nil
}

// Apply installs the desired chains and sets in one nftables transaction.
//
// Daemon startup, reload, and firewall CLI commands call Apply after
// Compile or CompileBaseline produces a Ruleset. Apply reads the live kernel
// ruleset via netlink, checks that existing chains and sets match the desired
// types, hooks, priorities, and policies, then commits one atomic netlink
// batch.
//
// Example:
//
//	When an operator adds a management SSH rule for 192.0.2.0/24, Apply
//	installs the updated inet mwan_filter input chain atomically without
//	dropping established TCP sessions.
func Apply(ctx context.Context, desired firewall.Ruleset) error {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "apply firewall canceled before opening netlink", "err", err)

		return fmt.Errorf("apply firewall context: %w", err)
	}

	conn, err := openNFTConn()
	if err != nil {
		return err
	}

	readback, err := readKernel(conn)
	if err != nil {
		return err
	}

	if err := checkExistingDefinitions(readback, desired); err != nil {
		return err
	}

	if err := queueRulesetBatch(ctx, conn, readback, desired); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "apply firewall canceled before commit", "err", err)

		return fmt.Errorf("apply firewall context: %w", err)
	}

	if err := conn.Flush(); err != nil {
		slog.ErrorContext(ctx, "apply firewall rules failed", "err", err)

		return fmt.Errorf("apply firewall rules: %w", err)
	}

	return nil
}

func checkExistingDefinitions(readback kernelRuleset, desired firewall.Ruleset) error {
	for _, chain := range desired.Chains {
		if existing, found := kernelChain(readback, chain); found {
			if err := checkKernelChain(existing, chain); err != nil {
				return err
			}
		}
	}

	for _, set := range desired.Sets {
		if existing, found := kernelSet(readback, set); found {
			if err := checkKernelSet(existing, set); err != nil {
				return err
			}
		}
	}

	return nil
}

func queueRulesetBatch(
	ctx context.Context,
	conn *nftables.Conn,
	readback kernelRuleset,
	desired firewall.Ruleset,
) error {
	tables := make(map[firewall.Table]*nftables.Table)
	ensureTable := func(key firewall.Table) (*nftables.Table, error) {
		if table, ok := tables[key]; ok {
			return table, nil
		}

		family, err := nftTableFamily(key.Family)
		if err != nil {
			return nil, err
		}

		table := conn.AddTable(&nftables.Table{
			Family: family,
			Name:   key.Name,
		})
		tables[key] = table

		return table, nil
	}

	nftChains := make([]*nftables.Chain, len(desired.Chains))
	for index, chain := range desired.Chains {
		table, err := ensureTable(chain.Table)
		if err != nil {
			return err
		}

		spec, err := nftChainSpec(table, chain)
		if err != nil {
			return err
		}

		nftChains[index] = conn.AddChain(spec)
	}

	for _, set := range desired.Sets {
		table, err := ensureTable(set.Table)
		if err != nil {
			return err
		}

		if err := applyNamedSet(conn, table, set, readback); err != nil {
			return err
		}
	}

	if err := queueChainRules(ctx, conn, tables, nftChains, desired.Chains); err != nil {
		return err
	}

	mangle := firewall.Table{Family: familyINet, Name: firewall.MangleTableName}
	_, ownsMangle := tables[mangle]
	deleteObsoletePolicySets(conn, readback, desired.Sets, ownsMangle)

	return nil
}

func queueChainRules(
	ctx context.Context,
	conn *nftables.Conn,
	tables map[firewall.Table]*nftables.Table,
	nftChains []*nftables.Chain,
	chains []firewall.Chain,
) error {
	for index, chain := range chains {
		table := tables[chain.Table]
		nftChain := nftChains[index]
		conn.FlushChain(nftChain)

		for _, rule := range chain.Rules {
			compiled, err := compileRule(rule.Expression)
			if err != nil {
				slog.ErrorContext(ctx, "compile firewall rule failed", "err", err)

				return err
			}

			if err := attachAnonSets(conn, table, &compiled); err != nil {
				return err
			}

			conn.AddRule(&nftables.Rule{
				Table: table,
				Chain: nftChain,
				Exprs: compiled.exprs,
			})
		}
	}

	return nil
}

func applyNamedSet(
	conn *nftables.Conn,
	table *nftables.Table,
	set firewall.Set,
	readback kernelRuleset,
) error {
	keyType, ipv6, err := nftSetKeyType(set.KeyType)
	if err != nil {
		return err
	}

	elements, err := intervalElements(set.Elements, ipv6)
	if err != nil {
		return err
	}

	if existing, found := kernelSet(readback, set); found {
		conn.FlushSet(existing)
		if len(elements) == 0 {
			return nil
		}

		if err := conn.SetAddElements(existing, elements); err != nil {
			slog.Error("add elements to nftables set failed", "set", set.Name, "err", err)

			return fmt.Errorf("add elements to set %s: %w", set.Name, err)
		}

		return nil
	}

	spec := &nftables.Set{
		Table:     table,
		Name:      set.Name,
		KeyType:   keyType,
		Interval:  true,
		AutoMerge: true,
	}
	if err := conn.AddSet(spec, elements); err != nil {
		slog.Error("add nftables set failed", "set", set.Name, "err", err)

		return fmt.Errorf("add set %s: %w", set.Name, err)
	}

	return nil
}

func attachAnonSets(
	conn *nftables.Conn,
	table *nftables.Table,
	compiled *compiledRule,
) error {
	if len(compiled.anonSets) == 0 {
		return nil
	}

	added := make(map[string]*nftables.Set, len(compiled.anonSets))
	for placeholder, spec := range compiled.anonSets {
		elements := make([]nftables.SetElement, 0, len(spec.elements))
		for _, key := range spec.elements {
			elements = append(elements, nftables.SetElement{Key: key})
		}

		set := &nftables.Set{
			Table:     table,
			Anonymous: true,
			Constant:  true,
			KeyType:   spec.keyType,
		}

		if err := conn.AddSet(set, elements); err != nil {
			slog.Error("add anonymous nftables set failed", "set", placeholder, "err", err)

			return fmt.Errorf("add anonymous set %s: %w", placeholder, err)
		}

		added[placeholder] = set
	}

	for _, item := range compiled.exprs {
		lookup, ok := item.(*expr.Lookup)
		if !ok {
			continue
		}

		set, isAnon := added[lookup.SetName]
		if !isAnon {
			continue
		}

		lookup.SetID = set.ID
		lookup.SetName = set.Name
	}

	return nil
}

func deleteObsoletePolicySets(
	conn *nftables.Conn,
	readback kernelRuleset,
	desired []firewall.Set,
	ownsMangle bool,
) {
	if !ownsMangle {
		return
	}

	table := firewall.Table{Family: familyINet, Name: firewall.MangleTableName}

	names := make(map[string]bool, len(desired))
	for _, set := range desired {
		names[set.Name] = true
	}

	for _, set := range readback.sets {
		if set.Table != nil && tableFamilyName(set.Table.Family) == table.Family &&
			set.Table.Name == table.Name &&
			strings.HasPrefix(set.Name, firewall.PolicySetPrefix) &&
			!names[set.Name] {
			conn.DelSet(set)
		}
	}
}
