//go:build linux

package nftables

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/google/nftables"

	"goodkind.io/mwan/core/firewall"
)

const (
	filterName = "filter"

	priorityValueFilter int32 = 0
	priorityValueDstNAT int32 = -100
	priorityValueSrcNAT int32 = 100
	priorityValueMangle int32 = -150
)

type nftFamilyName string

const (
	familyNameINet nftFamilyName = familyINet
	familyNameIPv4 nftFamilyName = familyIPv4Table
	familyNameIPv6 nftFamilyName = familyIPv6Table
)

type nftSetKeyName string

const (
	setKeyIPv4Addr nftSetKeyName = "ipv4_addr"
	setKeyIPv6Addr nftSetKeyName = "ipv6_addr"
)

type nftChainTypeName string

const (
	chainTypeFilter nftChainTypeName = filterName
	chainTypeNAT    nftChainTypeName = "nat"
)

type nftHookName string

const (
	chainHookInput       nftHookName = hookInput
	chainHookForward     nftHookName = hookForward
	chainHookOutput      nftHookName = hookOutput
	chainHookPrerouting  nftHookName = hookPrerouting
	chainHookPostrouting nftHookName = hookPostrouting
)

type nftPolicyName string

const (
	chainPolicyAccept nftPolicyName = policyAccept
	chainPolicyDrop   nftPolicyName = policyDrop
)

var (
	errMissingChain       = errors.New("missing chain")
	errIncompatibleChain  = errors.New("incompatible chain")
	errMissingSet         = errors.New("missing set")
	errIncompatibleSet    = errors.New("incompatible set")
	errChainRuleCount     = errors.New("chain rule count mismatch")
	errChainRuleDiffers   = errors.New("chain rule differs")
	errUnsupportedFamily  = errors.New("unsupported nftables table family")
	errUnsupportedChain   = errors.New("unsupported nftables chain definition")
	errUnsupportedSetType = errors.New("unsupported nftables set key type")
)

type kernelRuleset struct {
	tables []*nftables.Table
	chains []*nftables.Chain
	sets   []*nftables.Set
}

func readKernel(conn *nftables.Conn) (kernelRuleset, error) {
	tables, err := conn.ListTables()
	if err != nil {
		slog.Error("list nftables tables failed", "err", err)

		return kernelRuleset{}, fmt.Errorf("list nftables tables: %w", err)
	}

	chains, err := conn.ListChains()
	if err != nil {
		slog.Error("list nftables chains failed", "err", err)

		return kernelRuleset{}, fmt.Errorf("list nftables chains: %w", err)
	}

	var sets []*nftables.Set

	for _, table := range tables {
		tableSets, err := conn.GetSets(table)
		if err != nil {
			slog.Error(
				"list nftables sets failed",
				"family",
				tableFamilyName(table.Family),
				"table",
				table.Name,
				"err",
				err,
			)

			return kernelRuleset{}, fmt.Errorf(
				"list nftables sets for %s %s: %w",
				tableFamilyName(table.Family),
				table.Name,
				err,
			)
		}

		sets = append(sets, tableSets...)
	}

	return kernelRuleset{
		tables: tables,
		chains: chains,
		sets:   sets,
	}, nil
}

func kernelChain(readback kernelRuleset, wanted firewall.Chain) (*nftables.Chain, bool) {
	for _, chain := range readback.chains {
		if chain.Table != nil &&
			tableFamilyName(chain.Table.Family) == wanted.Table.Family &&
			chain.Table.Name == wanted.Table.Name &&
			chain.Name == wanted.Name {
			return chain, true
		}
	}

	return nil, false
}

func kernelSet(readback kernelRuleset, wanted firewall.Set) (*nftables.Set, bool) {
	for _, set := range readback.sets {
		if set.Table != nil &&
			tableFamilyName(set.Table.Family) == wanted.Table.Family &&
			set.Table.Name == wanted.Table.Name &&
			set.Name == wanted.Name {
			return set, true
		}
	}

	return nil, false
}

func tableFamilyName(family nftables.TableFamily) string {
	switch family {
	case nftables.TableFamilyINet:
		return familyINet
	case nftables.TableFamilyIPv4:
		return familyIPv4Table
	case nftables.TableFamilyIPv6:
		return familyIPv6Table
	case nftables.TableFamilyUnspecified,
		nftables.TableFamilyARP,
		nftables.TableFamilyNetdev,
		nftables.TableFamilyBridge:
		return strconv.Itoa(int(family))
	default:
		return strconv.Itoa(int(family))
	}
}

func nftTableFamily(name string) (nftables.TableFamily, error) {
	switch nftFamilyName(name) {
	case familyNameINet:
		return nftables.TableFamilyINet, nil
	case familyNameIPv4:
		return nftables.TableFamilyIPv4, nil
	case familyNameIPv6:
		return nftables.TableFamilyIPv6, nil
	default:
		slog.Warn("unsupported nftables table family", "family", name)

		return nftables.TableFamilyUnspecified, fmt.Errorf("%w: %q", errUnsupportedFamily, name)
	}
}

func nftSetKeyType(name string) (nftables.SetDatatype, bool, error) {
	switch nftSetKeyName(name) {
	case setKeyIPv4Addr:
		return nftables.TypeIPAddr, false, nil
	case setKeyIPv6Addr:
		return nftables.TypeIP6Addr, true, nil
	default:
		slog.Warn("unsupported nftables set key type", "key_type", name)

		return nftables.SetDatatype{}, false, fmt.Errorf("%w: %q", errUnsupportedSetType, name)
	}
}

func nftChainSpec(table *nftables.Table, chain firewall.Chain) (*nftables.Chain, error) {
	var chainType nftables.ChainType
	switch nftChainTypeName(chain.Type) {
	case chainTypeFilter:
		chainType = nftables.ChainTypeFilter
	case chainTypeNAT:
		chainType = nftables.ChainTypeNAT
	default:
		slog.Warn("unsupported nftables chain type", "type", chain.Type)

		return nil, fmt.Errorf("%w: type %q", errUnsupportedChain, chain.Type)
	}

	hook, err := nftChainHook(chain.Hook)
	if err != nil {
		return nil, err
	}

	priorityValue, err := kernelPriority(chain.Priority)
	if err != nil {
		return nil, err
	}

	policy, err := nftChainPolicy(chain.Policy)
	if err != nil {
		return nil, err
	}

	priority := nftables.ChainPriority(priorityValue)

	return &nftables.Chain{
		Name:     chain.Name,
		Table:    table,
		Type:     chainType,
		Hooknum:  hook,
		Priority: &priority,
		Policy:   &policy,
	}, nil
}

func nftChainHook(name string) (*nftables.ChainHook, error) {
	switch nftHookName(name) {
	case chainHookInput:
		return nftables.ChainHookInput, nil
	case chainHookForward:
		return nftables.ChainHookForward, nil
	case chainHookOutput:
		return nftables.ChainHookOutput, nil
	case chainHookPrerouting:
		return nftables.ChainHookPrerouting, nil
	case chainHookPostrouting:
		return nftables.ChainHookPostrouting, nil
	default:
		slog.Warn("unsupported nftables chain hook", "hook", name)

		return nil, fmt.Errorf("%w: hook %q", errUnsupportedChain, name)
	}
}

func nftChainPolicy(name string) (nftables.ChainPolicy, error) {
	switch nftPolicyName(name) {
	case chainPolicyAccept:
		return nftables.ChainPolicyAccept, nil
	case chainPolicyDrop:
		return nftables.ChainPolicyDrop, nil
	default:
		slog.Warn("unsupported nftables chain policy", "policy", name)

		return 0, fmt.Errorf("%w: policy %q", errUnsupportedChain, name)
	}
}

func chainPolicyName(policy *nftables.ChainPolicy) string {
	if policy == nil {
		return ""
	}

	switch *policy {
	case nftables.ChainPolicyAccept:
		return policyAccept
	case nftables.ChainPolicyDrop:
		return policyDrop
	default:
		return strconv.Itoa(int(*policy))
	}
}

func chainHookName(hook *nftables.ChainHook) string {
	if hook == nil {
		return ""
	}

	switch *hook {
	case *nftables.ChainHookInput:
		return hookInput
	case *nftables.ChainHookForward:
		return hookForward
	case *nftables.ChainHookOutput:
		return hookOutput
	case *nftables.ChainHookPrerouting:
		return hookPrerouting
	case *nftables.ChainHookPostrouting:
		return hookPostrouting
	default:
		return strconv.Itoa(int(*hook))
	}
}

type chainPriority string

const (
	priorityFilter chainPriority = filterName
	priorityDstNAT chainPriority = "dstnat"
	prioritySrcNAT chainPriority = "srcnat"
	priorityMangle chainPriority = "mangle"
)

func kernelPriority(name string) (int32, error) {
	switch chainPriority(name) {
	case priorityFilter:
		return priorityValueFilter, nil
	case priorityDstNAT:
		return priorityValueDstNAT, nil
	case prioritySrcNAT:
		return priorityValueSrcNAT, nil
	case priorityMangle:
		return priorityValueMangle, nil
	default:
		value, err := strconv.ParseInt(name, 10, 32)
		if err != nil {
			slog.Warn("invalid nft chain priority", "priority", name, "err", err)

			return 0, fmt.Errorf("nft priority %q: %w", name, err)
		}

		return int32(value), nil
	}
}

func checkDefinitions(readback kernelRuleset, desired firewall.Ruleset) error {
	for _, chain := range desired.Chains {
		existing, found := kernelChain(readback, chain)
		if !found {
			slog.Error(
				"firewall: missing kernel chain",
				"family",
				chain.Table.Family,
				"table",
				chain.Table.Name,
				"chain",
				chain.Name,
				"err",
				errMissingChain,
			)

			return fmt.Errorf(
				"%w: %s %s %s",
				errMissingChain,
				chain.Table.Family,
				chain.Table.Name,
				chain.Name,
			)
		}

		if err := checkKernelChain(existing, chain); err != nil {
			return err
		}
	}

	for _, set := range desired.Sets {
		existing, found := kernelSet(readback, set)
		if !found {
			slog.Error(
				"firewall: missing kernel set",
				"family",
				set.Table.Family,
				"table",
				set.Table.Name,
				"set",
				set.Name,
				"err",
				errMissingSet,
			)

			return fmt.Errorf(
				"%w: %s %s %s",
				errMissingSet,
				set.Table.Family,
				set.Table.Name,
				set.Name,
			)
		}

		if err := checkKernelSet(existing, set); err != nil {
			return err
		}
	}

	return nil
}

func checkKernelChain(existing *nftables.Chain, chain firewall.Chain) error {
	priority, err := kernelPriority(chain.Priority)
	if err != nil {
		return err
	}

	gotPriority := int32(0)
	if existing.Priority != nil {
		gotPriority = int32(*existing.Priority)
	}

	gotHook := chainHookName(existing.Hooknum)
	gotPolicy := chainPolicyName(existing.Policy)
	gotType := string(existing.Type)
	if gotType != chain.Type || gotHook != chain.Hook ||
		existing.Priority == nil || gotPriority != priority ||
		gotPolicy != chain.Policy {
		slog.Error(
			"firewall: incompatible kernel chain",
			"family",
			chain.Table.Family,
			"table",
			chain.Table.Name,
			"chain",
			chain.Name,
			"err",
			errIncompatibleChain,
		)

		return fmt.Errorf(
			"%w: %s %s %s: got %s/%s/%d/%s, want %s/%s/%d/%s",
			errIncompatibleChain,
			chain.Table.Family,
			chain.Table.Name,
			chain.Name,
			gotType,
			gotHook,
			gotPriority,
			gotPolicy,
			chain.Type,
			chain.Hook,
			priority,
			chain.Policy,
		)
	}

	return nil
}

func checkKernelSet(existing *nftables.Set, set firewall.Set) error {
	if existing.KeyType.Name != set.KeyType || !existing.Interval {
		slog.Error(
			"firewall: incompatible kernel set",
			"family",
			set.Table.Family,
			"table",
			set.Table.Name,
			"set",
			set.Name,
			"expected_type",
			set.KeyType,
			"err",
			errIncompatibleSet,
		)

		return fmt.Errorf(
			"%w: %s %s %s: expected %s interval",
			errIncompatibleSet,
			set.Table.Family,
			set.Table.Name,
			set.Name,
			set.KeyType,
		)
	}

	return nil
}

// Inspect reads the live nftables ruleset via netlink and verifies each
// desired chain, set, and rule expression, returning a normalized text
// snapshot.
//
// Firewall verification commands and integration tests call Inspect after
// Apply to confirm that kernel state matches compiled rules. Handles and
// packet counters are omitted from the returned text so repeated runs can
// compare snapshots directly.
//
// Example:
//
//	Command mwan-daemon inspect-firewall compares the live inet mwan_filter
//	input chain on the host against the compiled SSH and BGP rules.
func Inspect(ctx context.Context, desired firewall.Ruleset) (string, error) {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "inspect firewall canceled before opening netlink", "err", err)

		return "", fmt.Errorf("inspect firewall context: %w", err)
	}

	conn, err := openNFTConn()
	if err != nil {
		return "", err
	}

	readback, err := readKernel(conn)
	if err != nil {
		return "", err
	}

	if err := checkDefinitions(readback, desired); err != nil {
		return "", err
	}

	anonCache := make(map[string]anonSetSpec)
	resolveSet := func(table *nftables.Table, name string) (anonSetSpec, bool) {
		return resolveAnonSet(ctx, conn, readback.sets, anonCache, table, name)
	}

	var normalized strings.Builder

	for _, chain := range desired.Chains {
		liveChain, _ := kernelChain(readback, chain)
		if err := inspectChain(ctx, conn, liveChain, chain, resolveSet, &normalized); err != nil {
			return "", err
		}
	}

	for _, set := range desired.Sets {
		normalized.WriteString(
			set.Table.Family + " " + set.Table.Name + " set " + set.Name + " " + set.KeyType + " interval\n",
		)
	}

	return normalized.String(), nil
}

func resolveAnonSet(
	ctx context.Context,
	conn *nftables.Conn,
	sets []*nftables.Set,
	cache map[string]anonSetSpec,
	table *nftables.Table,
	name string,
) (anonSetSpec, bool) {
	empty := anonSetSpec{keyType: nftables.SetDatatype{}, elements: nil}
	cacheKey := tableFamilyName(table.Family) + "/" + table.Name + "/" + name
	if cached, ok := cache[cacheKey]; ok {
		return cached, true
	}

	for _, set := range sets {
		if set.Table == nil || set.Table.Family != table.Family ||
			set.Table.Name != table.Name || set.Name != name {
			continue
		}

		if !set.Anonymous {
			return empty, false
		}

		elements, err := conn.GetSetElements(set)
		if err != nil {
			slog.WarnContext(ctx, "read anonymous nftables set failed", "set", name, "err", err)

			return empty, false
		}

		keys := make([][]byte, 0, len(elements))
		for _, elem := range elements {
			keys = append(keys, elem.Key)
		}

		spec := anonSetSpec{keyType: set.KeyType, elements: keys}
		cache[cacheKey] = spec

		return spec, true
	}

	return empty, false
}

func inspectChain(
	ctx context.Context,
	conn *nftables.Conn,
	liveChain *nftables.Chain,
	chain firewall.Chain,
	resolveSet func(table *nftables.Table, name string) (anonSetSpec, bool),
	normalized *strings.Builder,
) error {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "inspect firewall chain canceled", "chain", chain.Name, "err", err)

		return fmt.Errorf("inspect firewall context: %w", err)
	}

	actual, err := conn.GetRules(liveChain.Table, liveChain)
	if err != nil {
		slog.ErrorContext(
			ctx,
			"get nftables rules failed",
			"family",
			chain.Table.Family,
			"table",
			chain.Table.Name,
			"chain",
			chain.Name,
			"err",
			err,
		)

		return fmt.Errorf(
			"get nftables rules for %s %s %s: %w",
			chain.Table.Family,
			chain.Table.Name,
			chain.Name,
			err,
		)
	}

	if len(actual) != len(chain.Rules) {
		slog.ErrorContext(
			ctx,
			"firewall: chain rule count differs",
			"family",
			chain.Table.Family,
			"table",
			chain.Table.Name,
			"chain",
			chain.Name,
			"got",
			len(actual),
			"expected",
			len(chain.Rules),
			"err",
			errChainRuleCount,
		)

		return fmt.Errorf(
			"%w: %s %s %s has %d rules, expected %d",
			errChainRuleCount,
			chain.Table.Family,
			chain.Table.Name,
			chain.Name,
			len(actual),
			len(chain.Rules),
		)
	}

	resolver := func(name string) (anonSetSpec, bool) {
		return resolveSet(liveChain.Table, name)
	}

	if err := compareChainRules(ctx, chain, actual, resolver); err != nil {
		return err
	}

	normalized.WriteString(chain.Table.Family + " " + chain.Table.Name + " " + chain.Name + "\n")

	for _, rule := range chain.Rules {
		normalized.WriteString("  " + rule.Expression + "\n")
	}

	return nil
}

func compareChainRules(
	ctx context.Context,
	chain firewall.Chain,
	actual []*nftables.Rule,
	resolver func(name string) (anonSetSpec, bool),
) error {
	for index, rule := range chain.Rules {
		expected, err := compileRule(rule.Expression)
		if err != nil {
			return err
		}

		if !exprsEqual(actual[index].Exprs, expected.exprs, resolver, expected.anonSets) {
			slog.ErrorContext(
				ctx,
				"firewall: chain rule differs",
				"family",
				chain.Table.Family,
				"table",
				chain.Table.Name,
				"chain",
				chain.Name,
				"rule_index",
				index+1,
				"err",
				errChainRuleDiffers,
			)

			return fmt.Errorf(
				"%w: %s %s %s rule %d: expected %q",
				errChainRuleDiffers,
				chain.Table.Family,
				chain.Table.Name,
				chain.Name,
				index+1,
				rule.Expression,
			)
		}
	}

	return nil
}
