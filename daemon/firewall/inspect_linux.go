//go:build linux

package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

const (
	priorityValueFilter = 0
	priorityValueDstNAT = -100
	priorityValueSrcNAT = 100
	priorityValueMangle = -150

	dscpCS0  = 0
	dscpLE   = 1
	dscpCS1  = 8
	dscpAF11 = 10
	dscpAF12 = 12
	dscpAF13 = 14
	dscpCS2  = 16
	dscpAF21 = 18
	dscpAF22 = 20
	dscpAF23 = 22
	dscpCS3  = 24
	dscpAF31 = 26
	dscpAF32 = 28
	dscpAF33 = 30
	dscpCS4  = 32
	dscpAF41 = 34
	dscpAF42 = 36
	dscpAF43 = 38
	dscpCS5  = 40
	dscpVA   = 44
	dscpEF   = 46
	dscpCS6  = 48
	dscpCS7  = 56
)

var (
	errMissingChain      = errors.New("missing chain")
	errIncompatibleChain = errors.New("incompatible chain")
	errMissingSet        = errors.New("missing set")
	errIncompatibleSet   = errors.New("incompatible set")
	errChainRuleCount    = errors.New("chain rule count mismatch")
	errChainRuleDiffers  = errors.New("chain rule differs")
)

type kernelItem struct {
	Table *struct {
		Family string `json:"family"`
		Name   string `json:"name"`
	} `json:"table"`
	Chain *struct {
		Family   string `json:"family"`
		Table    string `json:"table"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		Hook     string `json:"hook"`
		Priority int    `json:"prio"`
		Policy   string `json:"policy"`
	} `json:"chain"`
	Set *struct {
		Family string   `json:"family"`
		Table  string   `json:"table"`
		Name   string   `json:"name"`
		Type   string   `json:"type"`
		Flags  []string `json:"flags"`
	} `json:"set"`
}

type kernelRuleset struct {
	Items []kernelItem `json:"nftables"`
}

func runNFT(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	slog.DebugContext(ctx, "run nft", "args", args)
	command := exec.CommandContext(ctx, "nft", args...)
	if stdin != nil {
		command.Stdin = bytes.NewReader(stdin)
	}

	output, err := command.CombinedOutput()
	if err != nil {
		slog.ErrorContext(ctx, "nft failed", "args", args, "err", err)

		return nil, fmt.Errorf(
			"nft %s: %w: %s",
			strings.Join(args, " "),
			err,
			strings.TrimSpace(string(output)),
		)
	}

	return output, nil
}

func readKernel(ctx context.Context) (kernelRuleset, error) {
	output, err := runNFT(ctx, nil, "-j", "list", "ruleset")
	if err != nil {
		return kernelRuleset{}, err
	}

	var readback kernelRuleset
	if err := json.Unmarshal(output, &readback); err != nil {
		slog.ErrorContext(ctx, "decode nft ruleset failed", "err", err)

		return kernelRuleset{}, fmt.Errorf("decode nft ruleset: %w", err)
	}

	return readback, nil
}

func kernelChain(items []kernelItem, wanted Chain) (kernelItem, bool) {
	for _, item := range items {
		if item.Chain != nil && item.Chain.Family == wanted.Table.Family &&
			item.Chain.Table == wanted.Table.Name &&
			item.Chain.Name == wanted.Name {
			return item, true
		}
	}

	var missing kernelItem

	return missing, false
}

func kernelSet(items []kernelItem, wanted Set) (kernelItem, bool) {
	for _, item := range items {
		if item.Set != nil && item.Set.Family == wanted.Table.Family &&
			item.Set.Table == wanted.Table.Name &&
			item.Set.Name == wanted.Name {
			return item, true
		}
	}

	var missing kernelItem

	return missing, false
}

type chainPriority string

const (
	priorityFilter chainPriority = filterName
	priorityDstNAT chainPriority = "dstnat"
	prioritySrcNAT chainPriority = "srcnat"
	priorityMangle chainPriority = "mangle"
)

func kernelPriority(name string) (int, error) {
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
		value, err := strconv.Atoi(name)
		if err != nil {
			slog.Warn("invalid nft chain priority", "priority", name, "err", err)

			return 0, fmt.Errorf("nft priority %q: %w", name, err)
		}

		return value, nil
	}
}

func checkDefinitions(readback kernelRuleset, desired Ruleset) error {
	for _, chain := range desired.Chains {
		if err := checkKernelChain(readback.Items, chain); err != nil {
			return err
		}
	}

	for _, set := range desired.Sets {
		if err := checkKernelSet(readback.Items, set); err != nil {
			return err
		}
	}

	return nil
}

func checkKernelChain(items []kernelItem, chain Chain) error {
	item, found := kernelChain(items, chain)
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

	priority, err := kernelPriority(chain.Priority)
	if err != nil {
		return err
	}

	if item.Chain.Type != chain.Type || item.Chain.Hook != chain.Hook ||
		item.Chain.Priority != priority ||
		item.Chain.Policy != chain.Policy {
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
			item.Chain.Type,
			item.Chain.Hook,
			item.Chain.Priority,
			item.Chain.Policy,
			chain.Type,
			chain.Hook,
			priority,
			chain.Policy,
		)
	}

	return nil
}

func checkKernelSet(items []kernelItem, set Set) error {
	item, found := kernelSet(items, set)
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

		return fmt.Errorf("%w: %s %s %s", errMissingSet, set.Table.Family, set.Table.Name, set.Name)
	}

	interval := false

	for _, flag := range item.Set.Flags {
		if flag == "interval" {
			interval = true
		}
	}

	// nft applies auto-merge in user space and does not reliably report it back.
	if item.Set.Type != set.KeyType || !interval {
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

// Inspect reads the live nftables ruleset and verifies each desired chain,
// set, and rule expression, returning a normalized text snapshot.
//
// Firewall verification commands and integration tests call Inspect after
// Apply to confirm that kernel state matches compiled rules. Handles and
// packet counters are omitted from the returned text so repeated runs can
// compare snapshots directly.
//
// Example:
//
//	Command mwan-daemon inspect-firewall compares the live inet filter
//	input chain on the host against the compiled SSH and BGP rules.
func Inspect(ctx context.Context, desired Ruleset) (string, error) {
	readback, err := readKernel(ctx)
	if err != nil {
		return "", err
	}

	if err := checkDefinitions(readback, desired); err != nil {
		return "", err
	}

	var normalized strings.Builder

	for _, chain := range desired.Chains {
		if err := inspectChain(ctx, chain, &normalized); err != nil {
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

func inspectChain(ctx context.Context, chain Chain, normalized *strings.Builder) error {
	output, err := runNFT(
		ctx,
		nil,
		"list",
		"chain",
		chain.Table.Family,
		chain.Table.Name,
		chain.Name,
	)
	if err != nil {
		return err
	}

	actual := readRuleLines(string(output))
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

	for index, rule := range chain.Rules {
		if normalizeRule(actual[index]) != normalizeRule(rule.Expression) {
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
				"%w: %s %s %s rule %d: got %q, expected %q",
				errChainRuleDiffers,
				chain.Table.Family,
				chain.Table.Name,
				chain.Name,
				index+1,
				actual[index],
				rule.Expression,
			)
		}
	}

	normalized.WriteString(chain.Table.Family + " " + chain.Table.Name + " " + chain.Name + "\n")

	for _, rule := range actual {
		normalized.WriteString("  " + rule + "\n")
	}

	return nil
}

func readRuleLines(output string) []string {
	var lines []string

	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "}" || strings.HasPrefix(line, "table ") ||
			strings.HasPrefix(line, "chain ") ||
			strings.HasPrefix(line, "type ") {
			continue
		}

		lines = append(lines, line)
	}

	return lines
}

func normalizeRule(rule string) string {
	rule = strings.Join(strings.Fields(rule), " ")
	if strings.Contains(rule, " ip saddr ") || strings.Contains(rule, " ip daddr ") {
		rule = strings.ReplaceAll(rule, "meta nfproto ipv4 ", "")
	}

	if strings.Contains(rule, " ip6 saddr ") || strings.Contains(rule, " ip6 daddr ") {
		rule = strings.ReplaceAll(rule, "meta nfproto ipv6 ", "")
	}

	if strings.Contains(rule, " tcp sport ") || strings.Contains(rule, " tcp dport ") {
		rule = strings.ReplaceAll(rule, "meta l4proto tcp ", "")
	}

	if strings.Contains(rule, " udp sport ") || strings.Contains(rule, " udp dport ") {
		rule = strings.ReplaceAll(rule, "meta l4proto udp ", "")
	}

	rule = strings.ReplaceAll(rule, "ip6 nexthdr ipv6-icmp", "ip6 nexthdr icmpv6")
	rule = strings.ReplaceAll(rule, "meta l4proto ipv6 ", "meta l4proto "+ProtocolIPv6InIPv4+" ")
	rule = strings.ReplaceAll(rule, "limit rate 1/second burst 5 packets", "limit rate 1/second")
	rule = strings.ReplaceAll(
		rule,
		"meta priority & ffff:0 == 4e50:0",
		"meta priority & 0xffff0000 == 0x4e500000",
	)
	rule = strings.ReplaceAll(
		rule,
		"meta priority & ffff:0 != 4e50:0",
		"meta priority & 0xffff0000 != 0x4e500000",
	)
	rule = strings.ReplaceAll(rule, "/128 ", " ")
	rule = strings.ReplaceAll(rule, "/32 ", " ")
	rule = dscpMatch.ReplaceAllStringFunc(rule, decimalDSCP)

	return markSetHex.ReplaceAllStringFunc(
		rule,
		func(match string) string {
			parts := strings.Split(match, " ")
			value, err := strconv.ParseUint(parts[len(parts)-1], 0, 32)
			if err != nil {
				return match
			}

			return "meta mark set " + strconv.FormatUint(value, 10)
		},
	)
}

// nft and compiled rules can use different text for the same DSCP value.
func decimalDSCP(match string) string {
	value := strings.TrimPrefix(match, "dscp ")
	if number, named := dscpLabels[value]; named {
		return "dscp " + strconv.Itoa(number)
	}

	number, err := strconv.ParseUint(value, 0, 8)
	if err != nil {
		return match
	}

	return "dscp " + strconv.FormatUint(number, 10)
}

var dscpMatch = regexp.MustCompile(`\bdscp \S+`)

var markSetHex = regexp.MustCompile(`meta mark set 0x[0-9a-fA-F]+`)

var dscpLabels = map[string]int{
	"cs0":  dscpCS0,
	"cs1":  dscpCS1,
	"cs2":  dscpCS2,
	"cs3":  dscpCS3,
	"cs4":  dscpCS4,
	"cs5":  dscpCS5,
	"cs6":  dscpCS6,
	"cs7":  dscpCS7,
	"af11": dscpAF11,
	"af12": dscpAF12,
	"af13": dscpAF13,
	"af21": dscpAF21,
	"af22": dscpAF22,
	"af23": dscpAF23,
	"af31": dscpAF31,
	"af32": dscpAF32,
	"af33": dscpAF33,
	"af41": dscpAF41,
	"af42": dscpAF42,
	"af43": dscpAF43,
	"ef":   dscpEF,
	"va":   dscpVA,
	"le":   dscpLE,
}
