package netif

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// OwnedRuleProtocol identifies Linux policy routing rules installed by MWAN.
const OwnedRuleProtocol uint8 = OwnedStaticRouteProtocol

var errForeignRuleConflict = errors.New("foreign policy rule exists at managed priority")

// DesiredRule describes one ip rule entry the daemon wants to keep present.
// Matches what `ip [-6] rule add ...` accepts. Only the fields the daemon
// actively manages are modeled; foreign rules are left alone.
type DesiredRule struct {
	Family   string // "inet" or "inet6"; empty defaults to "inet6"
	Priority int    // numeric priority (0..32766)
	From     string // source selector (CIDR or single addr); empty == "all"
	Mark     uint32 // fwmark selector; zero means no fwmark clause
	IifName  string // input interface selector; empty means no iif clause
	UIDRange string // "lo-hi" or "u-u"; empty means no uidrange clause
	Table    string // table name (kept for log readability; not authoritative)
	TableID  int    // numeric routing table ID; required (was Table string)
	Protocol uint8  // FRA_PROTOCOL owner; zero defaults to OwnedRuleProtocol
}

// CurrentRule is one rule observed via netlink.RuleList. Mirrors the fields
// the daemon manages so equality checks are unambiguous.
type CurrentRule struct {
	Priority int
	From     string
	Mark     uint32
	IifName  string
	UIDRange string
	Table    string // historical name, parsed reverse-mapped from TableID where possible
	TableID  int
	Protocol uint8
}

// ReconcileRules ensures every rule in desired is present, and removes
// daemon-owned rules (matching priority+family) that do not match desired.
// Foreign rules at unrelated priorities are preserved.
//
// Strategy:
//   - For each family (inet/inet6) seen in desired, list current rules.
const uidRangeSplitParts = 2

// ReconcileRules converges Linux policy routing rules for each family
// referenced in desired during WAN policy reconciliation.
//
// For each desired priority, matching rules are kept, mismatched rules are
// deleted and re-added, and missing rules are added.
//
// Example:
//
//	Input:  desired IPv6 rule priority 2000 from 2001:db8:1::/64 table 100
//	Output: kernel rule at priority 2000 matches table 100 via netlink.
func ReconcileRules(
	ctx context.Context,
	log *slog.Logger,
	desired []DesiredRule,
) error {
	log = log.With("component", "rules")
	log.DebugContext(ctx, "rules: reconcile entry", "desired_count", len(desired))

	// Group desired by family so we list each family at most once.
	byFamily := map[string][]DesiredRule{}

	for _, rule := range desired {
		fam := rule.Family
		if fam == "" {
			fam = string(httpFamilyV6)
		}

		byFamily[fam] = append(byFamily[fam], rule)
	}

	for fam, want := range byFamily {
		if err := reconcileFamilyRules(ctx, log, fam, want); err != nil {
			return err
		}
	}

	log.DebugContext(ctx, "rules: reconcile complete")

	return nil
}

func reconcileFamilyRules(
	ctx context.Context,
	log *slog.Logger,
	fam string,
	want []DesiredRule,
) error {
	flog := log.With("family", fam)
	flog.DebugContext(ctx, "rules: starting family reconcile", "want_count", len(want))

	current, err := listRulesNetlink(flog, fam)
	if err != nil {
		flog.WarnContext(ctx, "rules: listRulesNetlink failed", "err", err)

		return fmt.Errorf("list %s rules: %w", fam, err)
	}

	flog.DebugContext(ctx, "rules: current snapshot", "count", len(current), "rules", current)

	byPrio := map[int][]CurrentRule{}

	for _, cur := range current {
		byPrio[cur.Priority] = append(byPrio[cur.Priority], cur)
	}

	var foreignErr error

	for _, desiredRule := range want {
		conflictErr, err := reconcilePriorityRule(
			ctx,
			flog,
			fam,
			desiredRule,
			byPrio[desiredRule.Priority],
		)
		if err != nil {
			return err
		}

		foreignErr = errors.Join(foreignErr, conflictErr)
	}

	return foreignErr
}

func reconcilePriorityRule(
	ctx context.Context,
	flog *slog.Logger,
	fam string,
	desiredRule DesiredRule,
	existing []CurrentRule,
) (error, error) {
	var foreignErr error
	matched := false

	for _, cur := range existing {
		if cur.Protocol != OwnedRuleProtocol {
			foreignErr = errors.Join(
				foreignErr,
				foreignRuleConflictError(ctx, flog, fam, desiredRule.Priority, cur),
			)

			continue
		}

		if !matched && rulesMatch(cur, desiredRule) {
			matched = true
			flog.DebugContext(
				ctx,
				"rules: already present",
				"priority",
				desiredRule.Priority,
				"table_id",
				desiredRule.TableID,
			)

			continue
		}

		flog.DebugContext(
			ctx,
			"rules: replacing rule at priority",
			"priority",
			desiredRule.Priority,
			"old",
			cur,
			"new",
			desiredRule,
		)
		if err := delRuleNetlink(ctx, flog, fam, cur); err != nil {
			flog.WarnContext(
				ctx,
				"rules: delRuleNetlink failed",
				"priority",
				desiredRule.Priority,
				"err",
				err,
			)

			return nil, fmt.Errorf("del rule prio=%d: %w", desiredRule.Priority, err)
		}
	}

	if matched {
		return foreignErr, nil
	}

	flog.DebugContext(
		ctx,
		"rules: adding new rule",
		"priority",
		desiredRule.Priority,
		"from",
		desiredRule.From,
		"uidrange",
		desiredRule.UIDRange,
		"table_id",
		desiredRule.TableID,
	)

	if err := addRuleNetlink(ctx, flog, fam, desiredRule); err != nil {
		flog.WarnContext(
			ctx,
			"rules: addRuleNetlink failed",
			"priority",
			desiredRule.Priority,
			"err",
			err,
		)

		return nil, fmt.Errorf("add rule prio=%d: %w", desiredRule.Priority, err)
	}

	return foreignErr, nil
}

// ReconcileRulesAtPriority reconciles all kernel policy rules at one owned
// priority within family during wanroutes updates.
//
// Existing rules at priority that do not appear in desired are deleted, and
// missing desired rules are installed; rules at other priorities are left
// untouched.
//
// Example:
//
//	Input:  priority 50 IPv4 rules matching lan-a and lan-b for table 101
//	Output: both policy rules exist at priority 50 without overwriting.
func ReconcileRulesAtPriority(
	ctx context.Context,
	log *slog.Logger,
	family string,
	priority int,
	desired []DesiredRule,
) error {
	log = log.With(
		"component",
		"rules",
		"op",
		"reconcile-at-priority",
		"family",
		family,
		"priority",
		priority,
	)
	current, err := listRulesNetlink(log, family)
	if err != nil {
		log.WarnContext(ctx, "rules: listRulesNetlink failed", "err", err)

		return fmt.Errorf("list %s rules: %w", family, err)
	}

	remaining := slices.Clone(desired)
	var foreignErr error

	for _, rule := range current {
		if rule.Priority != priority {
			continue
		}

		if rule.Protocol != OwnedRuleProtocol {
			foreignErr = errors.Join(
				foreignErr,
				foreignRuleConflictError(ctx, log, family, priority, rule),
			)

			continue
		}

		index := slices.IndexFunc(
			remaining,
			func(want DesiredRule) bool { return rulesMatch(rule, want) },
		)
		if index >= 0 {
			remaining = slices.Delete(remaining, index, index+1)

			continue
		}

		log.DebugContext(ctx, "rules: removing rule at priority", "rule", rule)
		if err := delRuleNetlink(ctx, log, family, rule); err != nil {
			log.WarnContext(ctx, "rules: delRuleNetlink failed", "err", err)

			return fmt.Errorf("del rule prio=%d: %w", priority, err)
		}
	}

	for _, rule := range remaining {
		if err := addRuleNetlink(ctx, log, family, rule); err != nil {
			log.WarnContext(ctx, "rules: addRuleNetlink failed", "err", err)

			return fmt.Errorf("add rule prio=%d: %w", priority, err)
		}
	}

	return foreignErr
}

func foreignRuleConflictError(
	ctx context.Context,
	log *slog.Logger,
	family string,
	priority int,
	rule CurrentRule,
) error {
	log.WarnContext(
		ctx,
		"rules: foreign policy rule at managed priority",
		"family",
		family,
		"priority",
		priority,
		"protocol",
		rule.Protocol,
		"table_id",
		rule.TableID,
	)

	return fmt.Errorf(
		"%w: family=%s priority=%d protocol=%d",
		errForeignRuleConflict,
		family,
		priority,
		rule.Protocol,
	)
}

// RemoveRuleAtPriority deletes every kernel policy rule at priority in
// family when a managed WAN connection or routing policy is removed.
//
// It delegates to ReconcileRulesAtPriority with an empty desired slice.
//
// Example:
//
//	Input:  family inet and priority 110 for a decommissioned WAN table
//	Output: all matching kernel policy rules at priority 110 removed.
func RemoveRuleAtPriority(
	ctx context.Context,
	log *slog.Logger,
	family string,
	priority int,
) error {
	return ReconcileRulesAtPriority(ctx, log, family, priority, nil)
}

// rulesMatch returns true if a current rule equals a desired rule on the
// dimensions the daemon manages. Compares TableID (authoritative) and the
// optional From / Mark / IifName / UIDRange selectors.
func rulesMatch(cur CurrentRule, want DesiredRule) bool {
	if cur.Priority != want.Priority {
		return false
	}

	if cur.TableID != want.TableID {
		return false
	}

	if cur.From != want.From {
		return false
	}

	if cur.Mark != want.Mark {
		return false
	}

	if cur.IifName != want.IifName {
		return false
	}

	if cur.UIDRange != want.UIDRange {
		return false
	}

	wantProtocol := want.Protocol
	if wantProtocol == 0 {
		wantProtocol = OwnedRuleProtocol
	}

	if cur.Protocol != wantProtocol {
		return false
	}

	return true
}

// listRulesNetlink returns parsed rules for one family via netlink.RuleList.
func listRulesNetlink(log *slog.Logger, family string) ([]CurrentRule, error) {
	famConst := familyToNetlink(family)

	startTime := time.Now()
	rules, err := RuleList(famConst)
	dur := time.Since(startTime)
	log.Debug(
		"rules: RuleList",
		"family",
		family,
		"count",
		len(rules),
		"duration_ms",
		dur.Milliseconds(),
		"err",
		err,
	)
	if err != nil {
		log.Warn("rules: RuleList failed", "family", family, "err", err)

		return nil, fmt.Errorf("RuleList(%s): %w", family, err)
	}

	out := make([]CurrentRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, ruleToCurrent(r))
	}

	return out, nil
}

// ruleToCurrent converts a netlink.Rule into our CurrentRule, normalising
// the implicit "from all" to an empty From string so equality with
// DesiredRule (which uses "" for no selector) works without special-casing.
func ruleToCurrent(nlRule netlink.Rule) CurrentRule {
	current := CurrentRule{
		Priority: nlRule.Priority,
		From:     "",
		Mark:     nlRule.Mark,
		IifName:  nlRule.IifName,
		UIDRange: "",
		Table:    "",
		TableID:  nlRule.Table,
		Protocol: nlRule.Protocol,
	}
	if nlRule.Src != nil && !isAllAddr(nlRule.Src) {
		current.From = ipNetToString(nlRule.Src)
	}

	if nlRule.UIDRange != nil {
		// netlink stores Start/End as uint32 even though the original CLI
		// uses signed-looking strings. Re-emit in "lo-hi" form so it round-
		// trips with DesiredRule.UIDRange.
		current.UIDRange = strconv.FormatUint(uint64(nlRule.UIDRange.Start), 10) +
			"-" + strconv.FormatUint(uint64(nlRule.UIDRange.End), 10)
	}

	return current
}

// isAllAddr reports whether an IPNet is the wildcard ("from all").
func isAllAddr(ipNet *net.IPNet) bool {
	if ipNet == nil {
		return true
	}

	ones, _ := ipNet.Mask.Size()
	if ones != 0 {
		return false
	}

	return ipNet.IP.Equal(net.IPv4zero) || ipNet.IP.Equal(net.IPv6unspecified)
}

// ipNetToString renders an IPNet as a single-address selector when the mask
// is /32 (v4) or /128 (v6), or as a CIDR otherwise. Matches CLI rendering.
func ipNetToString(ipNet *net.IPNet) string {
	ones, bits := ipNet.Mask.Size()
	if (bits == ipv4HostPrefixBits && ones == ipv4HostPrefixBits) ||
		(bits == ipv6AddressBits && ones == ipv6AddressBits) {
		return ipNet.IP.String()
	}

	return ipNet.String()
}

// addRuleNetlink installs one rule via netlink.RuleAdd. Returns nil on
// EEXIST (idempotent add).
func addRuleNetlink(
	ctx context.Context,
	log *slog.Logger,
	family string,
	desired DesiredRule,
) error {
	nlRule, err := buildNetlinkRule(family, desired)
	if err != nil {
		return err
	}

	startTime := time.Now()
	err = netlink.RuleAdd(nlRule)
	dur := time.Since(startTime)
	log.DebugContext(
		ctx,
		"rules: RuleAdd",
		"family",
		family,
		"priority",
		desired.Priority,
		"table_id",
		desired.TableID,
		"from",
		desired.From,
		"uidrange",
		desired.UIDRange,
		"duration_ms",
		dur.Milliseconds(),
		"err",
		err,
	)
	if err != nil && errors.Is(err, syscall.EEXIST) {
		log.DebugContext(ctx, "rules: RuleAdd EEXIST (already present)")

		return nil
	}

	if err != nil {
		log.WarnContext(
			ctx,
			"rules: RuleAdd failed",
			"family",
			family,
			"priority",
			desired.Priority,
			"err",
			err,
		)

		return fmt.Errorf("RuleAdd(prio=%d): %w", desired.Priority, err)
	}

	return nil
}

// delRuleNetlink removes the rule at the given (family, priority, table)
// triple. ENOENT is swallowed.
func delRuleNetlink(
	ctx context.Context,
	log *slog.Logger,
	family string,
	current CurrentRule,
) error {
	nlRule, err := buildNetlinkRule(
		family,
		DesiredRule{
			Family:   family,
			Priority: current.Priority,
			From:     current.From,
			Mark:     current.Mark,
			IifName:  current.IifName,
			UIDRange: current.UIDRange,
			Table:    current.Table,
			TableID:  current.TableID,
			Protocol: current.Protocol,
		},
	)
	if err != nil {
		return err
	}

	startTime := time.Now()
	err = netlink.RuleDel(nlRule)
	dur := time.Since(startTime)
	log.DebugContext(
		ctx,
		"rules: RuleDel",
		"family",
		family,
		"priority",
		current.Priority,
		"table_id",
		current.TableID,
		"duration_ms",
		dur.Milliseconds(),
		"err",
		err,
	)
	if err != nil && (errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH)) {
		log.DebugContext(ctx, "rules: RuleDel ENOENT (already absent)")

		return nil
	}

	if err != nil {
		log.WarnContext(
			ctx,
			"rules: RuleDel failed",
			"family",
			family,
			"priority",
			current.Priority,
			"err",
			err,
		)

		return fmt.Errorf("RuleDel(prio=%d): %w", current.Priority, err)
	}

	return nil
}

// buildNetlinkRule constructs the netlink.Rule struct from our DesiredRule.
// Centralised so both add and del sides build identical structs (the kernel
// matches rules for deletion by all selector fields, not just priority).
func buildNetlinkRule(family string, desired DesiredRule) (*netlink.Rule, error) {
	nlRule := netlink.NewRule()
	nlRule.Family = familyToNetlink(family)
	nlRule.Priority = desired.Priority
	nlRule.Table = desired.TableID
	nlRule.Mark = desired.Mark
	nlRule.IifName = desired.IifName

	protocol := desired.Protocol
	if protocol == 0 {
		protocol = OwnedRuleProtocol
	}

	nlRule.Protocol = protocol

	if desired.From != "" {
		ipnet, err := parseSelector(family, desired.From)
		if err != nil {
			return nil, err
		}

		nlRule.Src = ipnet
	}

	if desired.UIDRange != "" {
		start, end, err := parseUIDRangeUint32(desired.UIDRange)
		if err != nil {
			return nil, err
		}

		nlRule.UIDRange = netlink.NewRuleUIDRange(start, end)
	}

	return nlRule, nil
}

// parseSelector accepts either a bare address ("1.2.3.4" or "::1") or a
// CIDR, and returns a [net.IPNet] sized for the family.
func parseSelector(family, selector string) (*net.IPNet, error) {
	if strings.Contains(selector, "/") {
		_, ipnet, err := net.ParseCIDR(selector)
		if err != nil {
			slog.Warn("rules: ParseCIDR failed", "selector", selector, "err", err)

			return nil, fmt.Errorf("ParseCIDR(%q): %w", selector, err)
		}

		return ipnet, nil
	}

	parsedIP := net.ParseIP(selector)
	if parsedIP == nil {
		slog.Warn("rules: selector is not an IP", "selector", selector, "err", errNotIPAddress)

		return nil, fmt.Errorf("%w: %q", errNotIPAddress, selector)
	}

	bits := ipv6AddressBits
	if family == tunnelEndpointRouteFamily {
		bits = ipv4HostPrefixBits
		parsedIP = parsedIP.To4()
		if parsedIP == nil {
			slog.Warn("rules: selector is not IPv4", "selector", selector, "err", errNotIPv4Address)

			return nil, fmt.Errorf("%w: %q", errNotIPv4Address, selector)
		}
	}

	return &net.IPNet{IP: parsedIP, Mask: net.CIDRMask(bits, bits)}, nil
}

func parseUIDRangeUint32(rawRange string) (uint32, uint32, error) {
	parts := strings.SplitN(rawRange, "-", uidRangeSplitParts)
	low, err := strconv.ParseUint(parts[0], 10, ipv4HostPrefixBits)
	if err != nil {
		slog.Warn("rules: ParseUint failed", "uidrange", rawRange, "part", parts[0], "err", err)

		return 0, 0, fmt.Errorf("ParseUint(%q): %w", parts[0], err)
	}

	if len(parts) == 1 {
		return uint32(low), uint32(low), nil
	}

	high, err := strconv.ParseUint(parts[1], 10, ipv4HostPrefixBits)
	if err != nil {
		slog.Warn("rules: ParseUint failed", "uidrange", rawRange, "part", parts[1], "err", err)

		return 0, 0, fmt.Errorf("ParseUint(%q): %w", parts[1], err)
	}

	return uint32(low), uint32(high), nil
}

// af_unspec_unused is here to silence unused-import warnings on unix when
// compiled with build tags that strip earlier references.
var _ = unix.AF_UNSPEC
