package dataplane

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"goodkind.io/mwan/core/ovsconfig"
)

const (
	decimalBase             = 10
	uint8Bits               = 8
	uint64Bits              = 64
	tunnelNeighborMinFields = 3
	tunnelNeighborMaxFields = 4
	tunnelNeighborStaleFlag = "STALE"
)

var (
	counters   = regexp.MustCompile(`(?:^|, )(n_packets|n_offload_packets)=([0-9]+),`)
	tableField = regexp.MustCompile(`(?:^|, )table(?:_id)?=([0-9]+),`)
)

var (
	// ErrOVSRuleDuplicateCookie indicates two installed
	// rules matched the same configured cookie.
	ErrOVSRuleDuplicateCookie = errors.New("invalid ovs-vswitchd rule response")
	// ErrOVSRuleMissingActions indicates a flow dump row
	// lacked an actions= clause.
	ErrOVSRuleMissingActions = errors.New("missing actions in ovs-vswitchd rule")
	// ErrOVSRuleCountsInvalid indicates offloaded packet
	// count exceeded total packet count.
	ErrOVSRuleCountsInvalid = errors.New("offloaded packets exceed total packets")
	// ErrOVSTunnelNeighborFormat indicates a malformed
	// tnl/neigh/show row.
	ErrOVSTunnelNeighborFormat = errors.New("unexpected ovs-vswitchd tnl/neigh/show format")
)

// ParseOVSRules parses raw bridge/dump-flows text into
// Rule values with total and offload counters.
//
// Callstack: api > ovsctl > [parse rules]
//
// Called by:
//
//	ReadRules (backends/ovsctl/report.go)
//
// What it does:
//  1. Parses each non-empty dump line for n_packets
//     and n_offload_packets counters.
//  2. Classifies forwarding as software, hardware,
//     mixed, unobserved, or unavailable.
//
// Example:
//
//	A dump row with n_packets=12 and
//	n_offload_packets=12 produces Forwarding "hardware".
func ParseOVSRules(dump string) ([]Rule, error) {
	rules := []Rule{}

	for line := range strings.Lines(dump) {
		definition := strings.TrimSpace(line)
		if definition == "" {
			continue
		}

		before, _, found := strings.Cut(definition, "actions=")
		if !found {
			return nil, fmt.Errorf("%w: %q", ErrOVSRuleMissingActions, definition)
		}

		rule := Rule{
			Name:       "",
			Definition: definition,
			Forwarding: "unavailable",
			Packets:    nil,
			Offloaded:  nil,
		}

		for _, field := range counters.FindAllStringSubmatch(before, -1) {
			value, err := strconv.ParseUint(field[2], decimalBase, uint64Bits)
			if err != nil {
				slog.Error("Invalid OVS packet counter", "field", field[1], "err", err)

				return nil, fmt.Errorf("parse %s: %w", field[1], err)
			}

			if value == math.MaxUint64 {
				continue
			}

			if field[1] == "n_packets" {
				rule.Packets = &value
			} else {
				rule.Offloaded = &value
			}
		}

		if rule.Packets != nil && rule.Offloaded != nil {
			total, offload := *rule.Packets, *rule.Offloaded
			switch {
			case offload > total:
				return nil, fmt.Errorf("%w: %q", ErrOVSRuleCountsInvalid, definition)
			case total == 0:
				rule.Forwarding = "unobserved"
			case offload == 0:
				rule.Forwarding = "software"
			case offload == total:
				rule.Forwarding = "hardware"
			default:
				rule.Forwarding = "mixed"
			}
		}

		rules = append(rules, rule)
	}

	return rules, nil
}

// MatchOVSRules matches parsed switch rules against
// configured OpenFlow flows by cookie and appends
// generated FlowCookiePrefix rules.
//
// Callstack: api > ovsctl > [match rules]
//
// Called by:
//
//	ReadRules (backends/ovsctl/report.go)
//
// Calls:
//   - ovsconfig.RuleCookies (in core/ovsconfig)
//   - matchInstalledRules (ovs_rules.go)
//
// What it does:
//  1. Computes expected cookies for configured flows.
//  2. Places configured flows first in config order,
//     filling missing entries as unavailable.
//  3. Appends generated table rules in dump order.
//
// Example:
//
//	Configured flows "first" and "second" appear in
//	that order, followed by generated:table=254.
func MatchOVSRules(
	ctx context.Context,
	rules []Rule,
	settings ovsconfig.Config,
) ([]Rule, error) {
	if settings.OpenFlow == nil {
		return []Rule{}, nil
	}

	names, err := ovsconfig.RuleCookies(settings.OpenFlow.Flows)
	if err != nil {
		slog.ErrorContext(ctx, "OpenFlow rule identification failed", "err", err)

		return nil, fmt.Errorf("identify configured OpenFlow rules: %w", err)
	}

	byName, generated, err := matchInstalledRules(ctx, rules, names)
	if err != nil {
		return nil, err
	}

	result := make([]Rule, 0, len(names)+len(generated))

	for _, flow := range settings.OpenFlow.Flows {
		rule, ok := byName[flow.Name]
		if !ok {
			rule = Rule{
				Name:       flow.Name,
				Definition: "",
				Forwarding: "unavailable",
				Packets:    nil,
				Offloaded:  nil,
			}
		}

		result = append(result, rule)
	}

	result = append(result, generated...)

	return result, nil
}

func matchInstalledRules(
	ctx context.Context,
	rules []Rule,
	names map[uint64]string,
) (map[string]Rule, []Rule, error) {
	byName := make(map[string]Rule, len(names))
	var generated []Rule

	for _, rule := range rules {
		first, _, _ := strings.Cut(rule.Definition, ",")
		encoded, ok := strings.CutPrefix(first, "cookie=")
		if !ok {
			continue
		}

		cookie, err := strconv.ParseUint(encoded, 0, uint64Bits)
		if err != nil {
			slog.ErrorContext(ctx, "Invalid OVS rule cookie", "err", err)

			return nil, nil, fmt.Errorf("parse OVS rule cookie: %w", err)
		}

		if cookie == ovsconfig.FlowCookiePrefix {
			tableID, err := parseGeneratedTable(ctx, rule.Definition)
			if err != nil {
				return nil, nil, err
			}

			rule.Name = fmt.Sprintf("generated:table=%d", tableID)
			generated = append(generated, rule)

			continue
		}

		name, found := names[cookie]
		if !found {
			continue
		}

		if _, exists := byName[name]; exists {
			slog.ErrorContext(
				ctx,
				"Duplicate OVS rule cookie",
				"name",
				name,
				"err",
				ErrOVSRuleDuplicateCookie,
			)

			return nil, nil, fmt.Errorf(
				"%w: duplicate cookie for %q",
				ErrOVSRuleDuplicateCookie,
				name,
			)
		}

		rule.Name = name
		byName[name] = rule
	}

	return byName, generated, nil
}

func parseGeneratedTable(ctx context.Context, definition string) (uint8, error) {
	before, _, _ := strings.Cut(definition, "actions=")
	matches := tableField.FindStringSubmatch(before)
	if matches == nil {
		return 0, nil
	}

	tableID, err := strconv.ParseUint(matches[1], decimalBase, uint8Bits)
	if err != nil {
		slog.ErrorContext(ctx, "Invalid OVS rule table", "err", err)

		return 0, fmt.Errorf("parse OVS rule table: %w", err)
	}

	return uint8(tableID), nil
}

// ParseOVSTunnelNeighbors decodes ovs-vswitchd
// tnl/neigh/show output into active IP-to-MAC mappings.
//
// Callstack: OVS worker > ovsctl > [parse neighbors]
//
// Called by:
//
//	ReadTunnelNeighbors (backends/ovsctl/tunnel_neighbors.go)
//
// What it does:
//  1. Skips header and separator lines.
//  2. Parses each active neighbor row into a normalized
//     IP and lowercase MAC, ignoring STALE entries.
//
// Example:
//
//	Input row "192.0.2.1 02:00:00:00:00:AA br0" maps
//	192.0.2.1 to "02:00:00:00:00:aa".
func ParseOVSTunnelNeighbors(dump string) (map[netip.Addr]string, error) {
	entries := make(map[netip.Addr]string)

	for line := range strings.Lines(dump) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if strings.Trim(trimmed, "=") == "" {
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) == tunnelNeighborMinFields &&
			fields[0] == "IP" &&
			fields[1] == "MAC" &&
			fields[2] == "Bridge" {
			continue
		}

		if len(fields) < tunnelNeighborMinFields || len(fields) > tunnelNeighborMaxFields {
			slog.Error(
				"Invalid OVS tunnel neighbor row",
				"line",
				trimmed,
				"err",
				ErrOVSTunnelNeighborFormat,
			)

			return nil, fmt.Errorf("%w: %q", ErrOVSTunnelNeighborFormat, trimmed)
		}

		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			slog.Error("Invalid OVS tunnel neighbor IP", "line", trimmed, "err", err)

			return nil, fmt.Errorf("%w: invalid IP in %q", ErrOVSTunnelNeighborFormat, trimmed)
		}

		mac, err := net.ParseMAC(fields[1])
		if err != nil {
			slog.Error("Invalid OVS tunnel neighbor MAC", "line", trimmed, "err", err)

			return nil, fmt.Errorf("%w: invalid MAC in %q", ErrOVSTunnelNeighborFormat, trimmed)
		}

		if len(fields) == tunnelNeighborMaxFields {
			if strings.EqualFold(fields[3], tunnelNeighborStaleFlag) {
				continue
			}

			slog.Error(
				"Unexpected OVS tunnel neighbor flag",
				"line",
				trimmed,
				"err",
				ErrOVSTunnelNeighborFormat,
			)

			return nil, fmt.Errorf("%w: unexpected flag in %q", ErrOVSTunnelNeighborFormat, trimmed)
		}

		entries[addr.Unmap().WithZone("")] = strings.ToLower(mac.String())
	}

	return entries, nil
}
