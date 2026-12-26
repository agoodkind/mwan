// Package ovsreport reads forwarding counters for OpenFlow rules.
//
// mwan-daemon uses this package to match ovs-vswitchd counters to
// configured rules by cookie. A configured rule can still appear in status
// when health conditions keep it out of the installed flow table. Generated
// rules that share FlowCookiePrefix appear after the configured rules.
package ovsreport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const (
	decimalBase             = 10
	uint8Bits               = 8
	uint64Bits              = 64
	maxControlResponseBytes = 4 << 20
)

// Rule identifies an installed OpenFlow rule and its forwarding counters.
type Rule struct {
	Name       string  `json:"name"`
	Definition string  `json:"definition"`
	Forwarding string  `json:"forwarding"`
	Packets    *uint64 `json:"packets"`
	Offloaded  *uint64 `json:"offloaded_packets"`
}

var (
	counters   = regexp.MustCompile(`(?:^|, )(n_packets|n_offload_packets)=([0-9]+),`)
	tableField = regexp.MustCompile(`(?:^|, )table(?:_id)?=([0-9]+),`)
)

var (
	errOffloadStatsUnsupported = errors.New("ovs-vswitchd supports only basic rule counters")
	errDeadline                = errors.New("set a deadline for reading OVS control socket")
	errRejected                = errors.New("ovs-vswitchd rejected bridge/dump-flows")
	errResponse                = errors.New("invalid ovs-vswitchd control socket response")
	errResponseTooLarge        = errors.New(
		"ovs-vswitchd control socket response exceeded size limit",
	)
	errActions = errors.New("missing actions in ovs-vswitchd rule")
	errCounts  = errors.New("offloaded packets exceed total packets")
)

// Read returns packet counters for configured rules and generated rules.
//
// Configured rules appear first in configuration order. Installed flows with
// FlowCookiePrefix follow in switch dump order as generated:table=<N>.
// Set a context deadline for the control socket request. Check Offloaded
// before displaying the number of packets OVS counted in hardware.
//
// Example:
//
//	OpenFlow rule "wan-a-egress" reports 100 total packets and 100 offloaded
//	packets, so Read returns Forwarding "hardware" with both counters set.
func Read(ctx context.Context, socket string, settings ovsconfig.Config) ([]Rule, error) {
	if settings.OpenFlow == nil {
		return []Rule{}, nil
	}

	names, err := ovsconfig.RuleCookies(settings.OpenFlow.Flows)
	if err != nil {
		slog.ErrorContext(ctx, "OpenFlow rule identification failed", "err", err)

		return nil, fmt.Errorf("identify configured OpenFlow rules: %w", err)
	}

	rules, err := dumpRules(ctx, socket, []string{"--offload-stats", settings.Bridge})
	if errors.Is(err, errOffloadStatsUnsupported) {
		rules, err = dumpRules(ctx, socket, []string{settings.Bridge})
	}

	if err != nil {
		return nil, err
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
			slog.ErrorContext(ctx, "Duplicate OVS rule cookie", "name", name, "err", errResponse)

			return nil, nil, fmt.Errorf("%w: duplicate cookie for %q", errResponse, name)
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

func callControlSocket(
	ctx context.Context,
	socket string,
	method string,
	params []string,
) (string, string, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return "", "", errDeadline
	}

	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.ErrorContext(ctx, "OVS control socket connection failed", "method", method, "err", err)

		return "", "", fmt.Errorf("connect to ovs-vswitchd: %w", err)
	}
	defer conn.Close()

	cancelRead := context.AfterFunc(
		ctx,
		func() {
			_ = conn.Close()
		},
	)
	defer cancelRead()

	if err := conn.SetDeadline(deadline); err != nil {
		slog.ErrorContext(ctx, "OVS control socket deadline failed", "method", method, "err", err)

		return "", "", fmt.Errorf("set control socket deadline: %w", err)
	}

	request := struct {
		Method string   `json:"method"`
		Params []string `json:"params"`
		ID     int      `json:"id"`
	}{
		Method: method,
		Params: params,
		ID:     1,
	}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		slog.ErrorContext(ctx, "OVS control socket request failed", "method", method, "err", err)

		return "", "", fmt.Errorf("request %s: %w", method, err)
	}

	limited := &io.LimitedReader{R: conn, N: maxControlResponseBytes + 1}

	var response struct {
		Result *string `json:"result"`
		Error  *string `json:"error"`
		ID     int     `json:"id"`
	}
	if err := json.NewDecoder(limited).Decode(&response); err != nil {
		if limited.N == 0 {
			slog.ErrorContext(
				ctx,
				"OVS control socket response exceeded size limit",
				"method",
				method,
				"limit",
				maxControlResponseBytes,
				"err",
				errResponseTooLarge,
			)

			return "", "", errResponseTooLarge
		}

		if contextErr := ctx.Err(); contextErr != nil {
			return "", "", fmt.Errorf("read %s: %w", method, contextErr)
		}

		slog.ErrorContext(ctx, "OVS control socket response failed", "method", method, "err", err)

		return "", "", fmt.Errorf("read %s: %w", method, err)
	}

	if limited.N == 0 {
		return "", "", errResponseTooLarge
	}

	if response.ID != request.ID {
		return "", "", errResponse
	}

	if response.Error != nil {
		return "", *response.Error, nil
	}

	if response.Result == nil {
		return "", "", errResponse
	}

	return *response.Result, "", nil
}

func dumpRules(ctx context.Context, socket string, params []string) ([]Rule, error) {
	result, rpcErr, err := callControlSocket(ctx, socket, "bridge/dump-flows", params)
	if err != nil {
		return nil, err
	}

	if rpcErr != "" {
		if rpcErr == `"bridge/dump-flows" command takes at most 1 arguments` {
			return nil, errOffloadStatsUnsupported
		}

		slog.ErrorContext(ctx, "OVS rule counter request rejected", "err", rpcErr)

		return nil, fmt.Errorf("%w: %s", errRejected, rpcErr)
	}

	return unmarshalRules(result)
}

func unmarshalRules(dump string) ([]Rule, error) {
	rules := []Rule{}

	for line := range strings.Lines(dump) {
		definition := strings.TrimSpace(line)
		if definition == "" {
			continue
		}

		before, _, found := strings.Cut(definition, "actions=")
		if !found {
			return nil, fmt.Errorf("%w: %q", errActions, definition)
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
				return nil, fmt.Errorf("%w: %q", errCounts, definition)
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
