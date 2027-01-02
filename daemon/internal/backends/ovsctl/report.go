package ovsctl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/ovsconfig"
)

const dumpFlowsTooManyArgs = `"bridge/dump-flows" command takes at most 1 arguments`

// ReadRules queries bridge/dump-flows over socket and
// matches installed rules to configured OpenFlow flows.
//
// Callstack: api > ovs dataplane > [ovsctl] > vswitchd
//
// Called by:
//
//	ovs.Dataplane.ReadRules (dataplane/ovs/ovs.go)
//
// Calls:
//   - Call (client.go)
//   - dataplane.ParseOVSRules (in core/dataplane)
//   - dataplane.MatchOVSRules (in core/dataplane)
//
// What it does:
//  1. Requests bridge/dump-flows with --offload-stats
//     and retries without it on older switches.
//  2. Parses rule counters and matches them against
//     configured OpenFlow flow cookies.
//
// Example:
//
//	Querying br0 returns configured flows in order
//	with total and hardware offload packet counts.
func ReadRules(
	ctx context.Context,
	socket string,
	settings ovsconfig.Config,
) ([]dataplane.Rule, error) {
	if settings.OpenFlow == nil {
		return []dataplane.Rule{}, nil
	}

	raw, err := Call(ctx, socket, "bridge/dump-flows", []string{"--offload-stats", settings.Bridge})
	if err != nil && errors.Is(err, ErrRejected) &&
		strings.Contains(err.Error(), dumpFlowsTooManyArgs) {
		raw, err = Call(ctx, socket, "bridge/dump-flows", []string{settings.Bridge})
	}

	if err != nil {
		slog.ErrorContext(ctx, "OVS rule counter request failed", "err", err)

		return nil, fmt.Errorf("dump OVS rules: %w", err)
	}

	parsed, err := dataplane.ParseOVSRules(raw)
	if err != nil {
		slog.WarnContext(ctx, "ovsctl: parse OVS rules failed", "err", err)

		return nil, fmt.Errorf("parse OVS rules: %w", err)
	}

	matched, err := dataplane.MatchOVSRules(ctx, parsed, settings)
	if err != nil {
		slog.WarnContext(ctx, "ovsctl: match OVS rules failed", "err", err)

		return nil, fmt.Errorf("match OVS rules: %w", err)
	}

	return matched, nil
}
