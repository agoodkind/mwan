package openflow

// OpenFlow compilation builds desired FlowMod entries for the configured
// rules. Rules with the same table, priority, and match conflict even when
// they have different names.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
)

var errDuplicateFlow = errors.New("OpenFlow rules have identical tables, priorities, and matches")

func compileFlows(
	ctx context.Context,
	parser ovs.FlowParser,
	rules []ovsconfig.Flow,
	numbers map[string]uint32,
) ([]*openflow15.FlowMod, error) {
	if _, err := ovsconfig.RuleCookies(rules); err != nil {
		slog.ErrorContext(ctx, "OpenFlow rule identification failed", "err", err)

		return nil, fmt.Errorf("identify configured OpenFlow rules: %w", err)
	}

	flows := make([]*openflow15.FlowMod, 0, len(rules))

	seen := make(map[flowIdentity][]ovsconfig.Flow, len(rules))
	for _, rule := range rules {
		flow, err := marshalFlow(ctx, parser, rule, numbers)
		if err != nil {
			slog.ErrorContext(
				ctx,
				"OpenFlow rule compilation failed",
				"rule",
				rule.Name,
				"err",
				err,
			)

			return nil, fmt.Errorf("compile OpenFlow rule %q: %w", rule.Name, err)
		}

		key, err := ruleKey(0, flow.TableId, flow.Priority, flow.Match, nil)
		if err != nil {
			return nil, fmt.Errorf("encode match for OpenFlow rule %q: %w", rule.Name, err)
		}

		if err := checkFlowDuplicate(ctx, seen, rule, key.identity); err != nil {
			return nil, err
		}

		flows = append(flows, flow)
	}

	return flows, nil
}

func checkFlowDuplicate(
	ctx context.Context,
	seen map[flowIdentity][]ovsconfig.Flow,
	flow ovsconfig.Flow,
	identity flowIdentity,
) error {
	for _, existing := range seen[identity] {
		if mutuallyExclusiveConditions(existing.Condition, flow.Condition) {
			continue
		}

		dupErr := fmt.Errorf("%w: %q and %q", errDuplicateFlow, existing.Name, flow.Name)
		slog.ErrorContext(
			ctx,
			"Duplicate OpenFlow rule",
			"first",
			existing.Name,
			"second",
			flow.Name,
			"err",
			dupErr,
		)

		return dupErr
	}

	seen[identity] = append(seen[identity], flow)

	return nil
}

func mutuallyExclusiveConditions(left *ovsconfig.Condition, right *ovsconfig.Condition) bool {
	if left == nil || right == nil || left.Family != right.Family {
		return false
	}

	if left.HealthyConnection != "" && left.HealthyConnection == right.UnhealthyConnection {
		return true
	}

	return left.UnhealthyConnection != "" && left.UnhealthyConnection == right.HealthyConnection
}
