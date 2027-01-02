package ovs

// Startup lease-rebind deferral keeps preserved OpenFlow rules intact on a
// daemon restart while DHCPv4, DHCPv6-PD, and next-hop MAC values rebind.
// Cold boots, switch daemon restarts, and port edits run normal bridge and
// rule installation immediately.
//
// Example:
//
//	existing br-mwan has managed rules + DHCPv4 acquiring -> defer bundle
//	DHCPv4, DHCPv6-PD, and gateway MAC resolve -> install full atomic bundle

import (
	"errors"
	"strings"
	"time"

	"goodkind.io/mwan/core/config"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

var errStartupPreservationRead = errors.New("OVS startup preservation check failed")

type startupDeferDecision uint8

const (
	startupDeferProceed startupDeferDecision = iota
	startupDeferWait
	startupDeferReadFailed
)

const (
	startupStateUnknown        = "unknown"
	startupStateAcquiring      = "acquiring"
	openFlow15Protocol         = "OpenFlow15"
	startupRebindExpiredReason = "OVS startup rebind deadline expired"
)

func isPendingAcquisition(acquisition string) bool {
	return acquisition == "" ||
		acquisition == startupStateUnknown ||
		acquisition == startupStateAcquiring
}

func isPendingObservation(observation string) bool {
	return observation == "" || observation == startupStateUnknown
}

func isUnhealthyGated(
	condition *ovsconfig.Condition,
	health map[string]wanstate.MemberHealth,
) bool {
	if condition == nil || condition.HealthyConnection == "" {
		return false
	}

	return conditionVerdict(condition, health) == wanstate.HealthUnhealthy
}

func hasPendingStartupPlaceholders(
	rules *ovsconfig.OpenFlowConfig,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
	now time.Time,
) bool {
	if rules == nil {
		return false
	}

	values := leaseValues{
		connections:    snapshot.Connections,
		now:            now,
		lookupLocalMAC: nil,
	}

	return flowsHavePendingPlaceholder(rules, values, snapshot, leases) ||
		groupsHavePendingPlaceholder(rules, values, snapshot, leases)
}

func flowsHavePendingPlaceholder(
	rules *ovsconfig.OpenFlowConfig,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	for _, flow := range rules.Flows {
		if isUnhealthyGated(flow.Condition, snapshot.Health) {
			continue
		}

		if flow.ForEachRoute != nil && len(snapshot.LearnedRoutes) == 0 {
			continue
		}

		if mappingPendingDelegation(rules.Mappings, flow.Connection, values, snapshot, leases) {
			return true
		}

		if matchHasPendingPlaceholder(flow.Match, values, snapshot, leases) {
			return true
		}

		if actionsHavePendingPlaceholder(flow.Actions, values, snapshot, leases) {
			return true
		}
	}

	return false
}

func groupsHavePendingPlaceholder(
	rules *ovsconfig.OpenFlowConfig,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	for _, group := range rules.Groups {
		for _, bucket := range group.Buckets {
			if isUnhealthyGated(bucket.Condition, snapshot.Health) {
				continue
			}

			if mappingPendingDelegation(
				rules.Mappings,
				bucket.Connection,
				values,
				snapshot,
				leases,
			) {
				return true
			}

			if actionsHavePendingPlaceholder(bucket.Actions, values, snapshot, leases) {
				return true
			}
		}
	}

	return false
}

func mappingPendingDelegation(
	mappings map[string]config.NPTv6Translation,
	connectionID string,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	mapping, exists := mappings[connectionID]
	if !exists || mapping.ExternalSource != config.PrefixDelegated {
		return false
	}

	return isPlaceholderPending(ipv6Delegation, connectionID, values, snapshot, leases)
}

func matchHasPendingPlaceholder(
	match *ovsconfig.Match,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	pending := false
	forEachMatchString(
		match,
		func(value string) {
			if textHasPendingPlaceholder(value, values, snapshot, leases) {
				pending = true
			}
		},
	)

	return pending
}

func actionsHavePendingPlaceholder(
	actions []ovsconfig.Action,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	pending := false
	forEachActionString(
		actions,
		func(value string) {
			if textHasPendingPlaceholder(value, values, snapshot, leases) {
				pending = true
			}
		},
	)

	return pending
}

func textHasPendingPlaceholder(
	text string,
	values leaseValues,
	snapshot wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	for {
		_, rest, found := strings.Cut(text, "${")
		if !found {
			return false
		}

		ref, after, closed := strings.Cut(rest, "}")
		if !closed {
			return false
		}

		kind, connectionID, ok := strings.Cut(ref, ":")
		if ok && connectionID != "" &&
			isPlaceholderPending(leaseKind(kind), connectionID, values, snapshot, leases) {
			return true
		}

		text = after
	}
}

func isPlaceholderPending(
	kind leaseKind,
	connectionID string,
	_ leaseValues,
	_ wanstate.Snapshot,
	leases map[string]resolvedConnectionLeases,
) bool {
	resolved := leases[connectionID]

	switch kind {
	case ipv4Lease:
		return resolved.ipv4.state == LiveValuePending
	case ipv6Delegation:
		return resolved.ipv6PD.state == LiveValuePending
	case ipv4NextHopMAC:
		return resolved.ipv4NHMAC.state == LiveValuePending
	case ipv6NextHopMAC:
		return resolved.ipv6NHMAC.state == LiveValuePending
	case localMAC:
		return resolved.localMAC.state == LiveValuePending
	default:
		return false
	}
}
