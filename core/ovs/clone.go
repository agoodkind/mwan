package ovs

import (
	"maps"
	"slices"

	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
)

const portBackoffMultiplier = 2

func cloneOVSConfig(cfg ovsconfig.Config) ovsconfig.Config {
	cloned := cfg
	cloned.Ports = cloneOVSPorts(cfg.Ports)
	cloned.PacketTrap = cfg.PacketTrap.Clone()
	cloned.OpenFlow = cloneOpenFlowConfig(cfg.OpenFlow)
	cloned.Metrics = cfg.Metrics.Clone()

	return cloned
}

func cloneOVSPorts(ports []ovsconfig.Port) []ovsconfig.Port {
	if ports == nil {
		return nil
	}

	cloned := make([]ovsconfig.Port, len(ports))
	for index, port := range ports {
		port.OFPortRequest = cloneOptionalInt(port.OFPortRequest)
		port.MTU = cloneOptionalInt(port.MTU)
		if port.BFD != nil {
			bfdCopy := *port.BFD
			port.BFD = &bfdCopy
		}

		port.Options = slices.Clone(port.Options)
		cloned[index] = port
	}

	return cloned
}

func cloneOpenFlowConfig(cfg *ovsconfig.OpenFlowConfig) *ovsconfig.OpenFlowConfig {
	if cfg == nil {
		return nil
	}

	openFlow := *cfg
	openFlow.Mappings = maps.Clone(cfg.Mappings)
	if cfg.Flows != nil {
		openFlow.Flows = make([]ovsconfig.Flow, len(cfg.Flows))
		for index, flow := range cfg.Flows {
			flow.ForEachRoute = cloneForEachRoute(flow.ForEachRoute)
			flow.Match = flow.Match.Copy()
			flow.Actions = ovsconfig.CloneActions(flow.Actions)
			flow.Condition = cloneCondition(flow.Condition)
			openFlow.Flows[index] = flow
		}
	}

	if cfg.Groups != nil {
		openFlow.Groups = make([]ovsconfig.Group, len(cfg.Groups))
		for index, group := range cfg.Groups {
			if group.Buckets != nil {
				buckets := make([]ovsconfig.Bucket, len(group.Buckets))
				for bucketIndex, bucket := range group.Buckets {
					bucket.Actions = ovsconfig.CloneActions(bucket.Actions)
					bucket.Condition = cloneCondition(bucket.Condition)
					bucket.WatchGroup = cloneOptionalUint32(bucket.WatchGroup)
					bucket.Weight = cloneOptionalUint16(bucket.Weight)
					buckets[bucketIndex] = bucket
				}

				group.Buckets = buckets
			}

			openFlow.Groups[index] = group
		}
	}

	return &openFlow
}

func cloneForEachRoute(template *ovsconfig.ForEachRoute) *ovsconfig.ForEachRoute {
	if template == nil {
		return nil
	}

	copied := *template

	return &copied
}

func cloneCondition(condition *ovsconfig.Condition) *ovsconfig.Condition {
	if condition == nil {
		return nil
	}

	copied := *condition

	return &copied
}

func cloneOptionalInt(value *int) *int {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func cloneOptionalUint32(value *uint32) *uint32 {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func cloneOptionalUint16(value *uint16) *uint16 {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}

func conditionVerdict(
	condition *ovsconfig.Condition,
	health map[string]wanstate.MemberHealth,
) wanstate.Health {
	member := health[condition.ConnectionID()]

	switch condition.Family {
	case ovsconfig.ConditionFamilyIPv4:
		return member.V4Verdict
	case ovsconfig.ConditionFamilyIPv6:
		return member.V6Verdict
	case ovsconfig.ConditionFamilyAny:
		return member.Verdict
	default:
		return member.Verdict
	}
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
