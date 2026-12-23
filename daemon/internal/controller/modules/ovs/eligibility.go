package ovs

// OpenFlow compilation uses WAN health and installed state to choose the
// flows and group buckets to install. Consider an entry that requires wan-a
// to be healthy.
//
//   healthy   -> include the entry
//   unhealthy -> omit the entry
//   unknown   -> keep the installed entry if present

import (
	"context"
	"errors"
	"slices"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

var errHealthStore = errors.New("OVS health conditions require a connection health snapshot")

func hasConditions(config ovsconfig.Config) bool {
	if config.OpenFlow == nil {
		return false
	}

	for _, flow := range config.OpenFlow.Flows {
		if flow.Condition != nil {
			return true
		}
	}

	for _, group := range config.OpenFlow.Groups {
		for _, bucket := range group.Buckets {
			if bucket.Condition != nil {
				return true
			}
		}
	}

	return false
}

func compileOpenFlow(
	ctx context.Context,
	config *ovsconfig.OpenFlowConfig,
	ports map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed installedEntries,
) ([]*openflow15.FlowMod, []*openflow15.GroupMod, error) {
	configured, err := compileFlows(ctx, config.Flows, ports)
	if err != nil {
		return nil, nil, err
	}

	flows := activeFlows(config.Flows, configured, health, installed.flows)

	groups, err := compileGroups(ctx, config.Groups, ports)
	if err != nil {
		return nil, nil, err
	}

	allBuckets := allGroupBuckets(groups)
	activeCfg := *config
	activeCfg.Groups = filterActiveGroups(config.Groups, groups, health, installed.groups)

	flows, err = compileNPT(&activeCfg, installed, configured, allBuckets, flows, groups)
	if err != nil {
		return nil, nil, err
	}

	return flows, groups, nil
}

func allGroupBuckets(groups []*openflow15.GroupMod) [][]openflow15.Bucket {
	buckets := make([][]openflow15.Bucket, len(groups))
	for index, group := range groups {
		buckets[index] = slices.Clone(group.Buckets)
	}

	return buckets
}

func filterActiveGroups(
	configured []ovsconfig.Group,
	compiled []*openflow15.GroupMod,
	health map[string]wanstate.MemberHealth,
	installed map[uint32]installedGroup,
) []ovsconfig.Group {
	active := make([]ovsconfig.Group, len(configured))

	for index, group := range compiled {
		cfgGroup := configured[index]
		members := installed[group.GroupId].buckets
		encoded := group.Buckets
		group.Buckets = encoded[:0]
		group.BucketArrayLen = 0

		buckets := make([]ovsconfig.Bucket, 0, len(cfgGroup.Buckets))
		for bucketIndex, bucket := range cfgGroup.Buckets {
			if entryActive(bucket.Condition, health, members[bucket.ID]) {
				group.AddBucket(encoded[bucketIndex])
				buckets = append(buckets, bucket)
			}
		}

		cfgGroup.Buckets = buckets
		active[index] = cfgGroup
	}

	return active
}

func activeFlows(
	rules []ovsconfig.Flow,
	configured []*openflow15.FlowMod,
	health map[string]wanstate.MemberHealth,
	installed map[flowIdentity]flowContents,
) []*openflow15.FlowMod {
	installedCookies := make(map[uint64]bool, len(installed))
	for _, entry := range installed {
		if entry.cookie&mwanFlowMask == mwanFlowCookie {
			installedCookies[entry.cookie] = true
		}
	}

	flows := make([]*openflow15.FlowMod, 1, len(configured))
	flows[0] = configured[0]

	for index, flow := range configured[1:] {
		condition := rules[index].Condition
		if condition == nil {
			flows = append(flows, flow)

			continue
		}

		if entryActive(condition, health, installedCookies[rules[index].Cookie()]) {
			flows = append(flows, flow)
		}
	}

	return flows
}

func entryActive(
	condition *ovsconfig.Condition,
	health map[string]wanstate.MemberHealth,
	installed bool,
) bool {
	if condition == nil {
		return true
	}

	switch health[condition.ConnectionID()].Verdict {
	case wanstate.HealthHealthy:
		return condition.HealthyConnection != ""
	case wanstate.HealthUnhealthy:
		return condition.UnhealthyConnection != ""
	case wanstate.HealthUnknown:
		return installed
	}

	return installed
}
