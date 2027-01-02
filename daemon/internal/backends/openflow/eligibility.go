package openflow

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

	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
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

// CompiledOpenFlow holds the compiled flows, groups, and omitted rule records
// produced from an OpenFlowConfig and installed switch state.
type CompiledOpenFlow = compiledOpenFlow

// HasConditions reports whether config includes any health-conditioned flows
// or group buckets.
//
// What it does:
//  1. Scans configured OpenFlow flows and group buckets
//     for a non-nil condition block.
//
// Example:
//
//	flow with healthy condition -> true
func HasConditions(config ovsconfig.Config) bool {
	return hasConditions(config)
}

func compileOpenFlow(
	ctx context.Context,
	parser ovs.FlowParser,
	config *ovsconfig.OpenFlowConfig,
	ports map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed *installedEntries,
) ([]*openflow15.FlowMod, []*openflow15.GroupMod, []ovs.OmittedRule, error) {
	return compileOpenFlowWithTraps(ctx, parser, config, ports, health, installed, nil)
}

type compiledOpenFlow struct {
	flows            []*openflow15.FlowMod
	groups           []*openflow15.GroupMod
	configuredFlows  []*openflow15.FlowMod
	allBuckets       [][]openflow15.Bucket
	preservedBuckets map[int][]openflow15.Bucket
	effectiveOmitted []ovs.OmittedRule
}

func compileOpenFlowWithTraps(
	ctx context.Context,
	parser ovs.FlowParser,
	config *ovsconfig.OpenFlowConfig,
	ports map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed *installedEntries,
	traps []packettrap.Trap,
) ([]*openflow15.FlowMod, []*openflow15.GroupMod, []ovs.OmittedRule, error) {
	compiled, err := compileOpenFlowForSwitch(ctx, parser, config, ports, health, installed, traps)
	if err != nil {
		return nil, nil, nil, err
	}

	return compiled.flows, compiled.groups, compiled.effectiveOmitted, nil
}

func compileOpenFlowForSwitch(
	ctx context.Context,
	parser ovs.FlowParser,
	config *ovsconfig.OpenFlowConfig,
	ports map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed *installedEntries,
	traps []packettrap.Trap,
) (compiledOpenFlow, error) {
	var empty compiledOpenFlow
	if installed == nil {
		installed = new(installedEntries)
	}

	configured, err := compileFlows(ctx, parser, config.Flows, ports)
	if err != nil {
		return empty, err
	}

	flows := activeFlows(config.Flows, configured, health, installed.flows)

	groups, err := compileGroups(ctx, parser, config.Groups, ports)
	if err != nil {
		return empty, err
	}

	allBuckets := allGroupBuckets(groups)
	activeCfg := *config
	activeCfg.Groups = filterActiveGroups(config.Groups, groups, health, installed.groups)

	preservedBuckets, effectiveOmitted, err := preservePendingEntries(
		parser,
		installed,
		config.Groups,
	)
	if err != nil {
		return empty, err
	}

	flows, err = compileNPT(
		parser,
		&activeCfg,
		*installed,
		configured,
		allBuckets,
		flows,
		groups,
		traps,
		ports,
	)
	if err != nil {
		return empty, err
	}

	for groupIndex, buckets := range preservedBuckets {
		for _, bucket := range buckets {
			groups[groupIndex].AddBucket(bucket)
		}

		if pos := installed.groups[groups[groupIndex].GroupId].bucketPos; len(pos) > 0 {
			orderBucketsByInstalledPos(groups[groupIndex].Buckets, pos)
		}

		if err := updateGroupWireSize(groups[groupIndex]); err != nil {
			return empty, err
		}
	}

	return compiledOpenFlow{
		flows:            flows,
		groups:           groups,
		configuredFlows:  configured,
		allBuckets:       allBuckets,
		preservedBuckets: preservedBuckets,
		effectiveOmitted: effectiveOmitted,
	}, nil
}

func orderBucketsByInstalledPos(buckets []openflow15.Bucket, pos map[uint32]int) {
	slices.SortStableFunc(
		buckets,
		func(left, right openflow15.Bucket) int {
			leftPos, leftKnown := pos[left.BucketId]
			rightPos, rightKnown := pos[right.BucketId]
			if !leftKnown && !rightKnown {
				return 0
			}

			if !leftKnown {
				return 1
			}

			if !rightKnown {
				return -1
			}

			return leftPos - rightPos
		},
	)
}

func preservePendingEntries(
	parser ovs.FlowParser,
	installed *installedEntries,
	configuredGroups []ovsconfig.Group,
) (map[int][]openflow15.Bucket, []ovs.OmittedRule, error) {
	if len(installed.omitted) == 0 {
		return nil, nil, nil
	}

	if installed.preservedFlows == nil {
		installed.preservedFlows = make(map[flowIdentity]bool)
	}

	groupIndexByID := make(map[uint32]int, len(configuredGroups))
	for index, group := range configuredGroups {
		groupIndexByID[group.ID] = index
	}

	var (
		preservedBuckets map[int][]openflow15.Bucket
		effectiveOmitted []ovs.OmittedRule
		helperTables     []uint8
	)

	for _, omitted := range installed.omitted {
		if omitted.State != ovs.LiveValuePending {
			effectiveOmitted = append(effectiveOmitted, omitted)

			continue
		}

		switch {
		case omitted.IsBucket:
			groupIndex, decoded, actionData, kept, err := preservePendingBucket(
				installed,
				groupIndexByID,
				omitted,
			)
			if err != nil {
				return nil, nil, err
			}

			if !kept {
				effectiveOmitted = append(effectiveOmitted, omitted)

				continue
			}

			if preservedBuckets == nil {
				preservedBuckets = make(map[int][]openflow15.Bucket)
			}

			preservedBuckets[groupIndex] = append(preservedBuckets[groupIndex], decoded)
			helperTables = appendReferencedTables(parser, helperTables, actionData, true)
		case !omitted.IsMapping && omitted.FlowCookie != 0:
			var kept bool
			helperTables, kept = preservePendingFlow(
				parser,
				installed,
				omitted.FlowCookie,
				omitted.FlowTable,
				helperTables,
			)
			if !kept {
				effectiveOmitted = append(effectiveOmitted, omitted)
			}
		default:
			effectiveOmitted = append(effectiveOmitted, omitted)
		}
	}

	preserveHelperTables(parser, installed, helperTables)

	return preservedBuckets, effectiveOmitted, nil
}

func preservePendingBucket(
	installed *installedEntries,
	groupIndexByID map[uint32]int,
	omitted ovs.OmittedRule,
) (int, openflow15.Bucket, []byte, bool, error) {
	var empty openflow15.Bucket

	groupIndex, hasGroup := groupIndexByID[omitted.GroupID]
	if !hasGroup {
		return 0, empty, nil, false, nil
	}

	managedID, idErr := managedGroupID(omitted.GroupID)
	if idErr != nil {
		return 0, empty, nil, false, idErr
	}

	installedGrp, exists := installed.groups[managedID]
	rawBucket, hasBucket := installedGrp.bucketWire[omitted.BucketID]
	if !exists || !hasBucket {
		return 0, empty, nil, false, nil
	}

	decoded, actionData, decodeErr := decodeInstalledBucket(rawBucket)
	if decodeErr != nil {
		return 0, empty, nil, false, decodeErr
	}

	return groupIndex, decoded, actionData, true, nil
}

func preservePendingFlow(
	parser ovs.FlowParser,
	installed *installedEntries,
	flowCookie uint64,
	flowTable uint8,
	helperTables []uint8,
) ([]uint8, bool) {
	found := false

	for flowID, entry := range installed.flows {
		if entry.cookie != flowCookie || flowID.table != flowTable {
			continue
		}

		found = true
		installed.preservedFlows[flowID] = true
		installed.references[flowID.table] = 1
		helperTables = appendReferencedTables(
			parser,
			helperTables,
			[]byte(entry.instructions),
			false,
		)
	}

	return helperTables, found
}

func appendReferencedTables(
	parser ovs.FlowParser,
	tables []uint8,
	data []byte,
	bucket bool,
) []uint8 {
	if len(data) == 0 {
		return tables
	}

	var refs [256]byte
	if _, err := parser.InspectActions(data, bucket, &refs); err != nil {
		return tables
	}

	for table, seen := range refs {
		if seen != 0 {
			tables = append(tables, uint8(table))
		}
	}

	return tables
}

func preserveHelperTables(parser ovs.FlowParser, installed *installedEntries, queue []uint8) {
	if len(queue) == 0 {
		return
	}

	visited := make(map[uint8]bool, len(queue))
	for len(queue) > 0 {
		table := queue[0]
		queue = queue[1:]
		if visited[table] {
			continue
		}

		visited[table] = true
		installed.references[table] = 1

		for id, entry := range installed.flows {
			if id.table != table || entry.cookie != mwanFlowCookie {
				continue
			}

			installed.preservedFlows[id] = true
			queue = appendReferencedTables(parser, queue, []byte(entry.instructions), false)
		}
	}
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

	flows := make([]*openflow15.FlowMod, 0, len(configured))

	for index, flow := range configured {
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

func entryActive(
	condition *ovsconfig.Condition,
	health map[string]wanstate.MemberHealth,
	installed bool,
) bool {
	if condition == nil {
		return true
	}

	switch conditionVerdict(condition, health) {
	case wanstate.HealthHealthy:
		return condition.HealthyConnection != ""
	case wanstate.HealthUnhealthy:
		return condition.UnhealthyConnection != ""
	case wanstate.HealthUnknown:
		return installed
	}

	return installed
}
