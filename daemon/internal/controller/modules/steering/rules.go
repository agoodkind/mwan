package steering

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/netif"
)

// hashMode selects how a new connection is assigned to a provider of the active
// tier. The values are the model's hash-mode enumeration, so the string the
// configuration carries is the value this module switches on.
type hashMode string

const (
	// hashModeRandom draws a fresh number per connection.
	hashModeRandom hashMode = "random"
	// hashModeSource derives the assignment from the source address, so one
	// internal host keeps using one provider.
	hashModeSource hashMode = "source"
	// hashModeSourceDestination derives it from source and destination, so one
	// host spreads across providers but each conversation stays put.
	hashModeSourceDestination hashMode = "source-destination"
)

// balancer is how one rule assigns a mark. A single carrying provider takes the
// immediate form; two or more take the generated form.
type balancer struct {
	// Mark is the single mark every matched connection takes. Meaningful only
	// when Slots is empty.
	Mark uint32
	// Modulus is what the generator divides by, always the length of Slots. It
	// is carried rather than derived so the rule builder never has to widen an
	// int at the point it programs the kernel.
	Modulus uint32
	// Slots maps slot index to mark, one entry per weight unit, in ascending
	// mark order. Ascending order is what makes two reconciles with the same
	// provider set produce the same map, which the hash modes depend on.
	Slots []uint32
}

// steerRule assigns a new-flow mark when DropIface is empty. Otherwise it
// guards provider egress.
type steerRule struct {
	// IifName is the incoming link the rule matches, or empty for no match.
	IifName string
	// Family is unix.NFPROTO_IPV4 or unix.NFPROTO_IPV6 when Source is unset.
	Family uint8
	// Source is the source prefix the rule matches. Its family decides which
	// header offsets the rule reads.
	Source netip.Prefix
	// DSCP is an optional 6-bit IP DSCP value matched on the packet.
	DSCP *uint8
	// Mode is the hash mode the group is configured with.
	Mode hashMode
	// Assign is how the rule picks the mark.
	Assign balancer
	// MatchMark is the packet mark to replace on a new connection. Zero
	// selects an unmarked connection.
	MatchMark uint32
	// DropIface selects a provider egress guard. The guard accepts every
	// family-eligible mark because a priority-50 fallback rule precedes the
	// fwmark policy rules.
	DropIface       string
	AllowedMarks    []uint32
	ReturnTraffic   returnTrafficMatch
	InternalOutputs []string
}

// String formats one steerRule as a readable nftables-like summary for debug
// logs and test failure messages.
//
// Return-traffic guards, provider egress drops, single-mark assignments, and
// multi-slot weighted balancer maps each format with their interface, family,
// and mark constraints. String performs no I/O and never mutates the rule.
//
// For example, a single-provider rule for LAN 10.0.0.0/24 on lan0 renders as:
//
//	iif lan0 saddr 10.0.0.0/24 mark set 100
func (r steerRule) String() string {
	if r.ReturnTraffic != 0 {
		return "iif " + r.IifName + " oif outside " + strings.Join(
			r.InternalOutputs,
			",",
		) + " drop translated IPv6 traffic"
	}

	if r.DropIface != "" {
		marks := make([]string, 0, len(r.AllowedMarks))
		for _, mark := range r.AllowedMarks {
			marks = append(marks, strconv.FormatUint(uint64(mark), 10))
		}

		return "iif " + r.IifName + " oif " + r.DropIface + " family " + r.Source.String() + " mark outside {" + strings.Join(
			marks,
			",",
		) + "} drop"
	}

	var parts []string
	if r.IifName != "" {
		parts = append(parts, "iif "+r.IifName)
	}

	switch {
	case r.Source.IsValid():
		parts = append(parts, "saddr "+r.Source.String())
	case r.Family == unix.NFPROTO_IPV4:
		parts = append(parts, "family ipv4")
	case r.Family == unix.NFPROTO_IPV6:
		parts = append(parts, "family ipv6")
	}

	if r.DSCP != nil {
		parts = append(parts, "dscp "+strconv.FormatUint(uint64(*r.DSCP), 10))
	}

	where := strings.Join(parts, " ")

	if len(r.Assign.Slots) == 0 {
		return where + " mark set " + strconv.FormatUint(uint64(r.Assign.Mark), 10)
	}

	marks := make([]string, 0, len(r.Assign.Slots))
	for _, mark := range r.Assign.Slots {
		marks = append(marks, strconv.FormatUint(uint64(mark), 10))
	}

	return where + " mark set " + string(r.Mode) +
		" mod " + strconv.FormatUint(uint64(r.Assign.Modulus), 10) +
		" map {" + strings.Join(marks, ",") + "}"
}

// ruleInput is everything the rule builder needs for one pass.
type ruleInput struct {
	InternalInterfaces []string
	InternalNetworksV4 []netip.Prefix
	InternalRoutesV6   map[netip.Prefix]netif.CurrentRoute
	Mode               hashMode
	AssignV4           balancer
	AssignV6           balancer
	Members            []Member
	EligibleV4         map[uint32]bool
	EligibleV6         map[uint32]bool
	FilterPolicies     []FilterPolicy
	LearnedRoutes      []bgp.LearnedRoute
}

func shouldAppendMemberRule(hasAssignment, selectionEnabled, eligible bool) bool {
	if selectionEnabled && eligible {
		return false
	}

	if hasAssignment {
		return true
	}

	return !selectionEnabled && eligible
}

// buildRules omits assignments for unavailable families and blocks provider
// egress when a packet has no family-eligible mark.
func buildRules(input ruleInput) []steerRule {
	rules := buildFilterRules(input)

	for _, iface := range input.InternalInterfaces {
		for _, network := range input.InternalNetworksV4 {
			rules = appendAssignments(
				rules,
				input,
				iface,
				network,
				input.AssignV4,
				input.EligibleV4,
			)
		}
	}

	for _, source := range ipv6SteeringSources(input) {
		route, routed := input.InternalRoutesV6[source]
		if !routed || isNPTPrefix(input.Members, source) {
			for _, iface := range input.InternalInterfaces {
				rules = appendAssignments(
					rules,
					input,
					iface,
					source,
					input.AssignV6,
					input.EligibleV6,
				)
			}

			continue
		}

		if len(route.NextHops) > 1 {
			for _, iface := range input.InternalInterfaces {
				if slices.ContainsFunc(
					route.NextHops,
					func(hop netif.RouteNextHop) bool {
						return hop.Dev == iface
					},
				) {
					rules = appendAssignments(
						rules,
						input,
						iface,
						source,
						input.AssignV6,
						input.EligibleV6,
					)
				}
			}

			continue
		}

		if slices.Contains(input.InternalInterfaces, route.Dev) {
			rules = appendAssignments(
				rules,
				input,
				route.Dev,
				source,
				input.AssignV6,
				input.EligibleV6,
			)
		}
	}

	return appendMemberGuards(rules, input)
}

func appendMemberGuards(rules []steerRule, input ruleInput) []steerRule {
	v4Marks := eligibleMarks(input.EligibleV4)

	v6Marks := eligibleMarks(input.EligibleV6)
	for _, member := range input.Members {
		var allowedV4 []uint32
		if input.EligibleV4[member.Mark] {
			allowedV4 = v4Marks
		}

		var allowedV6 []uint32
		if input.EligibleV6[member.Mark] {
			allowedV6 = v6Marks
		}

		for _, iface := range input.InternalInterfaces {
			rules = append(
				rules,
				steerRule{
					IifName:         iface,
					Family:          0,
					Source:          netip.MustParsePrefix("0.0.0.0/0"),
					DSCP:            nil,
					Mode:            "",
					Assign:          balancer{Mark: 0, Modulus: 0, Slots: nil},
					MatchMark:       0,
					DropIface:       member.Iface,
					AllowedMarks:    allowedV4,
					ReturnTraffic:   0,
					InternalOutputs: nil,
				},
				steerRule{
					IifName:         iface,
					Family:          0,
					Source:          netip.MustParsePrefix("::/0"),
					DSCP:            nil,
					Mode:            "",
					Assign:          balancer{Mark: 0, Modulus: 0, Slots: nil},
					MatchMark:       0,
					DropIface:       member.Iface,
					AllowedMarks:    allowedV6,
					ReturnTraffic:   0,
					InternalOutputs: nil,
				},
			)
		}

		rules = appendReturnTrafficGuards(rules, member, input.InternalInterfaces)
	}

	return rules
}

func appendAssignments(
	rules []steerRule,
	input ruleInput,
	iface string,
	source netip.Prefix,
	assign balancer,
	eligible map[uint32]bool,
) []steerRule {
	var rule steerRule

	rule.IifName = iface
	rule.Source = source
	rule.Mode = input.Mode
	rule.Assign = assign

	hasAssignment := assign.Mark != 0 || len(assign.Slots) != 0
	if hasAssignment {
		rules = append(rules, rule)
	}

	for _, member := range input.Members {
		if shouldAppendMemberRule(
			hasAssignment,
			config.ConnectionSelectionEnabled(member.SelectionEnabled),
			eligible[member.Mark],
		) {
			rule.MatchMark = member.Mark
			rules = append(rules, rule)
		}
	}

	return rules
}

func isNPTPrefix(members []Member, source netip.Prefix) bool {
	for _, member := range members {
		policy := member.TranslationV6
		if policy == nil || policy.NPT == nil {
			continue
		}

		if policy.NPT.InternalPrefix.Masked() == source {
			return true
		}
	}

	return false
}

func ipv6SteeringSources(input ruleInput) []netip.Prefix {
	var sources []netip.Prefix

	for _, member := range input.Members {
		if policy := member.TranslationV6; policy != nil && policy.NPT != nil {
			prefix := policy.NPT.InternalPrefix.Masked()
			if prefix.IsValid() && !slices.Contains(sources, prefix) {
				sources = append(sources, prefix)
			}
		}
	}

	for _, network := range slices.SortedFunc(
		maps.Keys(input.InternalRoutesV6),
		netip.Prefix.Compare,
	) {
		if !slices.ContainsFunc(
			sources,
			func(prefix netip.Prefix) bool {
				return prefix.Bits() <= network.Bits() && prefix.Contains(network.Addr())
			},
		) {
			sources = append(sources, network)
		}
	}

	for _, member := range input.Members {
		policy := member.TranslationV6
		if policy == nil || policy.NPT == nil {
			continue
		}

		for _, mapping := range policy.NPT.AddressMappings {
			if mapping.Direction == config.AddressMappingInbound ||
				slices.ContainsFunc(
					sources,
					func(source netip.Prefix) bool { return source.Contains(mapping.Internal) },
				) {
				continue
			}

			sources = append(sources, netip.PrefixFrom(mapping.Internal, mapping.Internal.BitLen()))
		}
	}

	return sources
}

func eligibleMarks(eligible map[uint32]bool) []uint32 {
	marks := make([]uint32, 0, len(eligible))
	for mark, ready := range eligible {
		if ready {
			marks = append(marks, mark)
		}
	}

	slices.Sort(marks)

	return marks
}

// balancerFor returns how the active tier's healthy providers share new
// connections: one slot per weight unit, ordered by ascending mark. ok is false
// when no provider is healthy anywhere, which programs no rules at all rather
// than a mark whose table holds no route.
func balancerFor(members []Member, health netif.HealthStates) (balancer, bool) {
	none := balancer{Mark: 0, Modulus: 0, Slots: nil}
	activeTier, anyHealthy := netif.ActiveTier(tierMembers(members), health)
	if !anyHealthy {
		return none, false
	}

	carrying := make([]Member, 0, len(members))
	for _, member := range members {
		if member.Tier != activeTier || !netif.HealthIsHealthy(health.State(member.Key())) {
			continue
		}

		carrying = append(carrying, member)
	}

	if len(carrying) == 0 {
		return none, false
	}

	slices.SortFunc(
		carrying,
		func(left Member, right Member) int {
			return cmp.Compare(left.Mark, right.Mark)
		},
	)
	if len(carrying) == 1 {
		// One provider takes everything whatever its weight, because there is
		// nothing to divide. This is also the shape the gateway runs in while
		// only the fallback tier is up.
		return balancer{Mark: carrying[0].Mark, Modulus: 0, Slots: nil}, true
	}

	slots := make([]uint32, 0, len(carrying))
	modulus := uint32(0)

	for _, member := range carrying {
		for range member.Weight {
			slots = append(slots, member.Mark)
			modulus++
		}
	}

	return balancer{Mark: 0, Modulus: modulus, Slots: slots}, true
}

// tierMembers projects the configured providers onto the list the shared
// active-tier function reads.
func tierMembers(members []Member) []netif.TierMember {
	tiers := make([]netif.TierMember, 0, len(members))
	for _, member := range members {
		tiers = append(tiers, netif.TierMember{Name: member.Key(), Tier: member.Tier})
	}

	return tiers
}
