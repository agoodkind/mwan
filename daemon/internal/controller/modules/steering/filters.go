package steering

// Filter rules in inet mwan_steer match BGP communities, DSCP values, or
// ingress interfaces from steering-group policies.
//
// Filter rules run in prerouting before the default weighted balancer so
// matching new flows receive the target WAN's firewall mark first while
// unmarked flows fall through to the active tier balancer. If the target
// member is unhealthy or not ready for an address family, filter rules for
// that family are omitted so matching packets fall through to the balancer.
//
// Example: a policy targeting connection "isp-a" with community "65000:1"
// expands one source-prefix mark rule per learned internal BGP route carrying
// community 65000:1, and withdraws those rules when the route is withdrawn.

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/bgpsession"
)

const maxDSCP uint8 = 63

var (
	errFilterConnectionRequired = errors.New("steering: filter policy connection-id is required")
	errFilterMatchRequired      = errors.New("steering: filter policy requires a match field")
	errFilterBothCommunities    = errors.New(
		"steering: filter policy cannot specify both community and large-community",
	)
	errFilterInvalidCommunity      = errors.New("steering: filter policy invalid community")
	errFilterInvalidLargeCommunity = errors.New("steering: filter policy invalid large-community")
	errFilterDSCPOutOfRange        = errors.New("steering: filter policy dscp exceeds 63")
)

// FilterPolicy defines one kernel inet mwan_steer filter policy from
// steering-group/policy.
type FilterPolicy struct {
	Name           string
	ConnectionID   string
	Community      string
	LargeCommunity string
	DSCP           *uint8
	InInterface    string
}

func validateFilterPolicies(policies []FilterPolicy) error {
	for idx, policy := range policies {
		if policy.ConnectionID == "" {
			return fmt.Errorf("%w: policy[%d] (%s)", errFilterConnectionRequired, idx, policy.Name)
		}

		if policy.Community == "" &&
			policy.LargeCommunity == "" &&
			policy.DSCP == nil &&
			policy.InInterface == "" {
			return fmt.Errorf("%w: policy[%d] (%s)", errFilterMatchRequired, idx, policy.Name)
		}

		if policy.Community != "" && policy.LargeCommunity != "" {
			return fmt.Errorf("%w: policy[%d] (%s)", errFilterBothCommunities, idx, policy.Name)
		}

		if policy.Community != "" {
			if _, ok := bgpsession.ParseCommunity(policy.Community); !ok {
				slog.Warn(
					"steering: invalid filter policy community",
					"community",
					policy.Community,
				)

				return fmt.Errorf(
					"%w: policy[%d] (%s) %q",
					errFilterInvalidCommunity,
					idx,
					policy.Name,
					policy.Community,
				)
			}
		}

		if policy.LargeCommunity != "" {
			if _, ok := bgpsession.ParseLargeCommunity(policy.LargeCommunity); !ok {
				slog.Warn(
					"steering: invalid filter policy large-community",
					"large_community",
					policy.LargeCommunity,
				)

				return fmt.Errorf(
					"%w: policy[%d] (%s) %q",
					errFilterInvalidLargeCommunity,
					idx,
					policy.Name,
					policy.LargeCommunity,
				)
			}
		}

		if policy.DSCP != nil && *policy.DSCP > maxDSCP {
			slog.Warn("steering: invalid filter policy dscp", "dscp", *policy.DSCP)

			return fmt.Errorf(
				"%w: policy[%d] (%s) %d",
				errFilterDSCPOutOfRange,
				idx,
				policy.Name,
				*policy.DSCP,
			)
		}
	}

	return nil
}

func buildFilterRules(input ruleInput) []steerRule {
	if len(input.FilterPolicies) == 0 {
		return nil
	}

	membersByID := make(map[string]Member, len(input.Members))
	for _, member := range input.Members {
		membersByID[member.Key()] = member
	}

	var rules []steerRule

	for _, policy := range input.FilterPolicies {
		target, found := membersByID[policy.ConnectionID]
		if !found {
			continue
		}

		ifaces := input.InternalInterfaces
		if policy.InInterface != "" {
			ifaces = []string{policy.InInterface}
		}

		if policy.Community != "" || policy.LargeCommunity != "" {
			rules = appendCommunityFilterRules(rules, input, policy, target, ifaces)

			continue
		}

		rules = appendFamilyFilterRules(rules, input, policy, target, ifaces)
	}

	return rules
}

func appendCommunityFilterRules(
	rules []steerRule,
	input ruleInput,
	policy FilterPolicy,
	target Member,
	ifaces []string,
) []steerRule {
	var wantCommunity bgp.Community
	if policy.Community != "" {
		parsed, ok := bgpsession.ParseCommunity(policy.Community)
		if !ok {
			return rules
		}

		wantCommunity = parsed
	}

	var wantLargeCommunity bgp.LargeCommunity
	if policy.LargeCommunity != "" {
		parsed, ok := bgpsession.ParseLargeCommunity(policy.LargeCommunity)
		if !ok {
			return rules
		}

		wantLargeCommunity = parsed
	}

	seen := make(map[netip.Prefix]bool)

	for _, route := range input.LearnedRoutes {
		if policy.Community != "" && !slices.Contains(route.Communities, wantCommunity) {
			continue
		}

		if policy.LargeCommunity != "" &&
			!slices.Contains(route.LargeCommunities, wantLargeCommunity) {
			continue
		}

		prefix := route.Prefix.Masked()
		if !prefix.IsValid() || seen[prefix] {
			continue
		}

		family, eligible := filterPrefixFamily(prefix, target.Mark, input)
		if !eligible {
			continue
		}

		seen[prefix] = true

		for _, iface := range ifaces {
			rules = append(
				rules,
				steerRule{
					IifName:         iface,
					Family:          family,
					Source:          prefix,
					DSCP:            cloneUint8Ptr(policy.DSCP),
					Mode:            "",
					Assign:          balancer{Mark: target.Mark, Modulus: 0, Slots: nil},
					MatchMark:       0,
					DropIface:       "",
					AllowedMarks:    nil,
					ReturnTraffic:   0,
					InternalOutputs: nil,
				},
			)
		}
	}

	return rules
}

func appendFamilyFilterRules(
	rules []steerRule,
	input ruleInput,
	policy FilterPolicy,
	target Member,
	ifaces []string,
) []steerRule {
	families := []struct {
		proto    uint8
		eligible bool
	}{
		{proto: unix.NFPROTO_IPV4, eligible: input.EligibleV4[target.Mark]},
		{proto: unix.NFPROTO_IPV6, eligible: input.EligibleV6[target.Mark]},
	}

	for _, family := range families {
		if !family.eligible {
			continue
		}

		for _, iface := range ifaces {
			rules = append(
				rules,
				steerRule{
					IifName:         iface,
					Family:          family.proto,
					Source:          netip.Prefix{},
					DSCP:            cloneUint8Ptr(policy.DSCP),
					Mode:            "",
					Assign:          balancer{Mark: target.Mark, Modulus: 0, Slots: nil},
					MatchMark:       0,
					DropIface:       "",
					AllowedMarks:    nil,
					ReturnTraffic:   0,
					InternalOutputs: nil,
				},
			)
		}
	}

	return rules
}

func filterPrefixFamily(prefix netip.Prefix, mark uint32, input ruleInput) (uint8, bool) {
	if prefix.Addr().Is4() {
		return unix.NFPROTO_IPV4, input.EligibleV4[mark]
	}

	return unix.NFPROTO_IPV6, input.EligibleV6[mark]
}

func cloneUint8Ptr(value *uint8) *uint8 {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}
