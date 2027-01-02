package firewall

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"goodkind.io/mwan/core/bgpsession"
)

// PolicySetPrefix is the name prefix for managed nftables policy sets.
const PolicySetPrefix = "mwan_policy_"

var (
	errDuplicatePolicy             = errors.New("duplicate steering policy")
	errPolicyConnectionUnavailable = errors.New("selects an unavailable connection")
	errPolicyIPv4Unavailable       = errors.New(
		"selects IPv4 traffic for a connection without IPv4",
	)
	errPolicyIPv6Unavailable = errors.New(
		"selects IPv6 traffic for a connection without IPv6",
	)
	errPolicyMatchRequired = errors.New("requires at least one match field")
	errPolicyPortProtocol  = errors.New("source-port and destination-port require protocol")
	errPolicyProtocol      = errors.New("invalid protocol")
	errPolicySource        = errors.New("invalid source-address")
	errPolicyDestination   = errors.New("invalid destination-prefix")
	errPolicyFamily        = errors.New(
		"source-address and destination-prefix must use one address family",
	)
	errPolicyBothCommunities = errors.New("cannot specify both community and large-community")
	errPolicyMixedFields     = errors.New(
		"cannot mix firewall L4/address fields with steering filter fields",
	)
	errPolicyCommunity      = errors.New("invalid community")
	errPolicyLargeCommunity = errors.New("invalid large-community")
	errPolicyDSCPOutOfRange = errors.New("dscp must be between 0 and 63")
)

// Policy selects a WAN for new flows that match every configured
// condition. For example, a policy can assign UDP traffic to port 28417
// on 203.0.113.41 to isp-b, or pin flows from learned BGP routes tagged
// with community 65000:1 to isp-a.
type Policy struct {
	Name                string
	ConnectionID        string
	ProviderInterface   string
	WANFamilies         []Family
	Protocol            string
	SourceAddresses     []netip.Addr
	SourcePort          uint16
	DestinationPort     uint16
	DestinationPrefixes []netip.Prefix
	Community           string
	LargeCommunity      string
	DSCP                *uint8
	InInterface         string
}

// IsSteeringFilter reports whether policy belongs to inet mwan_steer.
//
// Policies that set community, large-community, dscp, or in-interface are
// compiled by the steering module instead of the firewall mangle table.
//
// Example:
//
//	A policy with Community "65000:1" returns true, while a policy with
//	Protocol "udp" and DestinationPort 53 returns false.
func (policy Policy) IsSteeringFilter() bool {
	return policy.Community != "" ||
		policy.LargeCommunity != "" ||
		policy.DSCP != nil ||
		policy.InInterface != ""
}

func (policy Policy) hasFirewallMatch() bool {
	return policy.Protocol != "" ||
		policy.SourcePort != 0 ||
		policy.DestinationPort != 0 ||
		len(policy.SourceAddresses) != 0 ||
		len(policy.DestinationPrefixes) != 0
}

func (c Config) validatePolicies(providers map[string]bool) error {
	names := make(map[string]bool, len(c.Policies))
	for _, policy := range c.Policies {
		if err := validSetName(policy.Name); err != nil {
			return err
		}

		if names[policy.Name] {
			return fmt.Errorf("%w %q", errDuplicatePolicy, policy.Name)
		}

		names[policy.Name] = true
		if policy.ConnectionID == "" || !providers[policy.ProviderInterface] {
			return fmt.Errorf(
				"steering policy %q %w %q",
				policy.Name,
				errPolicyConnectionUnavailable,
				policy.ConnectionID,
			)
		}

		if err := policy.validateMatch(); err != nil {
			slog.Warn("invalid steering policy", "name", policy.Name, "err", err)

			return fmt.Errorf("steering policy %q: %w", policy.Name, err)
		}

		family := policy.addressFamily()
		if family == IPv4 && !policy.supportsFamily(c, IPv4) {
			return fmt.Errorf("steering policy %q: %w", policy.Name, errPolicyIPv4Unavailable)
		}

		if family == IPv6 && !policy.supportsFamily(c, IPv6) {
			return fmt.Errorf("steering policy %q: %w", policy.Name, errPolicyIPv6Unavailable)
		}
	}

	return nil
}

func (policy Policy) validateMatch() error {
	isFilter := policy.IsSteeringFilter()
	hasFirewall := policy.hasFirewallMatch()
	if isFilter && hasFirewall {
		return errPolicyMixedFields
	}

	if isFilter {
		return policy.validateSteeringFilter()
	}

	if policy.Protocol == "" && (policy.SourcePort != 0 || policy.DestinationPort != 0) {
		return errPolicyPortProtocol
	}

	if policy.Protocol != "" && policy.Protocol != protocolTCP && policy.Protocol != protocolUDP {
		slog.Warn("invalid steering policy protocol", "protocol", policy.Protocol)

		return fmt.Errorf("%w %q", errPolicyProtocol, policy.Protocol)
	}

	family := policy.addressFamily()
	if policy.Protocol == "" && family == "" {
		return errPolicyMatchRequired
	}

	for _, address := range policy.SourceAddresses {
		if !address.IsValid() || address.Is4In6() || address.Zone() != "" {
			slog.Warn("invalid steering policy source address", "address", address)

			return fmt.Errorf("%w %q", errPolicySource, address)
		}

		if address.Is4() != (family == IPv4) {
			return errPolicyFamily
		}
	}

	for _, prefix := range policy.DestinationPrefixes {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			slog.Warn("invalid steering policy destination prefix", "prefix", prefix)

			return fmt.Errorf("%w %q", errPolicyDestination, prefix)
		}

		if familyOf(prefix) != family {
			return errPolicyFamily
		}
	}

	return nil
}

func (policy Policy) validateSteeringFilter() error {
	if policy.Community != "" && policy.LargeCommunity != "" {
		return errPolicyBothCommunities
	}

	if policy.Community != "" {
		if _, ok := bgpsession.ParseCommunity(policy.Community); !ok {
			slog.Warn("invalid steering policy community", "community", policy.Community)

			return fmt.Errorf("%w %q", errPolicyCommunity, policy.Community)
		}
	}

	if policy.LargeCommunity != "" {
		if _, ok := bgpsession.ParseLargeCommunity(policy.LargeCommunity); !ok {
			slog.Warn(
				"invalid steering policy large-community",
				"large_community",
				policy.LargeCommunity,
			)

			return fmt.Errorf("%w %q", errPolicyLargeCommunity, policy.LargeCommunity)
		}
	}

	if policy.DSCP != nil && *policy.DSCP > maxDSCP {
		slog.Warn("invalid steering policy dscp", "dscp", *policy.DSCP)

		return fmt.Errorf("%w: %d", errPolicyDSCPOutOfRange, *policy.DSCP)
	}

	if policy.InInterface != "" {
		if err := validInterface(policy.InInterface); err != nil {
			return fmt.Errorf("in-interface: %w", err)
		}
	}

	return nil
}

func (policy Policy) addressFamily() Family {
	if len(policy.SourceAddresses) != 0 {
		if policy.SourceAddresses[0].Is4() {
			return IPv4
		}

		return IPv6
	}

	if len(policy.DestinationPrefixes) != 0 {
		return familyOf(policy.DestinationPrefixes[0])
	}

	return ""
}

func (policy Policy) supportsFamily(config Config, family Family) bool {
	if policy.WANFamilies != nil {
		return slices.Contains(policy.WANFamilies, family)
	}

	return config.forwardsFamily(policy.ProviderInterface, family)
}

func compilePolicies(config Config) ([]Rule, []Set) {
	interfaces := slices.Clone(config.InternalInterfaces)
	slices.Sort(interfaces)

	names := make([]string, 0, len(interfaces))
	for _, iface := range interfaces {
		names = append(names, strconv.Quote(iface))
	}

	internal := policyValues(names)
	marks := make(map[string]uint32, len(config.Providers))

	for _, provider := range config.Providers {
		marks[provider.Interface] = provider.Mark
	}

	var rules []Rule
	var sets []Set

	for _, policy := range config.Policies {
		if policy.IsSteeringFilter() {
			continue
		}

		matchFamily := policy.addressFamily()

		for _, family := range []Family{IPv4, IPv6} {
			if matchFamily != "" && matchFamily != family {
				continue
			}

			if !policy.supportsFamily(config, family) {
				continue
			}

			set := policy.destinationSet(family)
			if len(set.Elements) != 0 {
				sets = append(sets, set)
			}

			rules = append(
				rules,
				policy.markRule(internal, family, set, marks[policy.ProviderInterface]),
			)
		}
	}

	return rules, sets
}

func (policy Policy) destinationSet(family Family) Set {
	set := Set{
		Table:    mangleTable(),
		Name:     PolicySetPrefix + policy.Name + "_v6",
		KeyType:  "ipv6_addr",
		Elements: nil,
	}
	if family == IPv4 {
		set.Name = PolicySetPrefix + policy.Name + "_v4"
		set.KeyType = "ipv4_addr"
	}

	for _, prefix := range policy.DestinationPrefixes {
		set.Elements = append(set.Elements, prefix.Masked())
	}

	return set
}

func (policy Policy) markRule(internal string, family Family, set Set, mark uint32) Rule {
	header := familyIPv6Table
	if family == IPv4 {
		header = familyIPv4Table
	}

	parts := []string{"iifname " + internal, "meta nfproto " + string(family)}
	sources := make([]string, 0, len(policy.SourceAddresses))

	for _, address := range policy.SourceAddresses {
		sources = append(sources, address.String())
	}

	if len(sources) != 0 {
		parts = append(parts, header+" saddr "+policyValues(sources))
	}

	if len(set.Elements) != 0 {
		parts = append(parts, header+" daddr @"+set.Name)
	}

	if policy.Protocol != "" {
		parts = append(parts, "meta l4proto "+policy.Protocol)
	}

	if policy.SourcePort != 0 {
		parts = append(parts, policy.Protocol+" sport "+strconv.Itoa(int(policy.SourcePort)))
	}

	if policy.DestinationPort != 0 {
		parts = append(parts, policy.Protocol+" dport "+strconv.Itoa(int(policy.DestinationPort)))
	}

	parts = append(parts, "ct state new", "meta mark set "+strconv.FormatUint(uint64(mark), 10))

	return newRule(
		PurposePolicyMark,
		ruleScope(policy.Name, string(family)),
		ActionMark,
		strings.Join(parts, " "),
	).marked(
		mark,
	)
}

func policyValues(values []string) string {
	if len(values) == 1 {
		return values[0]
	}

	return "{ " + strings.Join(values, ", ") + " }"
}
