package firewall

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const policySetPrefix = "mwan_policy_"

var (
	errDuplicatePolicy             = errors.New("duplicate steering policy")
	errPolicyConnectionUnavailable = errors.New("selects an unavailable connection")
	errPolicyIPv4Unavailable       = errors.New(
		"selects IPv4 traffic for a connection without IPv4",
	)
	errPolicyPortProtocol = errors.New("source-port and destination-port require protocol")
	errPolicyProtocol     = errors.New("invalid protocol")
	errPolicySource       = errors.New("invalid source-address")
	errPolicyDestination  = errors.New("invalid destination-prefix")
	errPolicyFamily       = errors.New(
		"source-address and destination-prefix must share an address family",
	)
)

// Policy selects a WAN for new flows that match every configured
// condition. For example, a policy can assign UDP traffic to port 28417
// on 203.0.113.41 to isp-b.
type Policy struct {
	Name                string
	ConnectionID        string
	ProviderInterface   string
	Protocol            string
	SourceAddresses     []netip.Addr
	SourcePort          uint16
	DestinationPort     uint16
	DestinationPrefixes []netip.Prefix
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

		if !c.forwardsIPv4(policy.ProviderInterface) && policy.matchesFamily(true) {
			return fmt.Errorf("steering policy %q: %w", policy.Name, errPolicyIPv4Unavailable)
		}
	}

	return nil
}

func (policy Policy) validateMatch() error {
	if policy.Protocol == "" && (policy.SourcePort != 0 || policy.DestinationPort != 0) {
		return errPolicyPortProtocol
	}

	if policy.Protocol != "" && policy.Protocol != protocolTCP && policy.Protocol != protocolUDP {
		slog.Warn("invalid steering policy protocol", "protocol", policy.Protocol)

		return fmt.Errorf("%w %q", errPolicyProtocol, policy.Protocol)
	}

	for _, address := range policy.SourceAddresses {
		if !address.IsValid() || address.Is4In6() || address.Zone() != "" {
			slog.Warn("invalid steering policy source address", "address", address)

			return fmt.Errorf("%w %q", errPolicySource, address)
		}
	}

	for _, prefix := range policy.DestinationPrefixes {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			slog.Warn("invalid steering policy destination prefix", "prefix", prefix)

			return fmt.Errorf("%w %q", errPolicyDestination, prefix)
		}
	}

	if !policy.matchesFamily(true) && !policy.matchesFamily(false) {
		return errPolicyFamily
	}

	return nil
}

func (policy Policy) matchesFamily(ipv4 bool) bool {
	sources := len(policy.SourceAddresses) == 0 ||
		slices.ContainsFunc(
			policy.SourceAddresses,
			func(address netip.Addr) bool {
				return address.Is4() == ipv4
			},
		)
	destinations := len(policy.DestinationPrefixes) == 0 ||
		slices.ContainsFunc(
			policy.DestinationPrefixes,
			func(prefix netip.Prefix) bool {
				return prefix.Addr().Is4() == ipv4
			},
		)

	return sources && destinations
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
		var namedSet bool

		for _, family := range []Family{IPv4, IPv6} {
			if !policy.matchesFamily(family == IPv4) {
				continue
			}

			set := policy.destinationSet(family)
			if namedSet {
				set.Name = ""
			}

			if set.Name != "" && len(set.Elements) != 0 {
				sets = append(sets, set)
				namedSet = true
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
		Table:   mangleTable(),
		Name:    policySetPrefix + policy.Name + "_v6",
		KeyType: "ipv6_addr",
	}
	if family == IPv4 {
		set.Name = policySetPrefix + policy.Name + "_v4"
		set.KeyType = "ipv4_addr"
	}

	for _, prefix := range policy.DestinationPrefixes {
		if prefix.Addr().Is4() == (family == IPv4) {
			set.Elements = append(set.Elements, prefix.Masked())
		}
	}

	return set
}

func (policy Policy) markRule(internal string, family Family, set Set, mark uint32) Rule {
	header := "ip6"
	if family == IPv4 {
		header = "ip"
	}

	parts := []string{"iifname " + internal, "meta nfproto " + string(family)}
	var sources []string

	for _, address := range policy.SourceAddresses {
		if address.Is4() == (family == IPv4) {
			sources = append(sources, address.String())
		}
	}

	if len(sources) != 0 {
		parts = append(parts, header+" saddr "+policyValues(sources))
	}

	if match := policyDestinations(set); match != "" {
		parts = append(parts, header+" daddr "+match)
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

func policyDestinations(set Set) string {
	if len(set.Elements) == 0 {
		return ""
	}

	if set.Name != "" {
		return "@" + set.Name
	}

	prefixes := make([]string, 0, len(set.Elements))
	for _, prefix := range set.Elements {
		prefixes = append(prefixes, prefix.String())
	}

	return policyValues(prefixes)
}

func policyValues(values []string) string {
	if len(values) == 1 {
		return values[0]
	}

	return "{ " + strings.Join(values, ", ") + " }"
}
