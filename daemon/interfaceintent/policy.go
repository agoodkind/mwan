package interfaceintent

import (
	"net/netip"

	"goodkind.io/mwan/daemon/connectionid"
)

// PolicyFamilyIPv4 and PolicyFamilyIPv6 identify rule address families.
const (
	PolicyFamilyIPv4 = "ipv4"
	PolicyFamilyIPv6 = "ipv6"
)

// PolicyRuleKind selects a firewall mark or source prefix match.
type PolicyRuleKind string

const (
	// PolicyRuleFwmark selects a provider firewall mark match.
	PolicyRuleFwmark PolicyRuleKind = "fwmark"
	// PolicyRuleSource selects a provider source prefix match.
	PolicyRuleSource PolicyRuleKind = "source"
)

// PolicySourceKind classifies a source selector as absent, configured, or
// runtime.
type PolicySourceKind string

const (
	// PolicySourceNone indicates that the rule has no source selector.
	PolicySourceNone PolicySourceKind = "none"
	// PolicySourceConfigured identifies a configured source selector.
	PolicySourceConfigured PolicySourceKind = "configured"
	// PolicySourceRuntime identifies a source selector read from translation state.
	PolicySourceRuntime PolicySourceKind = "runtime"
)

// PolicyCondition defines a prerequisite for installing a provider rule.
type PolicyCondition string

const (
	// PolicyConditionTranslation requires the family's translation readiness flag.
	PolicyConditionTranslation PolicyCondition = "translation-ready"
	// PolicyConditionGateway requires a nonempty default gateway for the
	// rule's family.
	PolicyConditionGateway PolicyCondition = "default-gateway-discovered"
	// PolicyConditionHealth requires a healthy provider state.
	PolicyConditionHealth PolicyCondition = "provider-healthy"
	// PolicyConditionSourcePrefix requires a valid external prefix in
	// NPTv6 translation state.
	PolicyConditionSourcePrefix PolicyCondition = "translated-source-published"
)

// PolicySource classifies a source selector and stores its configured prefix.
type PolicySource struct {
	Kind   PolicySourceKind
	Prefix netip.Prefix
}

// IPv4PolicySource converts an IPv4 address string to a configured host
// prefix selector.
//
// Empty input selects PolicySourceNone. Nonempty invalid input selects
// PolicySourceConfigured with an invalid Prefix so callers detect the
// missing address during rule generation.
//
// Example:
//
//	Source address "192.0.2.10" becomes a PolicySource with kind
//	"configured" and prefix 192.0.2.10/32.
func IPv4PolicySource(address string) *PolicySource {
	if address == "" {
		return &PolicySource{Kind: PolicySourceNone, Prefix: netip.Prefix{}}
	}

	source := PolicySource{Kind: PolicySourceConfigured, Prefix: netip.Prefix{}}
	if parsed, err := netip.ParseAddr(address); err == nil {
		source.Prefix = netip.PrefixFrom(parsed, parsed.BitLen())
	}

	return &source
}

// IPv6PolicySource builds an IPv6 source selector from translation settings.
//
// Disabled prefix translation returns PolicySourceNone. Configured external
// prefixes return a masked configured prefix, and unconfigured external
// prefixes return PolicySourceRuntime for delegated lookup.
//
// Example:
//
//	Delegated NPTv6 with externalConfigured set to false returns a
//	PolicySource with kind "runtime" and an empty prefix.
func IPv6PolicySource(
	prefixTranslation bool,
	externalConfigured bool,
	external netip.Prefix,
) *PolicySource {
	if !prefixTranslation {
		return &PolicySource{Kind: PolicySourceNone, Prefix: netip.Prefix{}}
	}

	if externalConfigured {
		return &PolicySource{Kind: PolicySourceConfigured, Prefix: external.Masked()}
	}

	return &PolicySource{Kind: PolicySourceRuntime, Prefix: netip.Prefix{}}
}

// PolicyProvider stores a provider's routing table, mark, priorities, and
// family selectors. A nil IPv4 or IPv6 disables rule generation for that
// family.
type PolicyProvider struct {
	ConnectionID   connectionid.ID
	TableID        int
	Mark           uint32
	MarkPriority   int
	SourcePriority int
	IPv4           *PolicySource
	IPv6           *PolicySource
}

// NewPolicyProvider creates provider policy input from configuration.
//
// Configuration loading calls NewPolicyProvider to build the per-family
// source selectors and routing table metadata used by policy rule
// generation.
//
// Example:
//
//	Provider isp1 with table 100 and mark 0x100 builds a PolicyProvider
//	that routes marked packets through table 100.
func NewPolicyProvider(
	connID connectionid.ID,
	tableID int,
	mark uint32,
	markPriority int,
	sourcePriority int,
	ipv4Configured bool,
	ipv4Address string,
	ipv6Configured bool,
	prefixTranslation bool,
	externalConfigured bool,
	external netip.Prefix,
) PolicyProvider {
	provider := PolicyProvider{
		ConnectionID:   connID,
		TableID:        tableID,
		Mark:           mark,
		MarkPriority:   markPriority,
		SourcePriority: sourcePriority,
		IPv4:           nil,
		IPv6:           nil,
	}
	if ipv4Configured {
		provider.IPv4 = IPv4PolicySource(ipv4Address)
	}

	if ipv6Configured {
		provider.IPv6 = IPv6PolicySource(prefixTranslation, externalConfigured, external)
	}

	return provider
}

// PolicyRule defines a provider rule and its activation conditions.
// Every activation condition must pass before installing the rule.
type PolicyRule struct {
	ConnectionID         connectionid.ID
	Family               string
	Kind                 PolicyRuleKind
	Priority             int
	TableID              int
	Mark                 uint32
	Source               netip.Prefix
	SourceKind           PolicySourceKind
	ActivationConditions []PolicyCondition
}

// PolicyFamilyConditions returns the activation conditions required for every
// provider policy rule before installation.
//
// ConfiguredPolicyRules calls PolicyFamilyConditions to build the baseline
// condition slice shared by IPv4 and IPv6 mark and source rules. IPv6 source
// rules append PolicyConditionSourcePrefix to the returned slice.
//
// Example:
//
//	A fwmark rule for provider link enwan0 waits until translation is
//	ready, a default gateway is discovered, and health probes pass.
func PolicyFamilyConditions() []PolicyCondition {
	return []PolicyCondition{
		PolicyConditionTranslation,
		PolicyConditionGateway,
		PolicyConditionHealth,
	}
}

// ConfiguredPolicyRules builds ordered fwmark and source policy rules for
// each configured address family on provider.
//
// IPv4 rules precede IPv6 rules, and fwmark rules precede source rules
// within each family. IPv6 source rules append PolicyConditionSourcePrefix
// because they wait for an external NPTv6 prefix.
//
// Example:
//
//	A dual-stack provider with configured IPv4 and delegated IPv6
//	emits four rules in order: IPv4 fwmark, IPv4 source, IPv6 fwmark,
//	and IPv6 source.
func ConfiguredPolicyRules(provider PolicyProvider) []PolicyRule {
	families := []struct {
		name   string
		source *PolicySource
	}{
		{name: PolicyFamilyIPv4, source: provider.IPv4},
		{name: PolicyFamilyIPv6, source: provider.IPv6},
	}
	var rules []PolicyRule

	for _, family := range families {
		if family.source == nil {
			continue
		}

		rules = append(
			rules,
			PolicyRule{
				ConnectionID:         provider.ConnectionID,
				Family:               family.name,
				Kind:                 PolicyRuleFwmark,
				Priority:             provider.MarkPriority,
				TableID:              provider.TableID,
				Mark:                 provider.Mark,
				Source:               netip.Prefix{},
				SourceKind:           PolicySourceNone,
				ActivationConditions: PolicyFamilyConditions(),
			},
		)
		if family.source.Kind != PolicySourceConfigured &&
			family.source.Kind != PolicySourceRuntime {
			continue
		}

		conditions := PolicyFamilyConditions()
		if family.name == PolicyFamilyIPv6 {
			// IPv6 source rules require an external prefix from NPTv6 translation state.
			conditions = append(conditions, PolicyConditionSourcePrefix)
		}

		source := netip.Prefix{}
		if family.source.Kind == PolicySourceConfigured {
			source = family.source.Prefix
		}

		rules = append(
			rules,
			PolicyRule{
				ConnectionID:         provider.ConnectionID,
				Family:               family.name,
				Kind:                 PolicyRuleSource,
				Priority:             provider.SourcePriority,
				TableID:              provider.TableID,
				Mark:                 0,
				Source:               source,
				SourceKind:           family.source.Kind,
				ActivationConditions: conditions,
			},
		)
	}

	return rules
}
