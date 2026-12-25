package wanconfig

import (
	"hash/fnv"
	"strconv"

	"goodkind.io/mwan/daemon/internal/config"
)

// TranslationInstanceID computes the deterministic 32-bit FNV-1a instance ID
// for a member and address family pair.
//
// Configuration projection and validation call TranslationInstanceID so
// ietf-nat instance keys remain independent of member order and routing
// table numbers.
//
// Example:
//
//	Member "isp1" for family "ipv6" maps to the same ietf-nat instance ID
//	regardless of where "isp1" appears in network.json.
func TranslationInstanceID(member string, family string) uint32 {
	hasher := fnv.New32a()
	_, _ = hasher.Write([]byte(member + "\x00" + family))

	return hasher.Sum32()
}

func translationItems(member Member) []Item {
	var items []Item
	base := interfacePath(member.Iface)
	if policy := member.TranslationV4; policy != nil {
		path := base + "/ietf-ip:ipv4/goodkind-mwan-steering:translation"

		items = append(items, Item{Path: path + "/mode", Value: string(policy.Mode)})
		for _, mapping := range policy.StaticMappings {
			mappingPath := path + "/static-mapping[external='" + mapping.External.String() + "']"
			items = append(
				items,
				Item{Path: mappingPath + "/internal", Value: mapping.Internal.String()},
			)
			if mapping.Delivery != "" {
				items = append(
					items,
					Item{Path: mappingPath + "/delivery", Value: string(mapping.Delivery)},
				)
			}
		}
	}

	if policy := member.TranslationV6; policy != nil {
		path := base + "/ietf-ip:ipv6/goodkind-mwan-steering:translation"
		items = append(items, Item{Path: path + "/mode", Value: string(policy.Mode)})
		items = append(items, nptIntentItems(path, policy.NPT)...)
	}

	return items
}

func nptIntentItems(path string, prefix *config.NPTv6Translation) []Item {
	if prefix == nil {
		return nil
	}

	path += "/nptv6"
	items := []Item{
		{Path: path + "/internal-prefix", Value: prefix.InternalPrefix.String()},
		{Path: path + "/external-source", Value: string(prefix.ExternalSource)},
	}
	if prefix.ExternalPrefix.IsValid() {
		items = append(
			items,
			Item{Path: path + "/external-prefix", Value: prefix.ExternalPrefix.String()},
		)
	}

	if prefix.ExpectedPrefix.IsValid() {
		items = append(
			items,
			Item{Path: path + "/expected-prefix", Value: prefix.ExpectedPrefix.String()},
		)
	}

	for _, mapping := range prefix.AddressMappings {
		mappingPath := path + "/address-mapping[name='" + mapping.Name + "']"
		selector, address := "/external-host", mapping.ExternalHost
		if mapping.ExternalAddress.IsValid() {
			selector, address = "/external-address", mapping.ExternalAddress
		}

		items = append(
			items,
			Item{Path: mappingPath + "/internal", Value: mapping.Internal.String()},
			Item{Path: mappingPath + "/direction", Value: string(mapping.Direction)},
			Item{Path: mappingPath + "/delivery", Value: string(mapping.Delivery)},
			Item{Path: mappingPath + selector, Value: address.String()},
		)
	}

	return items
}

func natInstanceItems(member Member) []Item {
	var items []Item
	if policy := member.TranslationV4; policy != nil && policy.Mode != config.TranslationNative {
		base := natPath + "/instances/instance[id='" + uintValue(
			uint64(member.TranslationIDV4),
		) + "']"

		items = append(
			items,
			Item{Path: base + "/name", Value: member.Name + "/ipv4"},
			Item{Path: base + "/type", Value: string(policy.Mode)},
			Item{Path: base + "/enable", Value: boolTrue},
		)
		for index, mapping := range policy.StaticMappings {
			path := base + "/mapping-table/mapping-entry[index='" + strconv.Itoa(index+1) + "']"
			items = append(
				items,
				Item{Path: path + "/type", Value: "static"},
				Item{
					Path:  path + "/internal-src-address",
					Value: mapping.Internal.String() + "/32",
				},
				Item{
					Path:  path + "/external-src-address",
					Value: mapping.External.String() + "/32",
				},
			)
		}
	}

	if policy := member.TranslationV6; policy != nil && policy.Mode == config.TranslationNPTv6 {
		base := natPath + "/instances/instance[id='" + uintValue(
			uint64(member.TranslationIDV6),
		) + "']"
		items = append(
			items,
			Item{Path: base + "/name", Value: member.Name + "/ipv6"},
			Item{Path: base + "/type", Value: string(policy.Mode)},
			Item{Path: base + "/enable", Value: boolTrue},
		)
		if prefix := policy.NPT; prefix != nil && prefix.ExternalSource == config.PrefixConfigured {
			path := base + "/policy[id='" + strconv.Itoa(
				natPolicyID,
			) + "']/nptv6-prefixes[internal-ipv6-prefix='" + prefix.InternalPrefix.String() + "']"
			items = append(
				items,
				Item{Path: path + "/external-ipv6-prefix", Value: prefix.ExternalPrefix.String()},
			)
		}
	}

	return items
}

func validateTranslation(member Member) error {
	if err := validateTranslationV4(member.Name, member.TranslationV4); err != nil {
		return err
	}

	return validateTranslationV6(member.Name, member.TranslationV6)
}

func validateTranslationV4(name string, policy *config.IPv4Translation) error {
	if policy == nil {
		return nil
	}

	switch policy.Mode {
	case config.TranslationNative:
		if len(policy.StaticMappings) != 0 {
			return invalid("member " + name + " native IPv4 cannot include mappings")
		}
	case config.TranslationNAPT44:
	case config.TranslationNPTv6, config.TranslationMasquerade:
		return invalid("member " + name + " has unsupported IPv4 translation mode")
	default:
		return invalid("member " + name + " has unsupported IPv4 translation mode")
	}

	return nil
}

func validateTranslationV6(name string, policy *config.IPv6Translation) error {
	if policy == nil {
		return nil
	}

	switch policy.Mode {
	case config.TranslationNative, config.TranslationMasquerade:
		if policy.NPT != nil {
			return invalid("member " + name + " IPv6 mode cannot include NPT")
		}
	case config.TranslationNPTv6:
		return validateNPT(name, policy.NPT)
	case config.TranslationNAPT44:
		return invalid("member " + name + " has unsupported IPv6 translation mode")
	default:
		return invalid("member " + name + " has unsupported IPv6 translation mode")
	}

	return nil
}

func validateNPT(name string, prefix *config.NPTv6Translation) error {
	if prefix == nil {
		return invalid("member " + name + " NPT needs prefix configuration")
	}

	if !prefix.InternalPrefix.IsValid() || !prefix.InternalPrefix.Addr().Is6() {
		return invalid("member " + name + " NPT internal prefix must be IPv6")
	}

	switch prefix.ExternalSource {
	case config.PrefixConfigured:
		if !prefix.ExternalPrefix.IsValid() || !prefix.ExternalPrefix.Addr().Is6() ||
			prefix.ExpectedPrefix.IsValid() {
			return invalid(
				"member " + name + " configured NPT needs an external IPv6 prefix and no expected prefix",
			)
		}
	case config.PrefixDelegated:
		if prefix.ExternalPrefix.IsValid() ||
			(prefix.ExpectedPrefix.IsValid() && !prefix.ExpectedPrefix.Addr().Is6()) {
			return invalid("member " + name + " delegated NPT cannot configure an external prefix")
		}
	default:
		return invalid("member " + name + " has unsupported NPT prefix source")
	}

	if err := config.ValidateIPv6AddressMappings(
		prefix.AddressMappings,
		prefix.ExternalPrefix,
	); err != nil {
		return invalid("member " + name + " " + err.Error())
	}

	return nil
}
