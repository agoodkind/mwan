package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
)

const maxNPTPrefixBits = 64

var (
	errTranslatedIfaceUnusable = errors.New(
		"translated family requires a usable outgoing interface",
	)
	errTranslationRequired     = errors.New("translation policy is required")
	errTranslationModeInvalid  = errors.New("is not supported")
	errNPTv6NotValidForIPv4    = errors.New("nptv6 data is not valid for IPv4")
	errStaticMappingsNeedNAPT  = errors.New("static mappings require NAPT44")
	errIPv4MappingsNotForIPv6  = errors.New("IPv4 static mappings are not valid for IPv6")
	errModeCannotConfigureNPT  = errors.New("mode cannot configure NPTv6")
	errNPTv6PrefixRequired     = errors.New("NPTv6 prefix data is required")
	errExpectedPrefixDelegated = errors.New("expected-prefix requires a delegated source")
	errDelegatedNeedsDHCPv6    = errors.New(
		"delegated NPTv6 requires DHCPv6 delegation configuration",
	)
	errDelegatedNoExternal = errors.New("delegated source cannot configure external-prefix")
	errNPTExternalSource   = errors.New("NPTv6 external-source must be configured or delegated")
	errNPTPrefixNotIPv6    = errors.New("requires an IPv6 prefix")
	errNPTPrefixHostBits   = errors.New("NPTv6 prefix has host bits set")
	errNPTPrefixTooLong    = errors.New("NPTv6 prefix must be /64 or shorter")
)

type familyTranslation struct {
	Mode           config.TranslationMode `json:"mode"`
	StaticMappings []staticMapping        `json:"static-mapping"`
	NPT            *nptTranslation        `json:"nptv6"`
}

type nptTranslation struct {
	InternalPrefix  string               `json:"internal-prefix"`
	ExternalSource  config.PrefixSource  `json:"external-source"`
	ExternalPrefix  string               `json:"external-prefix"`
	ExpectedPrefix  string               `json:"expected-prefix"`
	AddressMappings []ipv6AddressMapping `json:"address-mapping"`
}

type ipv6AddressMapping struct {
	Name            string                          `json:"name"`
	Internal        string                          `json:"internal"`
	ExternalAddress *string                         `json:"external-address"`
	ExternalHost    *string                         `json:"external-host"`
	Direction       config.AddressMappingDirection  `json:"direction"`
	Delivery        interfaceintent.AddressDelivery `json:"delivery"`
}

func handAuthoredAddressing(entry ifaceEntry) bool {
	if entry.IPv4 != nil {
		family := entry.IPv4
		if family.Forwarding != nil || len(family.Address) != 0 || family.DHCP != nil ||
			family.Gateway != "" ||
			family.RouteMetric != nil ||
			len(family.Routes) != 0 ||
			len(family.SourceAddresses) != 0 ||
			family.DHCPv4 != nil ||
			family.Resolver != nil {
			return true
		}
	}

	if entry.IPv6 != nil {
		family := entry.IPv6
		if family.Forwarding != nil || len(family.Address) != 0 ||
			(family.DHCP != nil && family.Delegation == nil) ||
			family.Gateway != "" ||
			family.RouteMetric != nil ||
			len(family.Routes) != 0 ||
			family.AcceptRA != nil ||
			family.AutoConf != nil ||
			family.AcceptRADefaultRoute != nil ||
			family.UseRADNS != nil ||
			family.DHCPv6 != nil ||
			family.Resolver != nil ||
			len(family.ForwardingAddresses) != 0 {
			return true
		}
	}

	return false
}

func translationInterface(label, name string, mode config.TranslationMode) error {
	if mode != config.TranslationNative &&
		(name == "" || name == "." || name == ".." || len(
			name,
		) >= unix.IFNAMSIZ || strings.ContainsAny(name, "/: \t\n\v\f\r")) {
		slog.Warn(
			"networkjson: translated interface name unusable",
			"wan",
			label,
			"interface",
			name,
		)

		return fmt.Errorf("%s: %w", label, errTranslatedIfaceUnusable)
	}

	return nil
}

func buildTranslationV4(label string, entry ifaceEntry) (*config.IPv4Translation, error) {
	if entry.IPv4 == nil {
		return nil, nil
	}

	policy := entry.IPv4.Translation
	if policy == nil {
		slog.Warn("networkjson: ipv4 missing translation container", "wan", label)

		return nil, fmt.Errorf("%s: %w", label, errTranslationRequired)
	}

	if policy.Mode != config.TranslationNative && policy.Mode != config.TranslationNAPT44 {
		slog.Warn("networkjson: invalid ipv4 translation mode", "wan", label, "mode", policy.Mode)

		return nil, fmt.Errorf(
			"%s: translation mode %q %w",
			label,
			policy.Mode,
			errTranslationModeInvalid,
		)
	}

	if err := translationInterface(label, entry.Name, policy.Mode); err != nil {
		return nil, err
	}

	if policy.NPT != nil {
		slog.Warn("networkjson: nptv6 configured on ipv4", "wan", label)

		return nil, fmt.Errorf("%s: %w", label, errNPTv6NotValidForIPv4)
	}

	if policy.Mode == config.TranslationNative && len(policy.StaticMappings) != 0 {
		slog.Warn("networkjson: static mappings configured for native ipv4 mode", "wan", label)

		return nil, fmt.Errorf("%s: %w", label, errStaticMappingsNeedNAPT)
	}

	mappings, err := buildStaticMappings(label, policy.StaticMappings)
	if err != nil {
		return nil, err
	}

	return &config.IPv4Translation{Mode: policy.Mode, StaticMappings: mappings}, nil
}

func buildTranslationV6(label string, entry ifaceEntry) (*config.IPv6Translation, error) {
	if entry.IPv6 == nil {
		return nil, nil
	}

	policy := entry.IPv6.Translation
	if policy == nil {
		slog.Warn("networkjson: ipv6 missing translation container", "wan", label)

		return nil, fmt.Errorf("%s: %w", label, errTranslationRequired)
	}

	if policy.Mode != config.TranslationNative && policy.Mode != config.TranslationNPTv6 &&
		policy.Mode != config.TranslationMasquerade {
		slog.Warn("networkjson: invalid ipv6 translation mode", "wan", label, "mode", policy.Mode)

		return nil, fmt.Errorf(
			"%s: translation mode %q %w",
			label,
			policy.Mode,
			errTranslationModeInvalid,
		)
	}

	if err := translationInterface(label, entry.Name, policy.Mode); err != nil {
		return nil, err
	}

	if len(policy.StaticMappings) != 0 {
		slog.Warn("networkjson: ipv4 static mappings configured on ipv6", "wan", label)

		return nil, fmt.Errorf("%s: %w", label, errIPv4MappingsNotForIPv6)
	}

	if policy.Mode == config.TranslationNative || policy.Mode == config.TranslationMasquerade {
		if policy.NPT != nil {
			slog.Warn(
				"networkjson: nptv6 configured for non-nptv6 mode",
				"wan",
				label,
				"mode",
				policy.Mode,
			)

			return nil, fmt.Errorf("%s: %w: %s", label, errModeCannotConfigureNPT, policy.Mode)
		}

		return &config.IPv6Translation{Mode: policy.Mode, NPT: nil}, nil
	}

	if policy.NPT == nil {
		slog.Warn("networkjson: nptv6 prefix container missing", "wan", label)

		return nil, fmt.Errorf("%s: %w", label, errNPTv6PrefixRequired)
	}

	npt, err := buildNPTv6(label, entry.IPv6, policy.NPT)
	if err != nil {
		return nil, err
	}

	return &config.IPv6Translation{Mode: policy.Mode, NPT: npt}, nil
}

func buildNPTv6(
	label string,
	family *familyV6,
	wire *nptTranslation,
) (*config.NPTv6Translation, error) {
	internal, err := translationPrefix(label, "internal-prefix", wire.InternalPrefix)
	if err != nil {
		return nil, err
	}

	npt := &config.NPTv6Translation{
		InternalPrefix:  internal,
		ExternalSource:  wire.ExternalSource,
		ExternalPrefix:  netip.Prefix{},
		ExpectedPrefix:  netip.Prefix{},
		AddressMappings: nil,
	}
	switch wire.ExternalSource {
	case config.PrefixConfigured:
		npt.ExternalPrefix, err = translationPrefix(label, "external-prefix", wire.ExternalPrefix)
		if err != nil {
			return nil, err
		}

		if wire.ExpectedPrefix != "" {
			slog.Warn("networkjson: expected-prefix set for configured source", "wan", label)

			return nil, fmt.Errorf("%s: %w", label, errExpectedPrefixDelegated)
		}
	case config.PrefixDelegated:
		if !requestsDHCPv6Prefix(family) {
			slog.Warn("networkjson: delegated nptv6 missing dhcpv6 prefix request", "wan", label)

			return nil, fmt.Errorf("%s: %w", label, errDelegatedNeedsDHCPv6)
		}

		if wire.ExternalPrefix != "" {
			slog.Warn("networkjson: external-prefix set for delegated source", "wan", label)

			return nil, fmt.Errorf("%s: %w", label, errDelegatedNoExternal)
		}

		if wire.ExpectedPrefix != "" {
			npt.ExpectedPrefix, err = translationPrefix(
				label,
				"expected-prefix",
				wire.ExpectedPrefix,
			)
			if err != nil {
				return nil, err
			}
		}
	default:
		slog.Warn(
			"networkjson: invalid nptv6 external source",
			"wan",
			label,
			"source",
			wire.ExternalSource,
		)

		return nil, fmt.Errorf("%s: %w", label, errNPTExternalSource)
	}

	npt.AddressMappings, err = buildIPv6AddressMappings(
		label,
		wire.AddressMappings,
		npt.ExternalPrefix,
	)
	if err != nil {
		return nil, err
	}

	return npt, nil
}

func requestsDHCPv6Prefix(family *familyV6) bool {
	if family == nil || family.DHCP == nil || !*family.DHCP {
		return false
	}

	requestPrefix := family.Delegation != nil
	if family.DHCPv6 != nil && family.DHCPv6.RequestPrefix != nil {
		requestPrefix = *family.DHCPv6.RequestPrefix
	}

	return requestPrefix
}

func buildIPv6AddressMappings(
	label string,
	entries []ipv6AddressMapping,
	externalPrefix netip.Prefix,
) ([]config.IPv6AddressMapping, error) {
	if len(entries) == 0 {
		return nil, nil
	}

	mappings := make([]config.IPv6AddressMapping, 0, len(entries))
	for _, entry := range entries {
		mapping, err := entry.parse()
		if err != nil {
			slog.Warn(
				"networkjson: invalid IPv6 mapping address",
				"wan",
				label,
				"mapping",
				entry.Name,
				"err",
				err,
			)

			return nil, fmt.Errorf("address-mapping %q: %w", entry.Name, err)
		}

		mappings = append(mappings, mapping)
	}

	if err := config.ValidateIPv6AddressMappings(mappings, externalPrefix); err != nil {
		slog.Warn("networkjson: IPv6 address mappings rejected", "wan", label, "err", err)

		return nil, fmt.Errorf("%s: %w", label, err)
	}

	return mappings, nil
}

func (entry ipv6AddressMapping) parse() (config.IPv6AddressMapping, error) {
	internal, err := parseMappingAddress("internal", entry.Internal)
	if err != nil {
		return config.IPv6AddressMapping{}, err
	}

	mapping := config.IPv6AddressMapping{
		Name:            entry.Name,
		Internal:        internal,
		ExternalAddress: netip.Addr{},
		ExternalHost:    netip.Addr{},
		Direction:       entry.Direction,
		Delivery:        entry.Delivery,
	}
	if entry.ExternalAddress != nil {
		mapping.ExternalAddress, err = parseMappingAddress(
			"external-address",
			*entry.ExternalAddress,
		)
		if err != nil {
			return config.IPv6AddressMapping{}, err
		}
	}

	if entry.ExternalHost != nil {
		mapping.ExternalHost, err = parseMappingAddress("external-host", *entry.ExternalHost)
		if err != nil {
			return config.IPv6AddressMapping{}, err
		}
	}

	return mapping, nil
}

func parseMappingAddress(field, value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(value)
	if err != nil {
		slog.Warn("networkjson: invalid IPv6 mapping field", "field", field, "err", err)

		return netip.Addr{}, fmt.Errorf("%s: %w", field, err)
	}

	return address, nil
}

func translationPrefix(label, leaf, value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		slog.Warn(
			"networkjson: nptv6 prefix is not IPv6",
			"wan",
			label,
			"leaf",
			leaf,
			"value",
			value,
		)

		return netip.Prefix{}, fmt.Errorf(
			"%s: NPTv6 %s %w, got %q",
			label,
			leaf,
			errNPTPrefixNotIPv6,
			value,
		)
	}

	if prefix != prefix.Masked() {
		slog.Warn(
			"networkjson: nptv6 prefix has host bits set",
			"wan",
			label,
			"leaf",
			leaf,
			"value",
			value,
		)

		return netip.Prefix{}, fmt.Errorf(
			"%s: %s: %w: %q",
			label,
			leaf,
			errNPTPrefixHostBits,
			value,
		)
	}

	if prefix.Bits() > maxNPTPrefixBits {
		slog.Warn(
			"networkjson: nptv6 prefix exceeds max length",
			"wan",
			label,
			"leaf",
			leaf,
			"value",
			value,
		)

		return netip.Prefix{}, fmt.Errorf("%s: %s: %w: %q", label, leaf, errNPTPrefixTooLong, value)
	}

	return prefix, nil
}
