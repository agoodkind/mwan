package config

import (
	"fmt"
	"net/netip"
	"strings"

	"goodkind.io/mwan/gateway/interfaceintent"
)

// AddressMappingDirection selects when an IPv6 address mapping applies.
type AddressMappingDirection string

const (
	// AddressMappingInbound translates the destination of a new inbound connection.
	AddressMappingInbound AddressMappingDirection = "inbound"
	// AddressMappingOutbound translates the source of a new outbound connection.
	AddressMappingOutbound AddressMappingDirection = "outbound"
	// AddressMappingBoth applies the mapping in both directions.
	AddressMappingBoth AddressMappingDirection = "both"
)

// IPv6AddressMapping keeps the configured selector for one WAN connection.
type IPv6AddressMapping struct {
	Name            string
	Internal        netip.Addr
	ExternalAddress netip.Addr
	ExternalHost    netip.Addr
	Direction       AddressMappingDirection
	Delivery        interfaceintent.AddressDelivery
}

type addressMappingClaim struct {
	name    string
	address netip.Addr
}

type ipv6MappingError string

func (err ipv6MappingError) Error() string {
	return string(err)
}

// ResolveExternal returns the complete external address.
//
// A prefix-relative selector waits for a valid prefix. Until then this method
// returns an invalid address without an error.
//
//	2001:db8:100::/48 + ::101 = 2001:db8:100::101
func (mapping IPv6AddressMapping) ResolveExternal(prefix netip.Prefix) (netip.Addr, error) {
	if mapping.ExternalAddress.IsValid() {
		if !mapping.ExternalAddress.IsGlobalUnicast() || !nativeIPv6(mapping.ExternalAddress) {
			return netip.Addr{}, ipv6MappingError(
				fmt.Sprintf(
					"address-mapping %q external-address %s must be a global IPv6 unicast address",
					mapping.Name,
					mapping.ExternalAddress,
				),
			)
		}

		return mapping.ExternalAddress, nil
	}

	host := mapping.ExternalHost
	if !nativeIPv6(host) {
		return netip.Addr{}, ipv6MappingError(
			fmt.Sprintf(
				"address-mapping %q external-host %s must contain IPv6 host bits",
				mapping.Name,
				host,
			),
		)
	}

	if !prefix.IsValid() {
		return netip.Addr{}, nil
	}

	if !nativeIPv6(prefix.Addr()) {
		return netip.Addr{}, ipv6MappingError(
			fmt.Sprintf("address-mapping %q external prefix %s must be IPv6", mapping.Name, prefix),
		)
	}

	if netip.PrefixFrom(host, prefix.Bits()).Masked().Addr() != netip.IPv6Unspecified() {
		return netip.Addr{}, ipv6MappingError(
			fmt.Sprintf(
				"address-mapping %q external-host %s overlaps external prefix %s",
				mapping.Name,
				host,
				prefix,
			),
		)
	}

	address := prefix.Masked().Addr().As16()
	for index, bits := range host.As16() {
		address[index] |= bits
	}

	resolved := netip.AddrFrom16(address)
	if !resolved.IsGlobalUnicast() || !nativeIPv6(resolved) {
		return netip.Addr{}, ipv6MappingError(
			fmt.Sprintf(
				"address-mapping %q resolved external address %s must be a global IPv6 unicast address",
				mapping.Name,
				resolved,
			),
		)
	}

	return resolved, nil
}

// ValidateIPv6AddressMappings checks the selectors for one WAN connection.
//
// A zero prefix defers checks that depend on DHCPv6 delegation. Validate again
// when the current external prefix is available.
//
//   - Inbound mappings require distinct external destinations.
//   - Outbound mappings require one external address per internal source.
func ValidateIPv6AddressMappings(mappings []IPv6AddressMapping, prefix netip.Prefix) error {
	names := make(map[string]bool, len(mappings))
	inbound := make(map[netip.Addr]string, len(mappings))
	inboundHosts := make(map[netip.Addr]string, len(mappings))
	outbound := make(map[netip.Addr]addressMappingClaim, len(mappings))
	outboundHosts := make(map[netip.Addr]addressMappingClaim, len(mappings))

	for _, mapping := range mappings {
		if err := validateAddressMapping(mapping); err != nil {
			return err
		}

		if names[mapping.Name] {
			return ipv6MappingError(fmt.Sprintf("duplicate address-mapping name %q", mapping.Name))
		}

		names[mapping.Name] = true
		external, err := mapping.ResolveExternal(prefix)
		if err != nil {
			return err
		}

		if mapping.Direction != AddressMappingOutbound {
			seen, address := inbound, external
			if !external.IsValid() {
				seen, address = inboundHosts, mapping.ExternalHost
			}

			if previous, exists := seen[address]; exists {
				return ipv6MappingError(
					fmt.Sprintf(
						"address-mappings %q and %q duplicate inbound external address %s",
						previous,
						mapping.Name,
						address,
					),
				)
			}

			seen[address] = mapping.Name
		}

		if mapping.Direction != AddressMappingInbound {
			seen, address := outbound, external
			if !external.IsValid() {
				seen, address = outboundHosts, mapping.ExternalHost
			}

			if previous, exists := seen[mapping.Internal]; exists && previous.address != address {
				return ipv6MappingError(
					fmt.Sprintf(
						"address-mappings %q and %q conflict for outbound internal address %s",
						previous.name,
						mapping.Name,
						mapping.Internal,
					),
				)
			}

			seen[mapping.Internal] = addressMappingClaim{name: mapping.Name, address: address}
		}
	}

	return nil
}

func validateAddressMapping(mapping IPv6AddressMapping) error {
	if mapping.Name == "" || strings.ContainsAny(mapping.Name, "'\"[]/\x00") {
		return ipv6MappingError(fmt.Sprintf("invalid address-mapping name %q", mapping.Name))
	}

	if !nativeIPv6(mapping.Internal) || mapping.Internal.IsUnspecified() ||
		mapping.Internal.IsMulticast() {
		return ipv6MappingError(
			fmt.Sprintf(
				"address-mapping %q internal must be an IPv6 unicast address",
				mapping.Name,
			),
		)
	}

	if mapping.ExternalAddress.IsValid() == mapping.ExternalHost.IsValid() {
		return ipv6MappingError(
			fmt.Sprintf(
				"address-mapping %q requires exactly one of external-address or external-host",
				mapping.Name,
			),
		)
	}

	switch mapping.Direction {
	case AddressMappingInbound, AddressMappingOutbound, AddressMappingBoth:
	default:
		return ipv6MappingError(
			fmt.Sprintf(
				"address-mapping %q requires direction inbound, outbound, or both",
				mapping.Name,
			),
		)
	}

	switch mapping.Delivery {
	case interfaceintent.DeliveryLocal, interfaceintent.DeliveryRouted:
	default:
		return ipv6MappingError(
			fmt.Sprintf("address-mapping %q requires delivery local or routed", mapping.Name),
		)
	}

	return nil
}

func nativeIPv6(address netip.Addr) bool {
	return address.Is6() && !address.Is4In6() && address.Zone() == ""
}
