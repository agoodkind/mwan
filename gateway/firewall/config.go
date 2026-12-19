package firewall

// These types define the nftables rules that protect the gateway itself and,
// on Linux gateways, forward traffic between LAN and WAN interfaces.
//
// Host input rules allow packets sent directly to the gateway, such as SSH
// management access, DHCP leases, BGP sessions, and WAN health probes.
// When Open vSwitch forwards packets on a BlueField-2 card, the caller fills in
// only those host input settings so nftables protects the Linux host while
// Open vSwitch forwards transit traffic between LAN and WAN.
//
// Example: on a BlueField-2 gateway in OVS mode, Services allows TCP port 22
// for SSH and TransportPermits allows BGP and WAN probes, while ForwardingPaths
// and Providers remain empty because OVS handles transit forwarding.

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
)

var (
	errIPv4Network                 = errors.New("is not IPv4")
	errMissingInternalInterface    = errors.New("at least one internal interface is required")
	errUndeclaredInternalInterface = errors.New("is not declared")
)

// Family selects the network header used by a local protocol permission.
type Family string

const (
	protocolTCP = "tcp"
	protocolUDP = "udp"
)

const (
	// IPv4 selects the IPv4 header.
	IPv4 Family = "ipv4"
	// IPv6 selects the IPv6 header.
	IPv6 Family = "ipv6"
)

// ProtocolIPv6InIPv4 is the number 41 because nft resolves protocol names using the host's protocol database.
const ProtocolIPv6InIPv4 = "41"

// TransportPermit allows packets addressed to the gateway. Source and
// destination prefixes are optional. Ports apply only to TCP and UDP.
type TransportPermit struct {
	InputInterface  string
	Family          Family
	Source          netip.Prefix
	Destination     netip.Prefix
	Protocol        string
	SourcePort      uint16
	DestinationPort uint16
}

// ForwardingPath permits the indicated families between two logical links.
type ForwardingPath struct {
	InternalInterface string
	ExternalInterface string
	IPv4              bool
	IPv6              bool
}

// Mapping pairs an external IPv4 address with an internal IPv4 address.
type Mapping struct {
	External netip.Addr
	Internal netip.Addr
}

// Provider contains the packet policy for one external interface.
type Provider struct {
	Interface      string
	Mark           uint32
	ForcedDSCP     uint8
	MasqueradeIPv4 bool
	StaticMappings []Mapping
	ReducedMTU     bool
}

// Service permits a management port from selected source prefixes.
type Service struct {
	Protocol string
	Port     uint16
	Sources  []netip.Prefix
}

// Config contains only inputs that affect the three firewall-owned tables.
// Routing and tunnel configuration are projected into permits and paths.
type Config struct {
	HostBaseline         *BaselineConfig
	Enabled              bool
	InternalInterfaces   []string
	InternalNetworksIPv4 []netip.Prefix
	ManagementInterface  string
	ManagementServices   []Service
	KnownInterfaces      []string
	LocalPermits         []TransportPermit
	Paths                []ForwardingPath
	Providers            []Provider
	Policies             []Policy
}

// ModuleConfigName identifies the ifmgr module configuration.
func (Config) ModuleConfigName() string { return "firewall" }

// BaselineConfig contains the local values needed before provider validation.
type BaselineConfig struct {
	ManagementInterface string
	ManagementServices  []Service
	InternalInterfaces  []string
	ProviderInterfaces  []string
	LocalPermits        []TransportPermit
}

// Validate checks the local permits before baseline installation.
func (c BaselineConfig) Validate() error {
	if err := validInterface(c.ManagementInterface); err != nil {
		slog.Warn("invalid baseline management interface", "err", err)
		return fmt.Errorf("management interface: %w", err)
	}

	if err := validateInternalInterfaceNames(c.InternalInterfaces); err != nil {
		return err
	}

	if err := validateManagementServiceCount(len(c.ManagementServices)); err != nil {
		return err
	}

	for _, service := range c.ManagementServices {
		if service.Protocol != protocolTCP && service.Protocol != protocolUDP || service.Port == 0 {
			return fmt.Errorf(
				"invalid management service %q port %d",
				service.Protocol,
				service.Port,
			)
		}

		for _, source := range service.Sources {
			if !source.IsValid() {
				return fmt.Errorf("management service has an invalid source prefix")
			}
		}
	}

	for _, name := range c.ProviderInterfaces {
		if err := validInterface(name); err != nil {
			slog.Warn("invalid baseline provider interface", "err", err)
			return fmt.Errorf("provider interface: %w", err)
		}
	}

	for _, permit := range c.LocalPermits {
		if err := validatePermit(permit); err != nil {
			slog.Warn("invalid baseline local permit", "err", err)
			return err
		}

		allowed := permit.InputInterface == c.ManagementInterface ||
			slices.Contains(c.InternalInterfaces, permit.InputInterface)
		for _, provider := range c.ProviderInterfaces {
			if provider == permit.InputInterface {
				allowed = true
			}
		}

		if !allowed {
			return fmt.Errorf("local permit interface %q is not declared", permit.InputInterface)
		}
	}

	return nil
}

// Validate checks every value before an applier can modify kernel rules.
func (c Config) Validate() error {
	if c.HostBaseline != nil {
		return c.HostBaseline.Validate()
	}

	if !c.Enabled {
		return nil
	}

	if err := validateInternalInterfaces(c.InternalInterfaces); err != nil {
		return err
	}

	if err := validInterface(c.ManagementInterface); err != nil {
		slog.Warn("invalid firewall management interface", "err", err)
		return fmt.Errorf("management interface: %w", err)
	}

	if len(c.InternalNetworksIPv4) == 0 {
		return fmt.Errorf("internal IPv4 network is required")
	}

	for _, network := range c.InternalNetworksIPv4 {
		if !network.IsValid() || !network.Addr().Is4() {
			return fmt.Errorf("internal-network-v4 %q %w", network, errIPv4Network)
		}
	}

	if err := validateManagementServiceCount(len(c.ManagementServices)); err != nil {
		return err
	}

	for _, service := range c.ManagementServices {
		if service.Protocol != protocolTCP && service.Protocol != protocolUDP {
			return fmt.Errorf("management service protocol %q is not TCP or UDP", service.Protocol)
		}

		if service.Port == 0 {
			return fmt.Errorf("management service %s has no destination port", service.Protocol)
		}

		for _, source := range service.Sources {
			if !source.IsValid() {
				return fmt.Errorf("management service has an invalid source prefix")
			}
		}
	}

	providerNames, err := c.validateProviders()
	if err != nil {
		return err
	}

	if err := c.validatePolicies(providerNames); err != nil {
		return err
	}

	return c.validateReferences()
}

func validateManagementServiceCount(count int) error {
	if count == 0 {
		return fmt.Errorf("at least one management service is required")
	}

	return nil
}

func (c Config) validateProviders() (map[string]bool, error) {
	providerNames := make(map[string]bool, len(c.Providers))

	providerMarks := make(map[uint32]bool, len(c.Providers))
	if len(c.Providers) == 0 {
		return nil, fmt.Errorf("at least one provider is required")
	}

	for _, provider := range c.Providers {
		if err := validInterface(provider.Interface); err != nil {
			slog.Warn("invalid firewall provider interface", "err", err)
			return nil, fmt.Errorf("provider: %w", err)
		}

		if providerNames[provider.Interface] {
			return nil, fmt.Errorf("provider interface %q is duplicated", provider.Interface)
		}

		providerNames[provider.Interface] = true
		if provider.Mark == 0 || providerMarks[provider.Mark] {
			return nil, fmt.Errorf("provider %q has a zero or duplicated mark", provider.Interface)
		}

		providerMarks[provider.Mark] = true
		if provider.ForcedDSCP > 63 {
			return nil, fmt.Errorf("provider %q has DSCP above 63", provider.Interface)
		}

		for _, mapping := range provider.StaticMappings {
			if !provider.MasqueradeIPv4 || !mapping.External.Is4() || !mapping.Internal.Is4() {
				return nil, fmt.Errorf(
					"provider %q has a mapping outside IPv4 NAPT",
					provider.Interface,
				)
			}
		}
	}

	return providerNames, nil
}

func (c Config) validateReferences() error {
	known := make(map[string]bool, len(c.KnownInterfaces))
	for _, name := range c.KnownInterfaces {
		if err := validInterface(name); err != nil {
			return err
		}

		known[name] = true
	}

	for _, provider := range c.Providers {
		if !known[provider.Interface] {
			return fmt.Errorf("provider interface %q is not declared", provider.Interface)
		}
	}

	for _, iface := range c.InternalInterfaces {
		if !known[iface] {
			return fmt.Errorf("internal interface %q %w", iface, errUndeclaredInternalInterface)
		}
	}

	if !known[c.ManagementInterface] {
		return fmt.Errorf("management or internal interface is not declared")
	}

	for _, permit := range c.LocalPermits {
		if err := validatePermit(permit); err != nil {
			return err
		}

		if !known[permit.InputInterface] {
			return fmt.Errorf("local permit interface %q is not declared", permit.InputInterface)
		}
	}

	for _, path := range c.Paths {
		if err := validInterface(path.InternalInterface); err != nil {
			slog.Warn("invalid forwarding path internal interface", "err", err)
			return fmt.Errorf("forwarding path internal interface: %w", err)
		}

		if err := validInterface(path.ExternalInterface); err != nil {
			slog.Warn("invalid forwarding path external interface", "err", err)
			return fmt.Errorf("forwarding path external interface: %w", err)
		}

		if !path.IPv4 && !path.IPv6 {
			return fmt.Errorf("forwarding path %q enables no family", path.ExternalInterface)
		}

		if !known[path.InternalInterface] || !known[path.ExternalInterface] {
			return fmt.Errorf(
				"forwarding path %q to %q has an undeclared interface",
				path.InternalInterface,
				path.ExternalInterface,
			)
		}
	}

	return nil
}

func validatePermit(permit TransportPermit) error {
	if err := validInterface(permit.InputInterface); err != nil {
		slog.Warn("invalid local permit interface", "err", err)
		return fmt.Errorf("local permit: %w", err)
	}

	if permit.Family != IPv4 && permit.Family != IPv6 {
		return fmt.Errorf("local permit has invalid family %q", permit.Family)
	}

	if permit.Source.IsValid() && familyOf(permit.Source) != permit.Family {
		return fmt.Errorf("local permit source has the wrong family")
	}

	if permit.Destination.IsValid() && familyOf(permit.Destination) != permit.Family {
		return fmt.Errorf("local permit destination has the wrong family")
	}

	if permit.Protocol != protocolTCP && permit.Protocol != protocolUDP &&
		permit.Protocol != "icmp" &&
		permit.Protocol != "icmpv6" &&
		permit.Protocol != "gre" &&
		permit.Protocol != "ipip" &&
		permit.Protocol != ProtocolIPv6InIPv4 {
		return fmt.Errorf("local permit protocol %q is unsupported", permit.Protocol)
	}

	if permit.Protocol == ProtocolIPv6InIPv4 && permit.Family != IPv4 {
		return fmt.Errorf("local permit protocol %s requires the IPv4 family", permit.Protocol)
	}

	if (permit.Protocol != protocolTCP && permit.Protocol != protocolUDP) &&
		(permit.SourcePort != 0 || permit.DestinationPort != 0) {
		return fmt.Errorf("local permit %s cannot use ports", permit.Protocol)
	}

	if permit.Protocol == "icmp" && permit.Family != IPv4 ||
		permit.Protocol == "icmpv6" && permit.Family != IPv6 {
		return fmt.Errorf("local permit ICMP family does not match")
	}

	return nil
}

func familyOf(prefix netip.Prefix) Family {
	if prefix.Addr().Is4() {
		return IPv4
	}

	return IPv6
}

func validInterface(name string) error {
	if name == "" || len(name) > 15 || strings.ContainsAny(name, " \t\n\r\"\\;{}") ||
		slices.Contains([]string{".", ".."}, name) {
		return fmt.Errorf("invalid interface name %q", name)
	}

	return nil
}

func validSetName(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("invalid set name %q", name)
	}

	for _, ch := range name {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' {
			continue
		}

		return fmt.Errorf("invalid set name %q", name)
	}

	return nil
}

func validateInternalInterfaces(interfaces []string) error {
	if len(interfaces) == 0 {
		return errMissingInternalInterface
	}

	return validateInternalInterfaceNames(interfaces)
}

func validateInternalInterfaceNames(interfaces []string) error {
	for _, iface := range interfaces {
		if err := validInterface(iface); err != nil {
			slog.Warn("invalid internal interface", "interface", iface, "err", err)
			return fmt.Errorf("internal interface: %w", err)
		}
	}

	return nil
}
