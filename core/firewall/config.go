// Package firewall defines firewall configuration,
// policy validation, and ruleset compilation.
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

const maxDSCP = 63

var (
	errIPv4Network                  = errors.New("is not IPv4")
	errMissingInternalInterface     = errors.New("at least one internal interface is required")
	errUndeclaredInternalInterface  = errors.New("is not declared")
	errInvalidManagementService     = errors.New("invalid management service")
	errInvalidManagementSource      = errors.New("management service has an invalid source prefix")
	errLocalPermitUndeclaredIface   = errors.New("local permit interface is not declared")
	errInternalIPv4Required         = errors.New("internal IPv4 network is required")
	errManagementProtocol           = errors.New("management service protocol is not TCP or UDP")
	errManagementPortMissing        = errors.New("management service has no destination port")
	errManagementServiceRequired    = errors.New("at least one management service is required")
	errProviderRequired             = errors.New("at least one provider is required")
	errProviderInterfaceDuplicated  = errors.New("provider interface is duplicated")
	errProviderMarkInvalid          = errors.New("provider has a zero or duplicated mark")
	errProviderDSCPOutOfRange       = errors.New("provider has DSCP above 63")
	errProviderMappingOutsideNAPT   = errors.New("provider has a mapping outside IPv4 NAPT")
	errProviderInterfaceUndeclared  = errors.New("provider interface is not declared")
	errMgmtOrInternalUndeclared     = errors.New("management or internal interface is not declared")
	errForwardingPathNoFamily       = errors.New("forwarding path enables no family")
	errForwardingPathUndeclared     = errors.New("forwarding path has an undeclared interface")
	errLocalPermitFamilyInvalid     = errors.New("local permit has invalid family")
	errLocalPermitSourceFamily      = errors.New("local permit source has the wrong family")
	errLocalPermitDestFamily        = errors.New("local permit destination has the wrong family")
	errLocalPermitProtocol          = errors.New("local permit protocol is unsupported")
	errLocalPermitProtocolRequires4 = errors.New("local permit protocol requires the IPv4 family")
	errLocalPermitPortsUnsupported  = errors.New("local permit protocol cannot use ports")
	errLocalPermitICMPFamily        = errors.New("local permit ICMP family does not match")
	errInvalidInterfaceName         = errors.New("invalid interface name")
	errInvalidSetName               = errors.New("invalid set name")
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

// ProtocolIPv6InIPv4 is protocol number 41. nft resolves protocol names
// through the host's protocol database, so numeric form avoids mismatches.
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

// ModuleConfigName returns the controller module configuration key for firewall
// settings when the controller registers this package's configuration.
//
// The controller matches the returned string against the configuration
// registry entry that holds the gateway's firewall parameters.
//
// Example:
//
//	The controller stores the gateway's SSH port and forwarding paths
//	under key "firewall" when loading daemon settings.
func (Config) ModuleConfigName() string { return "firewall" }

// BaselineConfig contains the local values needed before provider validation.
type BaselineConfig struct {
	ManagementInterface string
	ManagementServices  []Service
	InternalInterfaces  []string
	ProviderInterfaces  []string
	KnownInterfaces     []string
	LocalPermits        []TransportPermit
}

// Validate checks baseline firewall settings before installation.
//
// Callers invoke Validate before applying host input rules during early
// startup. It verifies interface names, management service ports and source
// prefixes, and local permit declarations.
//
// Example:
//
//	A baseline config allowing TCP port 22 on enmgmt0 passes validation
//	when enmgmt0 appears in KnownInterfaces.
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
				"%w: %q port %d",
				errInvalidManagementService,
				service.Protocol,
				service.Port,
			)
		}

		for _, source := range service.Sources {
			if !source.IsValid() {
				return errInvalidManagementSource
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

		if !slices.Contains(c.KnownInterfaces, permit.InputInterface) {
			return fmt.Errorf("%w: %q", errLocalPermitUndeclaredIface, permit.InputInterface)
		}
	}

	return nil
}

// Validate checks every firewall setting before an applier modifies kernel
// rules.
//
// When HostBaseline is set, Validate delegates to BaselineConfig.Validate.
// Otherwise it checks internal interfaces, management services, providers,
// steering policies, and forwarding path references.
//
// Example:
//
//	A Linux gateway config with duplicate provider marks fails Validate
//	before nft runs any command.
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
		return errInternalIPv4Required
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
			return fmt.Errorf("%w: %q", errManagementProtocol, service.Protocol)
		}

		if service.Port == 0 {
			return fmt.Errorf("%w: %s", errManagementPortMissing, service.Protocol)
		}

		for _, source := range service.Sources {
			if !source.IsValid() {
				return errInvalidManagementSource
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
		return errManagementServiceRequired
	}

	return nil
}

func (c Config) validateProviders() (map[string]bool, error) {
	providerNames := make(map[string]bool, len(c.Providers))

	providerMarks := make(map[uint32]bool, len(c.Providers))
	if len(c.Providers) == 0 {
		return nil, errProviderRequired
	}

	for _, provider := range c.Providers {
		if err := validInterface(provider.Interface); err != nil {
			slog.Warn("invalid firewall provider interface", "err", err)

			return nil, fmt.Errorf("provider: %w", err)
		}

		if providerNames[provider.Interface] {
			return nil, fmt.Errorf("%w: %q", errProviderInterfaceDuplicated, provider.Interface)
		}

		providerNames[provider.Interface] = true
		if provider.Mark == 0 || providerMarks[provider.Mark] {
			return nil, fmt.Errorf("%w: %q", errProviderMarkInvalid, provider.Interface)
		}

		providerMarks[provider.Mark] = true
		if provider.ForcedDSCP > maxDSCP {
			return nil, fmt.Errorf("%w: %q", errProviderDSCPOutOfRange, provider.Interface)
		}

		for _, mapping := range provider.StaticMappings {
			if !provider.MasqueradeIPv4 || !mapping.External.Is4() || !mapping.Internal.Is4() {
				return nil, fmt.Errorf("%w: %q", errProviderMappingOutsideNAPT, provider.Interface)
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
			return fmt.Errorf("%w: %q", errProviderInterfaceUndeclared, provider.Interface)
		}
	}

	for _, iface := range c.InternalInterfaces {
		if !known[iface] {
			return fmt.Errorf("internal interface %q %w", iface, errUndeclaredInternalInterface)
		}
	}

	if !known[c.ManagementInterface] {
		return errMgmtOrInternalUndeclared
	}

	for _, permit := range c.LocalPermits {
		if err := validatePermit(permit); err != nil {
			return err
		}

		if !known[permit.InputInterface] {
			return fmt.Errorf("%w: %q", errLocalPermitUndeclaredIface, permit.InputInterface)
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
			return fmt.Errorf("%w: %q", errForwardingPathNoFamily, path.ExternalInterface)
		}

		if !known[path.InternalInterface] || !known[path.ExternalInterface] {
			return fmt.Errorf(
				"%w: %q to %q",
				errForwardingPathUndeclared,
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
		return fmt.Errorf("%w: %q", errLocalPermitFamilyInvalid, permit.Family)
	}

	if permit.Source.IsValid() && familyOf(permit.Source) != permit.Family {
		return errLocalPermitSourceFamily
	}

	if permit.Destination.IsValid() && familyOf(permit.Destination) != permit.Family {
		return errLocalPermitDestFamily
	}

	if permit.Protocol != protocolTCP && permit.Protocol != protocolUDP &&
		permit.Protocol != protocolICMP &&
		permit.Protocol != protocolICMPv6 &&
		permit.Protocol != "gre" &&
		permit.Protocol != "ipip" &&
		permit.Protocol != ProtocolIPv6InIPv4 {
		return fmt.Errorf("%w: %q", errLocalPermitProtocol, permit.Protocol)
	}

	if permit.Protocol == ProtocolIPv6InIPv4 && permit.Family != IPv4 {
		return fmt.Errorf("%w: %s", errLocalPermitProtocolRequires4, permit.Protocol)
	}

	if (permit.Protocol != protocolTCP && permit.Protocol != protocolUDP) &&
		(permit.SourcePort != 0 || permit.DestinationPort != 0) {
		return fmt.Errorf("%w: %s", errLocalPermitPortsUnsupported, permit.Protocol)
	}

	if permit.Protocol == protocolICMP && permit.Family != IPv4 ||
		permit.Protocol == protocolICMPv6 && permit.Family != IPv6 {
		return errLocalPermitICMPFamily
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
		slog.Warn("firewall: invalid interface name", "interface", name)

		return fmt.Errorf("%w: %q", errInvalidInterfaceName, name)
	}

	return nil
}

func validSetName(name string) error {
	if name == "" || len(name) > 64 {
		slog.Warn("firewall: invalid set name", "set", name)

		return fmt.Errorf("%w: %q", errInvalidSetName, name)
	}

	for _, ch := range name {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' {
			continue
		}

		slog.Warn("firewall: invalid set name character", "set", name)

		return fmt.Errorf("%w: %q", errInvalidSetName, name)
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
