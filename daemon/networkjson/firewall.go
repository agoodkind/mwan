package networkjson

// WANCONFIG supplies the inputs for the gateway firewall. When it uses OVS,
// the host keeps management and local protocol permits, including permits
// for packets from configured Linux tunnel peers.
//
// Example:
//
//	management-interface "oob_net0" with tcp port 22 -> baseline SSH permit

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
)

const (
	dhcpv4ServerPort = 67
	dhcpv4ClientPort = 68
	dhcpv6ServerPort = 547
	dhcpv6ClientPort = 546
	bgpTCPPort       = 179
	bfdSingleHopPort = 3784
	bfdEchoPort      = 3785
	maxDSCPValue     = 63
)

var (
	errPolicyFirewall         = errors.New("steering-group/policy requires firewall ownership")
	errVXLANPermitPort        = errors.New("VXLAN firewall permit requires a destination UDP port")
	errTunnelPermitProtocol   = errors.New("firewall does not support tunnel protocol")
	errFirewallContainerAbs   = errors.New("steering-group/firewall is absent")
	errProviderInterfaceTwice = errors.New("provider interface appears twice")
	errInterfaceTwice         = errors.New("interface appears twice")
	errMgmtOrInternalMissing  = errors.New(
		"firewall management or internal interface is not declared",
	)
	errMgmtServiceNoPort   = errors.New("firewall management-service has no port")
	errMgmtServiceDup      = errors.New("firewall management-service is duplicated")
	errProviderMarkInvalid = errors.New("firewall provider has invalid mark")
	errProviderDSCPInvalid = errors.New("firewall provider has invalid DSCP")
)

type firewallWire struct {
	ManagementInterface string                  `json:"management-interface"`
	ManagementServices  []managementServiceWire `json:"management-service"`
}

type managementServiceWire struct {
	Protocol      string   `json:"protocol"`
	Port          *uint16  `json:"port"`
	AllowedSource []string `json:"allowed-source"`
}

type baselineDocument struct {
	Interfaces struct {
		Interface []struct {
			Name string          `json:"name"`
			WAN  json.RawMessage `json:"goodkind-mwan-steering:wan"`
			Link struct {
				Tunnel json.RawMessage `json:"tunnel"`
			} `json:"goodkind-mwan-steering:link"`
		} `json:"interface"`
		SteeringGroup struct {
			Routes struct {
				InternalInterfaces []string `json:"internal-interface"`
			} `json:"routes"`
			Firewall *baselineFirewallWire `json:"firewall"`
		} `json:"goodkind-mwan-steering:steering-group"`
	} `json:"ietf-interfaces:interfaces"`
}

type baselineFirewallWire struct {
	ManagementInterface string                  `json:"management-interface"`
	ManagementServices  []managementServiceWire `json:"management-service"`
}

type baselineProvider struct {
	name   string
	tunnel bool
}

func presentMember(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null"
}

// LoadBaseline reads only the local firewall settings needed before full
// network configuration validation.
//
// Daemon startup calls LoadBaseline early on WAN roles so management SSH
// and protocol ports are allowed before libyang and provider validation
// finish. A nil return value means steering-group/firewall is absent.
//
// Example:
//
//	When /etc/mwan/network.json allows SSH port 22 on enmgmt0,
//	LoadBaseline permits that port before full provider validation runs.
func LoadBaseline(path string) (*firewall.BaselineConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Error("networkjson: read firewall baseline failed", "path", path, "err", err)

		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	standard, err := StripComments(data)
	if err != nil {
		slog.Error("networkjson: decode firewall baseline failed", "path", path, "err", err)

		return nil, fmt.Errorf("decode %s: %w", path, err)
	}

	var doc baselineDocument
	if err := json.Unmarshal(standard, &doc); err != nil {
		slog.Error("networkjson: decode firewall baseline failed", "path", path, "err", err)

		return nil, fmt.Errorf("decode %s: %w", path, err)
	}

	group := doc.Interfaces.SteeringGroup
	if group.Firewall == nil {
		return nil, nil
	}

	var (
		providers []baselineProvider
		declared  []string
	)

	for _, entry := range doc.Interfaces.Interface {
		declared = append(declared, entry.Name)
		if presentMember(entry.WAN) {
			providers = append(
				providers,
				baselineProvider{name: entry.Name, tunnel: presentMember(entry.Link.Tunnel)},
			)
		}
	}

	baseline, err := buildBaseline(
		group.Firewall,
		group.Routes.InternalInterfaces,
		declared,
		providers,
	)
	if err != nil {
		slog.Error("networkjson: firewall baseline rejected", "path", path, "err", err)

		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return &baseline, nil
}

func buildBaseline(
	wire *baselineFirewallWire,
	internalInterfaces []string,
	declared []string,
	providers []baselineProvider,
) (firewall.BaselineConfig, error) {
	if wire == nil {
		return firewall.BaselineConfig{}, errFirewallContainerAbs
	}

	services, err := buildManagementServices(wire.ManagementServices)
	if err != nil {
		return firewall.BaselineConfig{}, err
	}

	baseline := firewall.BaselineConfig{
		ManagementInterface: wire.ManagementInterface,
		ManagementServices:  services,
		InternalInterfaces:  internalInterfaces,
		ProviderInterfaces:  nil,
		KnownInterfaces:     declared,
		LocalPermits:        nil,
	}
	seen := make(map[string]bool)

	for _, provider := range providers {
		name := provider.name
		if seen[name] {
			return firewall.BaselineConfig{}, fmt.Errorf("%w: %q", errProviderInterfaceTwice, name)
		}

		seen[name] = true
		baseline.ProviderInterfaces = append(baseline.ProviderInterfaces, name)

		if provider.tunnel {
			continue
		}

		baseline.LocalPermits = append(
			baseline.LocalPermits,
			newPermit(name, firewall.IPv4, "udp", dhcpv4ServerPort, dhcpv4ClientPort),
			newPermit(name, firewall.IPv6, "udp", dhcpv6ServerPort, dhcpv6ClientPort),
		)
	}

	for _, iface := range internalInterfaces {
		for _, family := range []firewall.Family{firewall.IPv4, firewall.IPv6} {
			baseline.LocalPermits = append(
				baseline.LocalPermits,
				newPermit(iface, family, "tcp", 0, bgpTCPPort),
				newPermit(iface, family, "udp", 0, bfdSingleHopPort),
				newPermit(iface, family, "udp", 0, bfdEchoPort),
			)
		}
	}

	if err := baseline.Validate(); err != nil {
		slog.Warn("networkjson: firewall baseline invalid", "err", err)

		return firewall.BaselineConfig{}, fmt.Errorf("steering-group/firewall baseline: %w", err)
	}

	known := make(map[string]bool, len(declared))
	for _, name := range declared {
		if known[name] {
			return firewall.BaselineConfig{}, fmt.Errorf("%w: %q", errInterfaceTwice, name)
		}

		known[name] = true
	}

	for _, iface := range internalInterfaces {
		if !known[iface] {
			return firewall.BaselineConfig{}, fmt.Errorf(
				"internal interface %q %w",
				iface,
				errUndeclaredInterface,
			)
		}
	}

	if !known[baseline.ManagementInterface] {
		return firewall.BaselineConfig{}, errMgmtOrInternalMissing
	}

	return baseline, nil
}

func buildManagementServices(entries []managementServiceWire) ([]firewall.Service, error) {
	services := make([]firewall.Service, 0, len(entries))
	seen := make(map[string]bool)

	for _, entry := range entries {
		if entry.Port == nil {
			return nil, fmt.Errorf("%w: %s", errMgmtServiceNoPort, entry.Protocol)
		}

		key := fmt.Sprintf("%s/%d", entry.Protocol, *entry.Port)
		if seen[key] {
			return nil, fmt.Errorf("%w: %s", errMgmtServiceDup, key)
		}

		seen[key] = true

		service := firewall.Service{Protocol: entry.Protocol, Port: *entry.Port, Sources: nil}
		for _, raw := range entry.AllowedSource {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				slog.Warn(
					"networkjson: management source invalid",
					"service",
					key,
					"source",
					raw,
					"err",
					err,
				)

				return nil, fmt.Errorf(
					"firewall management-service %s allowed-source %q: %w",
					key,
					raw,
					err,
				)
			}

			service.Sources = append(service.Sources, prefix)
		}

		services = append(services, service)
	}

	return services, nil
}

func newPermit(
	iface string,
	family firewall.Family,
	protocol string,
	sourcePort uint16,
	destinationPort uint16,
) firewall.TransportPermit {
	return firewall.TransportPermit{
		InputInterface:  iface,
		Family:          family,
		Source:          netip.Prefix{},
		Destination:     netip.Prefix{},
		Protocol:        protocol,
		SourcePort:      sourcePort,
		DestinationPort: destinationPort,
	}
}

func buildFirewall(doc *document, loaded *Config) (firewall.Config, error) {
	var none firewall.Config

	group := doc.Interfaces.SteeringGroup
	if group.Firewall == nil {
		if len(group.Policies) != 0 {
			return none, errPolicyFirewall
		}

		return none, nil
	}

	var (
		providerInterfaces []baselineProvider
		declared           []string
	)

	for _, entry := range doc.Interfaces.Interface {
		declared = append(declared, entry.Name)
		if entry.WAN != nil {
			tunnel := entry.Link != nil && entry.Link.Tunnel != nil
			providerInterfaces = append(
				providerInterfaces,
				baselineProvider{name: entry.Name, tunnel: tunnel},
			)
		}
	}

	baselineWire := &baselineFirewallWire{
		ManagementInterface: group.Firewall.ManagementInterface,
		ManagementServices:  group.Firewall.ManagementServices,
	}

	baseline, err := buildBaseline(
		baselineWire,
		group.Routes.InternalInterfaces,
		declared,
		providerInterfaces,
	)
	if err != nil {
		return none, err
	}

	permits, err := buildTunnelPermits(loaded.Connections, loaded.OVS == nil)
	if err != nil {
		return none, err
	}

	baseline.LocalPermits = append(baseline.LocalPermits, permits...)
	addBFDPermits(&baseline, loaded)
	applyOVSPacketTrapPermits(&baseline, loaded)
	baselineCopy := baseline
	loaded.FirewallBaseline = &baselineCopy
	if loaded.OVS != nil {
		none.Enabled = true
		none.HostBaseline = &baseline

		if err := baseline.Validate(); err != nil {
			slog.Warn("host firewall baseline rejected", "err", err)

			return none, fmt.Errorf("host firewall baseline: %w", err)
		}

		return none, nil
	}

	var cfg firewall.Config

	cfg.Enabled = true
	cfg.InternalInterfaces = baseline.InternalInterfaces

	for _, raw := range group.Routes.InternalNetworksV4 {
		network, err := netip.ParsePrefix(raw)
		if err != nil {
			return none, fmt.Errorf("firewall internal-network-v4 %q: %w", raw, err)
		}

		cfg.InternalNetworksIPv4 = append(cfg.InternalNetworksIPv4, network)
	}

	cfg.ManagementInterface = baseline.ManagementInterface
	cfg.ManagementServices = baseline.ManagementServices
	cfg.KnownInterfaces = baseline.KnownInterfaces
	cfg.LocalPermits = baseline.LocalPermits

	if err := populateFirewallProviders(&cfg, doc, loaded); err != nil {
		return none, err
	}

	if err := populateFirewallPolicies(&cfg, loaded, group.Policies); err != nil {
		return none, err
	}

	if err := cfg.Validate(); err != nil {
		slog.Warn("networkjson: firewall configuration invalid", "err", err)

		return none, fmt.Errorf("steering-group/firewall: %w", err)
	}

	return cfg, nil
}

// The BGP transport family determines the BFD address family even
// when the peer advertises only IPv6 prefixes.
func addBFDPermits(baseline *firewall.BaselineConfig, loaded *Config) {
	for _, iface := range baseline.ProviderInterfaces {
		wan := loaded.WAN[loaded.ConnectionIDs[iface].String()]
		for _, session := range wan.BGPSessions {
			cfg := session.Session
			if cfg.BFD == nil {
				continue
			}

			family := firewall.IPv6
			if cfg.PeerAddress.Is4() {
				family = firewall.IPv4
			}

			port, _ := cfg.BFDTransport()
			permit := newPermit(iface, family, "udp", 0, port)
			permit.Source = netip.PrefixFrom(cfg.PeerAddress, cfg.PeerAddress.BitLen())
			if cfg.LocalAddress.IsValid() && !cfg.LocalAddress.IsUnspecified() {
				permit.Destination = netip.PrefixFrom(cfg.LocalAddress, cfg.LocalAddress.BitLen())
			}

			baseline.LocalPermits = append(baseline.LocalPermits, permit)
		}
	}
}

func populateFirewallProviders(
	cfg *firewall.Config,
	doc *document,
	loaded *Config,
) error {
	tunnels := tunnelLinks(loaded.Connections)

	for _, entry := range doc.Interfaces.Interface {
		if entry.WAN == nil {
			continue
		}

		id := loaded.ConnectionIDs[entry.Name].String()

		wan, accepted := loaded.WAN[id]
		if !accepted {
			continue
		}

		tunnel := tunnels[entry.Name]
		if wan.FwMark < 0 || uint64(wan.FwMark) > math.MaxUint32 {
			slog.Warn(
				"networkjson: invalid provider fwmark",
				"provider",
				entry.WAN.Name,
				"fwmark",
				wan.FwMark,
			)

			return fmt.Errorf("%w: %s (%d)", errProviderMarkInvalid, entry.WAN.Name, wan.FwMark)
		}

		if wan.ForcedDSCP < 0 || wan.ForcedDSCP > maxDSCPValue {
			slog.Warn(
				"networkjson: invalid provider forced DSCP",
				"provider",
				entry.WAN.Name,
				"dscp",
				wan.ForcedDSCP,
			)

			return fmt.Errorf("%w: %s (%d)", errProviderDSCPInvalid, entry.WAN.Name, wan.ForcedDSCP)
		}

		var provider firewall.Provider

		provider.Interface = wan.Iface
		provider.Mark = uint32(wan.FwMark)
		provider.ForcedDSCP = uint8(wan.ForcedDSCP)

		provider.ReducedMTU = tunnel != nil
		if policy := wan.TranslationV4; policy != nil && policy.Mode == config.TranslationNAPT44 {
			provider.MasqueradeIPv4 = true

			for _, mapping := range policy.StaticMappings {
				provider.StaticMappings = append(
					provider.StaticMappings,
					firewall.Mapping{External: mapping.External, Internal: mapping.Internal},
				)
			}
		}

		cfg.Providers = append(cfg.Providers, provider)
		appendForwardingPaths(cfg, wan.Iface, tunnel == nil)
	}

	return nil
}

func appendForwardingPaths(cfg *firewall.Config, provider string, ipv4 bool) {
	for _, iface := range cfg.InternalInterfaces {
		cfg.Paths = append(
			cfg.Paths,
			firewall.ForwardingPath{
				InternalInterface: iface,
				ExternalInterface: provider,
				IPv4:              ipv4,
				IPv6:              true,
			},
		)
	}
}

func tunnelLinks(connections []interfaceintent.Connection) map[string]*interfaceintent.Tunnel {
	tunnels := make(map[string]*interfaceintent.Tunnel, len(connections))
	for _, connection := range connections {
		if connection.Link != nil && connection.Link.Tunnel != nil {
			tunnels[connection.Name] = connection.Link.Tunnel
		}
	}

	return tunnels
}

func buildTunnelPermits(
	connections []interfaceintent.Connection,
	providerOnly bool,
) ([]firewall.TransportPermit, error) {
	var permits []firewall.TransportPermit

	for _, connection := range connections {
		if connection.Link == nil || connection.Link.Tunnel == nil {
			continue
		}

		if providerOnly && connection.Roles&interfaceintent.RoleProvider == 0 {
			continue
		}

		permit, err := tunnelPermit(connection.Name, connection.Link.Tunnel)
		if err != nil {
			return nil, err
		}

		permits = append(permits, permit)
	}

	return permits, nil
}

func tunnelPermit(name string, tunnel *interfaceintent.Tunnel) (firewall.TransportPermit, error) {
	var protocol string
	var port uint16

	switch tunnel.Protocol {
	case interfaceintent.TunnelProtocol6in4:
		protocol = firewall.ProtocolIPv6InIPv4
	case interfaceintent.TunnelProtocolVXLAN:
		if tunnel.VXLAN == nil || tunnel.VXLAN.DestinationPort == 0 {
			slog.Warn("invalid VXLAN firewall permit", "interface", name, "err", errVXLANPermitPort)

			return firewall.TransportPermit{}, fmt.Errorf(
				"interface %s: %w",
				name,
				errVXLANPermitPort,
			)
		}

		protocol = "udp"
		port = tunnel.VXLAN.DestinationPort
	default:
		slog.Warn(
			"invalid tunnel firewall permit",
			"interface",
			name,
			"protocol",
			tunnel.Protocol,
			"err",
			errTunnelPermitProtocol,
		)

		return firewall.TransportPermit{}, fmt.Errorf(
			"interface %s: %w %q",
			name,
			errTunnelPermitProtocol,
			tunnel.Protocol,
		)
	}

	permit := newPermit(tunnel.Underlay, firewall.IPv4, protocol, 0, port)
	permit.Source = netip.PrefixFrom(tunnel.Remote, tunnel.Remote.BitLen())
	if tunnel.Local.IsValid() {
		permit.Destination = netip.PrefixFrom(tunnel.Local, tunnel.Local.BitLen())
	}

	return permit, nil
}

func applyOVSPacketTrapPermits(baseline *firewall.BaselineConfig, loaded *Config) {
	if loaded.OVS == nil {
		return
	}

	packettrap.ApplyBaselinePermits(baseline, packettrap.ActiveTraps(*loaded.OVS))
}
