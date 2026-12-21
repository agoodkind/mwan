package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/daemon/interfaceintent"
)

var (
	errTunnelRequiresMWAN    = errors.New("tunnel link requires owner mwan")
	errTunnelUnderlayReq     = errors.New("link/tunnel/underlay is required")
	errTunnelRemoteReq       = errors.New("link/tunnel/remote-address is required")
	errTunnelTTLRange        = errors.New("link/tunnel/ttl must be between 1 and 255")
	errTunnelMTUBelowMin     = errors.New("is below the IPv6 minimum")
	errBridgeNoTunnel        = errors.New("bridge link cannot include a tunnel")
	errTunnelAndVLAN         = errors.New("link cannot include both a tunnel and a vlan")
	errTunnelAndBridgeMaster = errors.New("link cannot include both a tunnel and a bridge-master")
	errTunnelNoMatch         = errors.New("tunnel link cannot include a device match")
	errTunnelNoHWAddr        = errors.New("tunnel link cannot include a hardware-address")
	errTunnel6in4NoIPv4      = errors.New(
		"a 6in4 tunnel transports only IPv6 and cannot include ipv4 addresses, DHCP, a gateway, or routes",
	)
	errTunnel6in4ProvNoIPv4   = errors.New("a 6in4 tunnel provider cannot include an ipv4 family")
	errTunnel6in4ProvNeedIPv6 = errors.New("a 6in4 tunnel provider requires an ipv6 family")
	errTunnel6in4ProvNeedGW   = errors.New(
		"a 6in4 tunnel provider requires an ipv6 default route with an explicit gateway",
	)
	errTunnel6in4ProvNeedProb = errors.New(
		"a 6in4 tunnel provider requires an enabled health probe with targets-v6",
	)
	errTunnel6in4ProvNoV4Prob = errors.New("a 6in4 tunnel provider cannot probe targets-v4")
	errTunnelEndpointUnicast  = errors.New("must be a unicast IPv4 address")
	errTunnelSelfUnderlay     = errors.New("tunnel underlay must be another interface")
	errTunnelUnderlayMissing  = errors.New("is not declared")
	errTunnelUnderlayRejected = errors.New("was rejected")
	errTunnelUnderlayIsTunnel = errors.New("is a tunnel")
	errTunnelUnderlayNotProv  = errors.New("is not a provider")
	errTunnelUnderlayNoIPv4   = errors.New("has no ipv4 family")
	errTunnelMTUExceedsUnder  = errors.New("outer header")
	errTunnelDuplicate        = errors.New("configure the same tunnel")
)

func buildIntentTunnel(entry ifaceEntry) (*interfaceintent.Tunnel, error) {
	wire := entry.Link.Tunnel
	if entry.Owner != string(interfaceintent.OwnerMWAN) {
		slog.Warn("networkjson: tunnel requires owner mwan", "interface", entry.Name)

		return nil, fmt.Errorf("interface %s: %w", entry.Name, errTunnelRequiresMWAN)
	}

	if err := rejectTunnelLinkLeaves(entry); err != nil {
		return nil, err
	}

	vxlan, err := buildTunnelVXLAN(entry.Name, wire)
	if err != nil {
		return nil, err
	}

	if wire.Underlay == "" {
		slog.Warn("networkjson: tunnel missing underlay", "interface", entry.Name)

		return nil, fmt.Errorf("interface %s: %w", entry.Name, errTunnelUnderlayReq)
	}

	if wire.RemoteAddress == "" {
		slog.Warn("networkjson: tunnel missing remote-address", "interface", entry.Name)

		return nil, fmt.Errorf("interface %s: %w", entry.Name, errTunnelRemoteReq)
	}

	remote, err := parseTunnelEndpoint(entry.Name, "remote-address", wire.RemoteAddress)
	if err != nil {
		return nil, err
	}

	local := netip.Addr{}
	if wire.LocalAddress != "" {
		local, err = parseTunnelEndpoint(entry.Name, "local-address", wire.LocalAddress)
		if err != nil {
			return nil, err
		}
	}

	if wire.TTL != nil && *wire.TTL == 0 {
		slog.Warn("networkjson: tunnel ttl out of range", "interface", entry.Name, "ttl", *wire.TTL)

		return nil, fmt.Errorf("interface %s: %w", entry.Name, errTunnelTTLRange)
	}

	if entry.Link.MTU != nil && *entry.Link.MTU < interfaceintent.IPv6MinimumMTU {
		slog.Warn(
			"networkjson: tunnel mtu below IPv6 minimum",
			"interface",
			entry.Name,
			"mtu",
			*entry.Link.MTU,
		)

		return nil, fmt.Errorf(
			"interface %s: %s tunnel mtu %d %w %d",
			entry.Name,
			wire.Protocol,
			*entry.Link.MTU,
			errTunnelMTUBelowMin,
			interfaceintent.IPv6MinimumMTU,
		)
	}

	if wire.Protocol == string(interfaceintent.TunnelProtocol6in4) {
		if err := rejectTunnelIPv4(entry); err != nil {
			return nil, err
		}

		if entry.WAN != nil {
			if err := validateTunnelProvider(entry); err != nil {
				return nil, err
			}
		}
	}

	return &interfaceintent.Tunnel{
		Protocol: interfaceintent.TunnelProtocol(wire.Protocol),
		Underlay: wire.Underlay,
		Remote:   remote,
		Local:    local,
		TTL:      wire.TTL,
		VXLAN:    vxlan,
	}, nil
}

func rejectTunnelLinkLeaves(entry ifaceEntry) error {
	link := entry.Link
	if entry.Type == "iana-if-type:bridge" {
		slog.Warn("networkjson: bridge link includes tunnel", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errBridgeNoTunnel)
	}

	if link.VLAN != nil {
		slog.Warn("networkjson: tunnel link includes vlan", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnelAndVLAN)
	}

	if link.BridgeMaster != "" {
		slog.Warn("networkjson: tunnel link includes bridge-master", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnelAndBridgeMaster)
	}

	if link.Match != nil {
		slog.Warn("networkjson: tunnel link includes match", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnelNoMatch)
	}

	if link.HardwareAddress != "" {
		slog.Warn("networkjson: tunnel link includes hardware-address", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnelNoHWAddr)
	}

	return nil
}

func rejectTunnelIPv4(entry ifaceEntry) error {
	family := entry.IPv4
	if family == nil {
		return nil
	}

	dhcp := family.DHCP != nil && *family.DHCP
	if len(family.Address) != 0 || dhcp || family.DHCPv4 != nil || family.Gateway != "" ||
		len(family.Routes) != 0 || len(family.SourceAddresses) != 0 {
		slog.Warn("networkjson: 6in4 tunnel includes ipv4 settings", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnel6in4NoIPv4)
	}

	return nil
}

func validateTunnelProvider(entry ifaceEntry) error {
	if entry.IPv4 != nil {
		slog.Warn("networkjson: 6in4 tunnel provider includes ipv4", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnel6in4ProvNoIPv4)
	}

	if entry.IPv6 == nil {
		slog.Warn("networkjson: 6in4 tunnel provider missing ipv6", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnel6in4ProvNeedIPv6)
	}

	if len(entry.WAN.BGPSessions) == 0 && !tunnelDefaultGateway(entry.IPv6.familyWire) {
		slog.Warn(
			"networkjson: 6in4 tunnel provider missing default route",
			"interface",
			entry.Name,
		)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnel6in4ProvNeedGW)
	}

	probe := entry.WAN.Health
	if probe == nil || probe.Enabled == nil || !*probe.Enabled || len(probe.TargetsV6) == 0 {
		slog.Warn(
			"networkjson: 6in4 tunnel provider missing IPv6 health probe",
			"interface",
			entry.Name,
		)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnel6in4ProvNeedProb)
	}

	if len(probe.TargetsV4) != 0 {
		slog.Warn(
			"networkjson: 6in4 tunnel provider configures targets-v4",
			"interface",
			entry.Name,
		)

		return fmt.Errorf("interface %s: %w", entry.Name, errTunnel6in4ProvNoV4Prob)
	}

	return nil
}

func tunnelDefaultGateway(family familyWire) bool {
	if family.Gateway != "" {
		return true
	}

	for _, route := range family.Routes {
		destination, err := netip.ParsePrefix(route.Destination)
		if err == nil && destination.Bits() == 0 && route.Gateway != "" {
			return true
		}
	}

	return false
}

func parseTunnelEndpoint(name string, leaf string, raw string) (netip.Addr, error) {
	address, err := parseAddress("interface "+name, "link/tunnel/"+leaf, raw)
	if err != nil {
		return netip.Addr{}, err
	}

	rejected := !address.Is4()
	// The ranges are the current network, loopback, and the multicast and reserved space from 224.0.0.0 upward.
	for _, reserved := range []string{"0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3"} {
		rejected = rejected || netip.MustParsePrefix(reserved).Contains(address)
	}

	if rejected {
		slog.Warn(
			"networkjson: tunnel endpoint not unicast IPv4",
			"interface",
			name,
			"leaf",
			leaf,
			"address",
			raw,
		)

		return netip.Addr{}, fmt.Errorf(
			"interface %s: link/tunnel/%s %s %w",
			name,
			leaf,
			raw,
			errTunnelEndpointUnicast,
		)
	}

	return address, nil
}

func tunnelUnderlay(link *interfaceintent.Link) string {
	if link.Tunnel == nil {
		return ""
	}

	return link.Tunnel.Underlay
}

func linkDependencies(link *interfaceintent.Link) []string {
	return []string{vlanParent(link), link.BridgeMaster, tunnelUnderlay(link)}
}

type tunnelEndpoints struct {
	protocol        interfaceintent.TunnelProtocol
	underlay        string
	local           netip.Addr
	remote          netip.Addr
	vni             uint32
	sourcePortMin   uint16
	sourcePortMax   uint16
	destinationPort uint16
}

func validateTunnels(
	connections []interfaceintent.Connection,
	declared map[string]bool,
	indexes map[string]int,
) error {
	owners := make(map[tunnelEndpoints]string)
	receivers := make(map[vxlanReceiver]string)

	for _, connection := range connections {
		if connection.Link == nil || connection.Link.Tunnel == nil {
			continue
		}

		if err := validateTunnelUnderlay(connections, connection, declared, indexes); err != nil {
			return err
		}

		if err := validateTunnelIdentity(connection, owners, receivers); err != nil {
			return err
		}
	}

	return nil
}

func validateTunnelUnderlay(
	connections []interfaceintent.Connection,
	connection interfaceintent.Connection,
	declared map[string]bool,
	indexes map[string]int,
) error {
	tunnel := connection.Link.Tunnel
	if tunnel.Underlay == connection.Name {
		slog.Warn("networkjson: tunnel underlay references self", "interface", connection.Name)

		return fmt.Errorf("interface %s: %w", connection.Name, errTunnelSelfUnderlay)
	}

	if !declared[tunnel.Underlay] {
		slog.Warn(
			"networkjson: tunnel underlay not declared",
			"interface",
			connection.Name,
			"underlay",
			tunnel.Underlay,
		)

		return fmt.Errorf(
			"interface %s: tunnel underlay %s %w",
			connection.Name,
			tunnel.Underlay,
			errTunnelUnderlayMissing,
		)
	}

	index, accepted := indexes[tunnel.Underlay]
	if !accepted {
		slog.Warn(
			"networkjson: tunnel underlay was rejected",
			"interface",
			connection.Name,
			"underlay",
			tunnel.Underlay,
		)

		return fmt.Errorf(
			"interface %s: tunnel underlay %s %w",
			connection.Name,
			tunnel.Underlay,
			errTunnelUnderlayRejected,
		)
	}

	underlay := connections[index]
	if underlay.Link != nil && underlay.Link.Kind == interfaceintent.KindTunnel {
		slog.Warn(
			"networkjson: tunnel underlay is another tunnel",
			"interface",
			connection.Name,
			"underlay",
			tunnel.Underlay,
		)

		return fmt.Errorf(
			"interface %s: tunnel underlay %s %w",
			connection.Name,
			tunnel.Underlay,
			errTunnelUnderlayIsTunnel,
		)
	}

	if connection.Roles&interfaceintent.RoleProvider != 0 {
		if err := validateProviderUnderlay(connection, underlay, tunnel.Underlay); err != nil {
			return err
		}
	}

	overhead := tunnelOverhead(tunnel.Protocol)
	if underlay.Link != nil && underlay.Link.MTU != nil && connection.Link.MTU != nil &&
		uint64(*connection.Link.MTU)+overhead > uint64(*underlay.Link.MTU) {
		slog.Warn(
			"networkjson: tunnel mtu exceeds underlay capacity",
			"interface",
			connection.Name,
			"underlay",
			tunnel.Underlay,
		)

		return fmt.Errorf(
			"interface %s: tunnel mtu %d exceeds underlay %s mtu %d less the %d-byte %w",
			connection.Name,
			*connection.Link.MTU,
			tunnel.Underlay,
			*underlay.Link.MTU,
			overhead,
			errTunnelMTUExceedsUnder,
		)
	}

	return nil
}

func validateProviderUnderlay(
	connection interfaceintent.Connection,
	underlay interfaceintent.Connection,
	underlayName string,
) error {
	if underlay.Roles&interfaceintent.RoleProvider == 0 {
		slog.Warn(
			"networkjson: tunnel provider underlay is not a provider",
			"interface",
			connection.Name,
			"underlay",
			underlayName,
		)

		return fmt.Errorf(
			"interface %s: tunnel provider underlay %s %w",
			connection.Name,
			underlayName,
			errTunnelUnderlayNotProv,
		)
	}

	if underlay.IPv4 == nil {
		slog.Warn(
			"networkjson: tunnel provider underlay missing ipv4",
			"interface",
			connection.Name,
			"underlay",
			underlayName,
		)

		return fmt.Errorf(
			"interface %s: tunnel provider underlay %s %w",
			connection.Name,
			underlayName,
			errTunnelUnderlayNoIPv4,
		)
	}

	return nil
}

func validateTunnelIdentity(
	connection interfaceintent.Connection,
	owners map[tunnelEndpoints]string,
	receivers map[vxlanReceiver]string,
) error {
	tunnel := connection.Link.Tunnel
	endpoints := tunnelEndpoints{
		protocol:        tunnel.Protocol,
		underlay:        tunnel.Underlay,
		local:           tunnel.Local,
		remote:          tunnel.Remote,
		vni:             0,
		sourcePortMin:   0,
		sourcePortMax:   0,
		destinationPort: 0,
	}
	if tunnel.VXLAN != nil {
		endpoints.vni, endpoints.destinationPort = tunnel.VXLAN.VNI, tunnel.VXLAN.DestinationPort
		endpoints.sourcePortMin, endpoints.sourcePortMax = tunnel.VXLAN.SourcePortMin, tunnel.VXLAN.SourcePortMax
	}

	if prior, taken := owners[endpoints]; taken {
		local := "unspecified"
		if tunnel.Local.IsValid() {
			local = tunnel.Local.String()
		}

		slog.Warn(
			"networkjson: duplicate tunnel endpoints",
			"first",
			prior,
			"second",
			connection.Name,
			"underlay",
			tunnel.Underlay,
		)

		return fmt.Errorf(
			"interfaces %s and %s %w (underlay %s, local %s, remote %s)",
			prior,
			connection.Name,
			errTunnelDuplicate,
			tunnel.Underlay,
			local,
			tunnel.Remote,
		)
	}

	owners[endpoints] = connection.Name

	return validateVXLANReceiver(connection.Name, tunnel.VXLAN, receivers)
}
