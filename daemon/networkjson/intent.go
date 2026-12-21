package networkjson

// Both dataplanes use the same connection intent. Each interface declaration
// supplies the link and address settings, and the interface owner determines
// which settings the compiler accepts.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/networkd"
)

const (
	ethernetLinkType = "iana-if-type:ethernetCsmacd"
	bridgeLinkType   = "iana-if-type:bridge"
)

func buildConnection(entry ifaceEntry, id connectionid.ID) (interfaceintent.Connection, error) {
	connection := interfaceintent.Connection{
		ID:         id,
		Name:       entry.Name,
		Type:       entry.Type,
		Enabled:    entry.Enabled,
		Roles:      0,
		Owner:      interfaceintent.Owner(entry.Owner),
		Link:       nil,
		IPv4:       nil,
		IPv6:       nil,
		LeaseStore: entry.LeaseStore,
		Networkd:   nil,
	}
	if entry.WAN != nil {
		connection.Roles |= interfaceintent.RoleProvider
	}

	owner, err := validatedOwner(entry)
	if err != nil {
		return connection, err
	}

	connection.Owner = owner
	if entry.Link != nil {
		link, err := buildIntentLink(entry)
		if err != nil {
			return connection, err
		}

		connection.Link = link
	} else if owner == interfaceintent.OwnerMWAN && entry.Type != ethernetLinkType {
		kind := interfaceintent.KindNamed
		if entry.Type == bridgeLinkType {
			kind = interfaceintent.KindBridge
		}

		connection.Link = &interfaceintent.Link{
			Kind:            kind,
			Match:           interfaceintent.Match{Driver: "", HardwareAddress: ""},
			HardwareAddress: "",
			MTU:             nil,
			VLAN:            nil,
			BridgeMaster:    "",
			Tunnel:          nil,
		}
	}

	if entry.IPv4 != nil {
		ipv4, err := buildIntentV4(entry.Name, *entry.IPv4)
		if err != nil {
			return connection, err
		}

		connection.IPv4 = ipv4
	}

	if entry.IPv6 != nil {
		ipv6, err := buildIntentV6(entry.Name, *entry.IPv6)
		if err != nil {
			return connection, err
		}

		connection.IPv6 = ipv6
	}

	if entry.Networkd != nil {
		files, err := buildIntentFiles(*entry.Networkd)
		if err != nil {
			slog.Error("networkjson: networkd entries invalid", "interface", entry.Name, "err", err)

			return connection, fmt.Errorf("interface %s: %w", entry.Name, err)
		}

		connection.Networkd = files
	}

	if owner == interfaceintent.OwnerMWAN {
		if err := validateMWANConnection(entry, connection); err != nil {
			return connection, err
		}
	}

	if err := validateRenderedConnection(entry, connection); err != nil {
		return connection, err
	}

	return connection, nil
}

var (
	errUnknownOwner         = errors.New("unknown owner")
	errExternalLinkFiles    = errors.New("external owner cannot set link-files")
	errNetworkdLinkFilesReq = errors.New("networkd owner requires link-files")
	errLeaseStoreRelative   = errors.New("lease-store must be an absolute path")
	errHandAuthoredIntent   = errors.New(
		"hand-authored files cannot include a renderable link or address intent",
	)
	errInvalidLinkFiles     = errors.New("invalid link-files")
	errRenderedLinkNoCont   = errors.New("rendered link requires a link container")
	errMWANConnIDRequired   = errors.New("mwan owner requires connection-id")
	errMWANLinkRequired     = errors.New("mwan owner requires a link")
	errMWANOwnerUnsupported = errors.New(
		"mwan owner cannot use networkd files, a lease store, or steering without a provider",
	)
	errMWANProvNeedsFamily = errors.New("mwan provider requires an address family")
	errMWANMappingDelivery = errors.New("mwan provider mapping requires delivery local or routed")
	errMWANIPv4Unsupported = errors.New(
		"mwan ipv4 supports local addresses, forwarding, DHCPv4, and an optional gateway or metric only",
	)
	errMWANFamilyUnsupported = errors.New(
		"mwan family supports static local addresses and an optional gateway with route metric only",
	)
	errGatewayWrongFamily   = errors.New("gateway has wrong address family")
	errInvalidLocalAddress  = errors.New("invalid local address")
	errMWANIPv4SourceAddr   = errors.New("mwan ipv4 does not support source addresses")
	errMWANIPv6ForwardAddr  = errors.New("mwan ipv6 does not support forwarding addresses")
	errIPv6RARequiresAccept = errors.New(
		"ipv6 autoconf, RA default route and RA DNS require accept-ra",
	)
	errIPv6RAMetricNeedsDef = errors.New(
		"ipv6 RA route metric requires an accepted RA default route",
	)
	errIPv6RAMetricZero     = errors.New("ipv6 RA route metric must be greater than zero")
	errIPv4GWWithDHCPRoutes = errors.New("ipv4 cannot combine a static gateway with DHCP routes")
	errIPv4DHCPv4NeedsDHCP  = errors.New("ipv4/dhcpv4 requires ipv4/dhcp true")
	errIPv4DHCPRouteMetric  = errors.New("ipv4 DHCP routes require route-metric")
	errDHCPv4ClientIDFormat = errors.New("expected hex: followed by 2 to 255 bytes")
	errMWANLinkNameLen      = errors.New("mwan link name must contain 1 to 15 ASCII characters")
	errMWANLinkNameChar     = errors.New("mwan link name contains an invalid character")
	errMWANLinkNameReserved = errors.New("mwan link name is reserved")
	errIPv4DHCPRequired     = errors.New("ipv4/dhcp is required")
	errIPv6DHCPRequired     = errors.New("ipv6/dhcp is required")
	errNetdDisabledIface    = errors.New("networkd renderer does not support disabled interfaces")
	errNetdBridgeCreate     = errors.New("networkd renderer does not support bridge creation")
	errNetdLeaseStore       = errors.New("networkd owner does not support lease-store")
	errNetdDisabledIPv4     = errors.New("networkd renderer does not support disabled ipv4")
	errNetdTypedIPv4Client  = errors.New(
		"networkd renderer does not support typed ipv4 client options",
	)
	errNetdDisabledIPv6    = errors.New("networkd renderer does not support disabled ipv6")
	errNetdDelegationIAID  = errors.New("networkd renderer does not support delegation iaid")
	errNetdTypedIPv6Client = errors.New(
		"networkd renderer does not support typed ipv6 client, router, or forwarding options",
	)
	errBridgeNoVLAN      = errors.New("bridge link cannot include a vlan")
	errVLANIDRequired    = errors.New("link/vlan/id is required")
	errBridgeMatchOrVLAN = errors.New("bridge link cannot include a device match or vlan")
	errLinkIdentityCount = errors.New(
		"link requires exactly one identity (driver, hardware-address, or vlan)",
	)
	errMWANPhysicalMACReq    = errors.New("mwan physical link requires a hardware-address match")
	errAddrMissingPrefixLen  = errors.New("address has no prefix-length")
	errDelegDUIDTypeConflict = errors.New("delegation and dhcpv6-client duid-type conflict")
	errDelegDUIDConflict     = errors.New("delegation and dhcpv6-client duid conflict")
	errDelegWithoutRAConfl   = errors.New("delegation and dhcpv6-client without-ra conflict")
	errDelegIAIDConflict     = errors.New("delegation and dhcpv6-client ia-pd-iaid conflict")
	errUnitSectionNoIndex    = errors.New("networkd file has a section with no index")
	errUnitEntryNoIndex      = errors.New("networkd file section has an entry with no index")
)

func validatedOwner(entry ifaceEntry) (interfaceintent.Owner, error) {
	owner := interfaceintent.Owner(entry.Owner)
	if owner == "" {
		if entry.LinkFiles != "" {
			owner = interfaceintent.OwnerNetworkd
		} else {
			owner = interfaceintent.OwnerExternal
		}
	}

	if owner == interfaceintent.OwnerMWAN {
		return owner, validateMWANOwner(entry)
	}

	if owner != interfaceintent.OwnerNetworkd && owner != interfaceintent.OwnerExternal {
		slog.Warn("networkjson: unknown interface owner", "interface", entry.Name, "owner", owner)

		return owner, fmt.Errorf("interface %s: %w: %q", entry.Name, errUnknownOwner, owner)
	}

	if owner == interfaceintent.OwnerExternal && entry.LinkFiles != "" {
		slog.Warn("networkjson: external owner sets link-files", "interface", entry.Name)

		return owner, fmt.Errorf("interface %s: %w", entry.Name, errExternalLinkFiles)
	}

	if owner == interfaceintent.OwnerNetworkd && entry.LinkFiles == "" {
		slog.Warn("networkjson: networkd owner missing link-files", "interface", entry.Name)

		return owner, fmt.Errorf("interface %s: %w", entry.Name, errNetworkdLinkFilesReq)
	}

	if entry.LeaseStore != "" && !filepath.IsAbs(entry.LeaseStore) {
		slog.Warn(
			"networkjson: relative lease-store path",
			"interface",
			entry.Name,
			"lease_store",
			entry.LeaseStore,
		)

		return owner, fmt.Errorf("interface %s: %w", entry.Name, errLeaseStoreRelative)
	}

	if entry.LinkFiles == linkFilesHandAuthored &&
		(entry.Link != nil || entry.Networkd != nil || handAuthoredAddressing(entry)) {
		slog.Warn("networkjson: hand-authored link-files includes intent", "interface", entry.Name)

		return owner, fmt.Errorf("interface %s: %w", entry.Name, errHandAuthoredIntent)
	}

	if entry.LinkFiles != "" && entry.LinkFiles != linkFilesRendered &&
		entry.LinkFiles != linkFilesHandAuthored {
		slog.Warn(
			"networkjson: invalid link-files value",
			"interface",
			entry.Name,
			"link_files",
			entry.LinkFiles,
		)

		return owner, fmt.Errorf(
			"interface %s: %w: %q",
			entry.Name,
			errInvalidLinkFiles,
			entry.LinkFiles,
		)
	}

	if entry.LinkFiles == linkFilesRendered && entry.Link == nil {
		slog.Warn("networkjson: rendered link missing link container", "interface", entry.Name)

		return owner, fmt.Errorf("interface %s: %w", entry.Name, errRenderedLinkNoCont)
	}

	return owner, nil
}

func validateMWANOwner(entry ifaceEntry) error {
	if err := validateOwnedLinkName(entry.Name); err != nil {
		slog.Warn("networkjson: invalid owned link name", "interface", entry.Name, "err", err)

		return fmt.Errorf("interface %q: %w", entry.Name, err)
	}

	if entry.ConnectionID == "" {
		return fmt.Errorf("interface %s: %w", entry.Name, errMWANConnIDRequired)
	}

	if entry.Link == nil && entry.Type == ethernetLinkType {
		return fmt.Errorf("interface %s: %w", entry.Name, errMWANLinkRequired)
	}

	if entry.LinkFiles != "" || entry.Networkd != nil || entry.LeaseStore != "" ||
		(entry.WAN == nil && entry.Steering != nil) {
		return fmt.Errorf("interface %s: %w", entry.Name, errMWANOwnerUnsupported)
	}

	if err := validateMWANFamily(
		entry.Name,
		string(FamilyIPv4),
		intentFamilyV4Wire(entry.IPv4),
		entry.WAN != nil,
	); err != nil {
		return err
	}

	if err := validateMWANFamily(
		entry.Name,
		string(FamilyIPv6),
		intentFamilyV6Wire(entry.IPv6),
		entry.WAN != nil,
	); err != nil {
		return err
	}

	if entry.WAN != nil {
		return validateMWANProvider(entry)
	}

	return nil
}

func validateMWANProvider(entry ifaceEntry) error {
	if entry.IPv4 == nil && entry.IPv6 == nil {
		slog.Warn("networkjson: mwan provider missing address family", "interface", entry.Name)

		return fmt.Errorf("interface %s: %w", entry.Name, errMWANProvNeedsFamily)
	}

	if entry.IPv4 != nil && entry.IPv4.Translation != nil {
		for _, mapping := range entry.IPv4.Translation.StaticMappings {
			if mapping.Delivery != string(interfaceintent.DeliveryLocal) &&
				mapping.Delivery != string(interfaceintent.DeliveryRouted) {
				slog.Warn(
					"networkjson: invalid mwan mapping delivery",
					"interface",
					entry.Name,
					"external",
					mapping.External,
				)

				return fmt.Errorf(
					"interface %s: %w: %s",
					entry.Name,
					errMWANMappingDelivery,
					mapping.External,
				)
			}
		}
	}

	return nil
}

func intentFamilyV4Wire(family *familyV4) *familyWire {
	if family == nil {
		return nil
	}

	return &family.familyWire
}

func intentFamilyV6Wire(family *familyV6) *familyWire {
	if family == nil {
		return nil
	}

	return &family.familyWire
}

func validateMWANFamily(name, family string, wire *familyWire, provider bool) error {
	if wire == nil {
		return nil
	}

	dhcpv4 := family == string(FamilyIPv4) && wire.DHCP != nil && *wire.DHCP
	raMetric := family == string(FamilyIPv6) && wire.Gateway == "" && wire.RouteMetric != nil
	if wire.Enabled != nil && !*wire.Enabled ||
		(wire.Translation != nil && !provider) ||
		wire.RouteMetric != nil && wire.Gateway == "" && !dhcpv4 && !raMetric {
		if family == string(FamilyIPv4) {
			slog.Warn("networkjson: unsupported mwan ipv4 setting", "interface", name)

			return fmt.Errorf("interface %s: %w", name, errMWANIPv4Unsupported)
		}

		slog.Warn(
			"networkjson: unsupported mwan family setting",
			"interface",
			name,
			"family",
			family,
		)

		return fmt.Errorf("interface %s: %s: %w", name, family, errMWANFamilyUnsupported)
	}

	return nil
}

func validateMWANStaticFamily(name, family string, intent *interfaceintent.Family) error {
	if intent.Gateway.IsValid() && intent.Gateway.Is4() != (family == string(FamilyIPv4)) {
		slog.Warn(
			"networkjson: gateway address family mismatch",
			"interface",
			name,
			"family",
			family,
		)

		return fmt.Errorf("interface %s: %s: %w", name, family, errGatewayWrongFamily)
	}

	for _, address := range intent.Addresses {
		if !address.Prefix.IsValid() || address.Prefix.Addr().Is4() != (family == string(
			FamilyIPv4,
		)) ||
			address.Prefix.Addr().IsMulticast() ||
			address.Prefix.Addr().IsUnspecified() {
			slog.Warn(
				"networkjson: invalid mwan local address",
				"interface",
				name,
				"family",
				family,
				"prefix",
				address.Prefix,
			)

			return fmt.Errorf(
				"interface %s: %s: %w: %s",
				name,
				family,
				errInvalidLocalAddress,
				address.Prefix,
			)
		}
	}

	return nil
}

func validateMWANConnection(entry ifaceEntry, connection interfaceintent.Connection) error {
	if entry.IPv4 != nil {
		if len(entry.IPv4.SourceAddresses) != 0 {
			slog.Warn(
				"networkjson: mwan ipv4 source addresses unsupported",
				"interface",
				entry.Name,
			)

			return fmt.Errorf("interface %s: %w", entry.Name, errMWANIPv4SourceAddr)
		}

		if err := validateMWANDHCPv4(entry.Name, entry.IPv4); err != nil {
			return err
		}

		if err := validateMWANStaticFamily(
			entry.Name,
			string(FamilyIPv4),
			&connection.IPv4.Family,
		); err != nil {
			return err
		}
	}

	if entry.IPv6 != nil {
		return validateMWANIPv6(entry.Name, entry.IPv6, connection.IPv6)
	}

	return nil
}

func validateMWANIPv6(name string, wire *familyV6, intent *interfaceintent.IPv6) error {
	if len(wire.ForwardingAddresses) != 0 {
		slog.Warn("networkjson: mwan ipv6 forwarding addresses unsupported", "interface", name)

		return fmt.Errorf("interface %s: %w", name, errMWANIPv6ForwardAddr)
	}

	if wire.DHCP != nil && *wire.DHCP || wire.Delegation != nil || wire.DHCPv6 != nil {
		if err := ValidateOwnedDHCPv6(name, intent); err != nil {
			return err
		}
	}

	acceptsRA := wire.AcceptRA != nil && *wire.AcceptRA
	if !acceptsRA && (wire.AutoConf != nil && *wire.AutoConf ||
		wire.AcceptRADefaultRoute != nil && *wire.AcceptRADefaultRoute ||
		wire.UseRADNS != nil && *wire.UseRADNS) {
		slog.Warn("networkjson: ipv6 RA option requires accept-ra", "interface", name)

		return fmt.Errorf("interface %s: %w", name, errIPv6RARequiresAccept)
	}

	if wire.RouteMetric != nil && wire.Gateway == "" {
		if !acceptsRA || wire.AcceptRADefaultRoute != nil && !*wire.AcceptRADefaultRoute {
			slog.Warn("networkjson: ipv6 RA route metric missing default route", "interface", name)

			return fmt.Errorf("interface %s: %w", name, errIPv6RAMetricNeedsDef)
		}

		if *wire.RouteMetric == 0 {
			slog.Warn("networkjson: ipv6 RA route metric is zero", "interface", name)

			return fmt.Errorf("interface %s: %w", name, errIPv6RAMetricZero)
		}
	}

	return validateMWANStaticFamily(name, string(FamilyIPv6), &intent.Family)
}

func validateMWANDHCPv4(name string, family *familyV4) error {
	dhcp := family.DHCP != nil && *family.DHCP
	routesEnabled := family.DHCPv4 == nil || family.DHCPv4.UseRoutes == nil ||
		*family.DHCPv4.UseRoutes
	if dhcp && family.Gateway != "" && routesEnabled {
		return fmt.Errorf("interface %s: %w", name, errIPv4GWWithDHCPRoutes)
	}

	if family.DHCPv4 != nil && !dhcp {
		return fmt.Errorf("interface %s: %w", name, errIPv4DHCPv4NeedsDHCP)
	}

	if family.DHCPv4 != nil {
		if _, err := DecodeDHCPv4ClientID(family.DHCPv4.ClientID); err != nil {
			slog.Error("networkjson: DHCPv4 client ID invalid", "interface", name, "err", err)

			return fmt.Errorf("interface %s: ipv4/dhcpv4/client-id: %w", name, err)
		}
	}

	if dhcp && routesEnabled && family.RouteMetric == nil {
		return fmt.Errorf("interface %s: %w", name, errIPv4DHCPRouteMetric)
	}

	return nil
}

// DecodeDHCPv4ClientID decodes a hex-encoded DHCP option 61 client ID.
//
// Interface validation and DHCPv4 client setup call DecodeDHCPv4ClientID
// with the raw configuration string. Empty input returns nil bytes; nonempty
// values must start with "hex:" and decode to between 2 and 255 bytes.
//
// Example:
//
//	DHCP option 61 value "hex:010203040506" decodes to 6 bytes. A value
//	missing the "hex:" prefix fails decoding.
func DecodeDHCPv4ClientID(value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}

	if !strings.HasPrefix(value, "hex:") {
		return nil, errDHCPv4ClientIDFormat
	}

	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "hex:"))
	if err != nil || len(decoded) < 2 || len(decoded) > 255 {
		return nil, errDHCPv4ClientIDFormat
	}

	return decoded, nil
}

func validateOwnedLinkName(name string) error {
	if len(name) == 0 || len(name) > 15 {
		return errMWANLinkNameLen
	}

	for index := range len(name) {
		char := name[index]
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' ||
			char >= '0' && char <= '9' || char == '_' || char == '-' || char == '.' {
			continue
		}

		return errMWANLinkNameChar
	}

	if name == "." || name == ".." {
		slog.Warn("networkjson: reserved mwan link name", "interface", name)

		return fmt.Errorf("%w: %q", errMWANLinkNameReserved, name)
	}

	return nil
}

func validateRenderedConnection(entry ifaceEntry, connection interfaceintent.Connection) error {
	if entry.LinkFiles != linkFilesRendered {
		return nil
	}

	if entry.WAN != nil {
		if connection.IPv4 != nil && connection.IPv4.DHCP == nil {
			return fmt.Errorf("interface %s: %w", entry.Name, errIPv4DHCPRequired)
		}

		if connection.IPv6 != nil && connection.IPv6.DHCP == nil {
			return fmt.Errorf("interface %s: %w", entry.Name, errIPv6DHCPRequired)
		}
	}

	if err := unsupportedNetworkdIntent(connection); err != nil {
		return err
	}

	if err := networkd.Validate(connection); err != nil {
		slog.Error(
			"networkjson: networkd configuration invalid",
			"interface",
			entry.Name,
			"err",
			err,
		)

		return fmt.Errorf("interface %s: %w", entry.Name, err)
	}

	return nil
}

func unsupportedNetworkdIntent(connection interfaceintent.Connection) error {
	if connection.Enabled != nil && !*connection.Enabled {
		slog.Warn(
			"networkjson: networkd disabled interface unsupported",
			"interface",
			connection.Name,
		)

		return fmt.Errorf("interface %s: %w", connection.Name, errNetdDisabledIface)
	}

	if connection.Link != nil && connection.Link.Kind == interfaceintent.KindBridge {
		slog.Warn("networkjson: networkd bridge creation unsupported", "interface", connection.Name)

		return fmt.Errorf("interface %s: %w", connection.Name, errNetdBridgeCreate)
	}

	if connection.LeaseStore != "" {
		slog.Warn("networkjson: networkd lease-store unsupported", "interface", connection.Name)

		return fmt.Errorf("interface %s: %w", connection.Name, errNetdLeaseStore)
	}

	if connection.IPv4 != nil {
		ipv4 := connection.IPv4
		if ipv4.Enabled != nil && !*ipv4.Enabled {
			slog.Warn(
				"networkjson: networkd disabled ipv4 unsupported",
				"interface",
				connection.Name,
			)

			return fmt.Errorf("interface %s: %w", connection.Name, errNetdDisabledIPv4)
		}

		if ipv4.DHCPv4 != nil {
			slog.Warn(
				"networkjson: networkd typed ipv4 client unsupported",
				"interface",
				connection.Name,
			)

			return fmt.Errorf("interface %s: %w", connection.Name, errNetdTypedIPv4Client)
		}
	}

	if connection.IPv6 != nil {
		ipv6 := connection.IPv6
		if ipv6.Enabled != nil && !*ipv6.Enabled {
			slog.Warn(
				"networkjson: networkd disabled ipv6 unsupported",
				"interface",
				connection.Name,
			)

			return fmt.Errorf("interface %s: %w", connection.Name, errNetdDisabledIPv6)
		}

		if ipv6.Delegation != nil && ipv6.Delegation.IAID != nil {
			slog.Warn(
				"networkjson: networkd delegation iaid unsupported",
				"interface",
				connection.Name,
			)

			return fmt.Errorf("interface %s: %w", connection.Name, errNetdDelegationIAID)
		}

		if ipv6.DHCPv6 != nil || ipv6.AutoConf != nil || ipv6.AcceptRADefaultRoute != nil ||
			ipv6.UseRADNS != nil ||
			len(ipv6.ForwardingAddresses) > 0 {
			slog.Warn(
				"networkjson: networkd typed ipv6 options unsupported",
				"interface",
				connection.Name,
			)

			return fmt.Errorf("interface %s: %w", connection.Name, errNetdTypedIPv6Client)
		}
	}

	return nil
}

func buildIntentLink(entry ifaceEntry) (*interfaceintent.Link, error) {
	wire := entry.Link
	link := &interfaceintent.Link{
		Kind:            interfaceintent.KindPhysical,
		Match:           interfaceintent.Match{Driver: "", HardwareAddress: ""},
		HardwareAddress: wire.HardwareAddress,
		MTU:             wire.MTU,
		VLAN:            nil,
		BridgeMaster:    wire.BridgeMaster,
		Tunnel:          nil,
	}
	if wire.Tunnel != nil {
		tunnel, err := buildIntentTunnel(entry)
		if err != nil {
			return nil, err
		}

		link.Kind, link.Tunnel = interfaceintent.KindTunnel, tunnel

		return link, nil
	}

	if entry.Type == "iana-if-type:bridge" {
		link.Kind = interfaceintent.KindBridge
	}

	if wire.Match != nil {
		link.Match = interfaceintent.Match{
			Driver:          wire.Match.Driver,
			HardwareAddress: wire.Match.HardwareAddress,
		}
	}

	identities := 0
	if link.Match.Driver != "" {
		identities++
	}

	if link.Match.HardwareAddress != "" {
		identities++
	}

	if wire.VLAN != nil {
		if link.Kind == interfaceintent.KindBridge &&
			entry.Owner == string(interfaceintent.OwnerMWAN) {
			slog.Warn("networkjson: bridge link cannot include vlan", "interface", entry.Name)

			return nil, fmt.Errorf("interface %s: %w", entry.Name, errBridgeNoVLAN)
		}

		identities++
		if wire.VLAN.ID == nil {
			slog.Warn("networkjson: vlan id missing", "interface", entry.Name)

			return nil, fmt.Errorf("interface %s: %w", entry.Name, errVLANIDRequired)
		}

		link.Kind = interfaceintent.KindVLAN
		link.VLAN = &interfaceintent.VLAN{Parent: wire.VLAN.Parent, ID: *wire.VLAN.ID}
	}

	if entry.Owner == string(interfaceintent.OwnerMWAN) &&
		link.Kind == interfaceintent.KindPhysical &&
		entry.Type != ethernetLinkType &&
		identities == 0 {
		link.Kind = interfaceintent.KindNamed

		return link, nil
	}

	if err := validateLinkIdentities(entry, link, identities); err != nil {
		return nil, err
	}

	return link, nil
}

func validateLinkIdentities(
	entry ifaceEntry,
	link *interfaceintent.Link,
	identities int,
) error {
	if entry.LinkFiles == linkFilesRendered || entry.Owner == string(interfaceintent.OwnerMWAN) {
		if link.Kind == interfaceintent.KindBridge {
			if identities != 0 {
				slog.Warn(
					"networkjson: bridge link includes match or vlan",
					"interface",
					entry.Name,
				)

				return fmt.Errorf("interface %s: %w", entry.Name, errBridgeMatchOrVLAN)
			}
		} else if identities != 1 {
			slog.Warn(
				"networkjson: link identity count invalid",
				"interface",
				entry.Name,
				"count",
				identities,
			)

			return fmt.Errorf(
				"interface %s: %w, got %d",
				entry.Name,
				errLinkIdentityCount,
				identities,
			)
		}
	}

	if entry.Owner == string(interfaceintent.OwnerMWAN) &&
		link.Kind == interfaceintent.KindPhysical &&
		link.Match.HardwareAddress == "" {
		slog.Warn(
			"networkjson: mwan physical link missing hardware-address match",
			"interface",
			entry.Name,
		)

		return fmt.Errorf("interface %s: %w", entry.Name, errMWANPhysicalMACReq)
	}

	return nil
}

func buildIntentFamily(
	name string,
	family string,
	wire familyWire,
) (interfaceintent.Family, error) {
	built := interfaceintent.Family{
		Enabled:       wire.Enabled,
		Forwarding:    wire.Forwarding,
		Addresses:     nil,
		DHCP:          wire.DHCP,
		Gateway:       netip.Addr{},
		RouteMetric:   wire.RouteMetric,
		DNS:           nil,
		SearchDomains: nil,
		Routes:        nil,
	}
	for _, address := range wire.Address {
		addr, err := parseAddress("interface "+name, family+"/address", address.IP)
		if err != nil {
			return built, err
		}

		if address.PrefixLength == nil {
			slog.Warn(
				"networkjson: address missing prefix-length",
				"interface",
				name,
				"family",
				family,
				"ip",
				address.IP,
			)

			return built, fmt.Errorf(
				"interface %s: %s/address %s: %w",
				name,
				family,
				address.IP,
				errAddrMissingPrefixLen,
			)
		}

		prefix := netip.PrefixFrom(addr, int(*address.PrefixLength))
		built.Addresses = append(
			built.Addresses,
			interfaceintent.Address{Prefix: prefix, Purpose: interfaceintent.PurposeLocal},
		)
	}

	if wire.Gateway != "" {
		gateway, err := parseAddress("interface "+name, family+"/gateway", wire.Gateway)
		if err != nil {
			return built, err
		}

		built.Gateway = gateway
	}

	routes, err := buildIntentRoutes(name, family, wire.Routes, built.Gateway.IsValid())
	if err != nil {
		return built, err
	}

	built.Routes = routes
	if wire.Resolver != nil {
		for _, raw := range wire.Resolver.DNSServers {
			server, err := parseAddress("interface "+name, family+"/resolver/dns", raw)
			if err != nil {
				return built, err
			}

			built.DNS = append(built.DNS, server)
		}

		built.SearchDomains = append(built.SearchDomains, wire.Resolver.SearchDomains...)
	}

	return built, nil
}

func buildIntentV4(name string, wire familyV4) (*interfaceintent.IPv4, error) {
	shared, err := buildIntentFamily(name, string(FamilyIPv4), wire.familyWire)
	if err != nil {
		return nil, err
	}

	built := &interfaceintent.IPv4{Family: shared, SourceAddresses: nil, DHCPv4: nil}
	for _, raw := range wire.SourceAddresses {
		address, err := parseAddress("interface "+name, "ipv4/source-addresses", raw)
		if err != nil {
			return nil, err
		}

		built.SourceAddresses = append(built.SourceAddresses, address)
	}

	if wire.DHCPv4 != nil {
		built.DHCPv4 = &interfaceintent.DHCPv4{
			ClientID:  wire.DHCPv4.ClientID,
			UseDNS:    wire.DHCPv4.UseDNS,
			UseRoutes: wire.DHCPv4.UseRoutes,
		}
	}

	return built, nil
}

func buildIntentV6(name string, wire familyV6) (*interfaceintent.IPv6, error) {
	shared, err := buildIntentFamily(name, string(FamilyIPv6), wire.familyWire)
	if err != nil {
		return nil, err
	}

	built := &interfaceintent.IPv6{
		Family:               shared,
		AcceptRA:             wire.AcceptRA,
		AutoConf:             wire.AutoConf,
		AcceptRADefaultRoute: wire.AcceptRADefaultRoute,
		UseRADNS:             wire.UseRADNS,
		Delegation:           nil,
		DHCPv6:               nil,
		ForwardingAddresses:  nil,
	}
	if wire.Delegation != nil {
		delegation := &interfaceintent.Delegation{
			Hint:                  netip.Prefix{},
			DUIDType:              wire.Delegation.DUIDType,
			DUID:                  wire.Delegation.DUID,
			WithoutRA:             wire.Delegation.WithoutRA,
			UseDelegatedPrefix:    wire.Delegation.UseDelegatedPrefix,
			RouterLifetimeSeconds: wire.Delegation.RouterLifetimeSeconds,
			IAID:                  wire.Delegation.IAID,
		}
		if wire.Delegation.Hint != "" {
			hint, err := netip.ParsePrefix(wire.Delegation.Hint)
			if err != nil {
				slog.Error("networkjson: delegation hint invalid", "interface", name, "err", err)

				return nil, fmt.Errorf("interface %s: ipv6/delegation/hint: %w", name, err)
			}

			delegation.Hint = hint
		}

		built.Delegation = delegation
	}

	if wire.DHCPv6 != nil {
		client := wire.DHCPv6
		built.DHCPv6 = &interfaceintent.DHCPv6{
			DUIDType:       client.DUIDType,
			DUID:           client.DUID,
			IANAIAID:       client.IANAIAID,
			IAPDIAID:       client.IAPDIAID,
			RequestAddress: client.RequestAddress,
			RequestPrefix:  client.RequestPrefix,
			WithoutRA:      client.WithoutRA,
			UseDNS:         client.UseDNS,
		}
		if built.Delegation != nil {
			if err := validateDelegationClient(name, *built.Delegation, *built.DHCPv6); err != nil {
				return nil, err
			}
		}
	}

	for _, raw := range wire.ForwardingAddresses {
		address, err := parseAddress("interface "+name, "ipv6/forwarding-address", raw.Address)
		if err != nil {
			return nil, err
		}

		built.ForwardingAddresses = append(
			built.ForwardingAddresses,
			interfaceintent.ForwardingAddress{
				Address:  address,
				Delivery: interfaceintent.AddressDelivery(raw.Delivery),
			},
		)
	}

	return built, nil
}

func validateDelegationClient(
	name string,
	delegation interfaceintent.Delegation,
	client interfaceintent.DHCPv6,
) error {
	if delegation.DUIDType != "" && client.DUIDType != "" &&
		delegation.DUIDType != client.DUIDType {
		slog.Warn("networkjson: delegation and dhcpv6-client duid-type conflict", "interface", name)

		return fmt.Errorf("interface %s: %w", name, errDelegDUIDTypeConflict)
	}

	if delegation.DUID != "" && client.DUID != "" && delegation.DUID != client.DUID {
		slog.Warn("networkjson: delegation and dhcpv6-client duid conflict", "interface", name)

		return fmt.Errorf("interface %s: %w", name, errDelegDUIDConflict)
	}

	if delegation.WithoutRA != "" && client.WithoutRA != "" &&
		delegation.WithoutRA != client.WithoutRA {
		slog.Warn(
			"networkjson: delegation and dhcpv6-client without-ra conflict",
			"interface",
			name,
		)

		return fmt.Errorf("interface %s: %w", name, errDelegWithoutRAConfl)
	}

	if delegation.IAID != nil && client.IAPDIAID != nil && *delegation.IAID != *client.IAPDIAID {
		slog.Warn(
			"networkjson: delegation and dhcpv6-client ia-pd-iaid conflict",
			"interface",
			name,
		)

		return fmt.Errorf("interface %s: %w", name, errDelegIAIDConflict)
	}

	return nil
}

func buildIntentFiles(container networkdContainer) ([]interfaceintent.UnitFile, error) {
	files := make([]interfaceintent.UnitFile, 0, len(container.Files))
	for _, file := range container.Files {
		built := interfaceintent.UnitFile{Kind: file.Kind, Sections: nil}
		for _, section := range file.Sections {
			if section.Index == nil {
				slog.Warn("networkjson: networkd section missing index", "file_kind", file.Kind)

				return nil, fmt.Errorf("%w: %s", errUnitSectionNoIndex, file.Kind)
			}

			builtSection := interfaceintent.UnitSection{
				Index:   *section.Index,
				Name:    section.Name,
				Entries: nil,
			}
			for _, entry := range section.Entries {
				if entry.Index == nil {
					slog.Warn(
						"networkjson: networkd entry missing index",
						"file_kind",
						file.Kind,
						"section",
						section.Name,
					)

					return nil, fmt.Errorf(
						"%w: %s section %s",
						errUnitEntryNoIndex,
						file.Kind,
						section.Name,
					)
				}

				builtSection.Entries = append(
					builtSection.Entries,
					interfaceintent.UnitEntry{
						Index: *entry.Index,
						Key:   entry.Key,
						Value: entry.Value,
					},
				)
			}

			built.Sections = append(built.Sections, builtSection)
		}

		files = append(files, built)
	}

	return files, nil
}

func staticV4Source(connection interfaceintent.Connection) string {
	if connection.IPv4 == nil || len(connection.IPv4.Addresses) == 0 {
		return ""
	}

	return connection.IPv4.Addresses[0].Prefix.Addr().String()
}
