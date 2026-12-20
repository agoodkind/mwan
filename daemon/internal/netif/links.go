package netif

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/gateway/interfaceintent"
)

// sysClassNet is where the kernel exposes each link's device, whose driver
// symlink names the driver bound to it.
const sysClassNet = "/sys/class/net"

// LinkIdentity is what the network manager matches a device by: the name it
// carries now, its hardware address in lower-case colon form, and the driver
// bound to its device. A link with no device, such as a bridge or a VLAN,
// has an empty driver.
type LinkIdentity struct {
	Name            string
	HardwareAddress string
	Driver          string
}

// ListLinkIdentities lists every link the kernel holds with the identity
// the network manager matches it by.
func ListLinkIdentities(log *slog.Logger) ([]LinkIdentity, error) {
	links, err := netlink.LinkList()
	if err != nil {
		log.Warn("link: LinkList failed", "err", err)
		return nil, fmt.Errorf("LinkList: %w", err)
	}

	identities := make([]LinkIdentity, 0, len(links))
	for _, link := range links {
		attrs := link.Attrs()
		identities = append(
			identities,
			LinkIdentity{
				Name:            attrs.Name,
				HardwareAddress: strings.ToLower(attrs.HardwareAddr.String()),
				Driver:          linkDriver(attrs.Name),
			},
		)
	}

	return identities, nil
}

// linkDriver reads the driver bound to a link's device from sysfs. A link
// whose device has no driver symlink, which is every virtual link, reports
// an empty driver rather than an error, because that is the answer.
func linkDriver(name string) string {
	target, err := os.Readlink(filepath.Join(sysClassNet, name, "device", "driver"))
	if err != nil {
		return ""
	}

	return filepath.Base(target)
}

// resolveConnectionLink matches a configured connection against current kernel links.
// Networkd controls legacy physical device names. Its devices require observed
// identity checks rather than a global driver match across identical devices.
func resolveConnectionLink(
	log *slog.Logger,
	connection interfaceintent.Connection,
) (netlink.Link, error) {
	if connection.Link == nil {
		return nil, nil
	}

	if connection.Owner == interfaceintent.OwnerNetworkd &&
		(connection.Link.Kind == interfaceintent.KindPhysical || connection.Link.Kind == "") {
		link, err := ObserveLegacyLink(connection)
		if IsLinkNotFound(err) {
			return nil, nil
		}

		return link, err
	}

	links, err := netlink.LinkList()
	if err != nil {
		log.Warn("link: LinkList failed", "connection", connection.ID, "err", err)
		return nil, fmt.Errorf("list links for %s: %w", connection.ID, err)
	}

	var matches []netlink.Link

	for _, link := range links {
		if linkMatchesConnection(link, connection) {
			matches = append(matches, link)
		}
	}

	if len(matches) > 1 {
		return nil, fmt.Errorf("connection %s matches %d kernel links", connection.ID, len(matches))
	}

	if len(matches) == 0 {
		return nil, nil
	}

	return matches[0], nil
}

func linkMatchesConnection(link netlink.Link, connection interfaceintent.Connection) bool {
	configured := connection.Link
	attrs := link.Attrs()
	if configured == nil || attrs == nil {
		return false
	}

	switch configured.Kind {
	case interfaceintent.KindBridge:
		return link.Type() == virtualBridgeKind && attrs.Name == connection.Name
	case interfaceintent.KindTunnel:
		return configured.Tunnel != nil &&
			link.Type() == tunnelKernelType(configured.Tunnel.Protocol) &&
			attrs.Name == connection.Name
	case interfaceintent.KindVLAN:
		vlan, ok := link.(*netlink.Vlan)
		if !ok || configured.VLAN == nil || vlan.VlanId != int(configured.VLAN.ID) ||
			vlan.VlanProtocol != netlink.VLAN_PROTOCOL_8021Q {
			return false
		}

		parent, err := netlink.LinkByIndex(attrs.ParentIndex)

		return err == nil && parent.Attrs() != nil && parent.Attrs().Name == configured.VLAN.Parent
	case interfaceintent.KindNamed:
		return attrs.Name == connection.Name &&
			!isOtherOwnedAlias(attrs.Alias, connection.ID.String())
	case interfaceintent.KindPhysical, "":
		if link.Type() == "vlan" || link.Type() == virtualBridgeKind {
			return false
		}

		match := configured.Match
		if match.HardwareAddress != "" {
			address := attrs.PermHWAddr
			if len(address) == 0 {
				address = attrs.HardwareAddr
			}

			return strings.EqualFold(address.String(), match.HardwareAddress)
		}

		return match.Driver != "" && linkDriver(attrs.Name) == match.Driver
	}

	return false
}
