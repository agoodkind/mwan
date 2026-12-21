package netif

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/interfaceintent"
)

const (
	// sysClassNet is where the kernel exposes each link's device, whose
	// driver symlink names the driver bound to it.
	sysClassNet  = "/sys/class/net"
	linkTypeVLAN = "vlan"
)

var errMultipleMatchingLinks = errors.New("connection matches multiple kernel links")

// LinkIdentity is what the network manager matches a device by: the name it
// carries now, its hardware address in lower-case colon form, and the driver
// bound to its device. A link with no device, such as a bridge or a VLAN,
// has an empty driver.
type LinkIdentity struct {
	Name            string
	HardwareAddress string
	Driver          string
}

// ListLinkIdentities enumerates every kernel network interface with its
// name, lowercase hardware address, and bound sysfs driver name.
//
// Virtual links such as bridges and VLANs report an empty Driver string.
// Returns a wrapped netlink error if LinkList fails.
//
// Example:
//
//	Input:  host with physical NIC enatt0 (igc) and loopback lo
//	Output: LinkIdentity slice containing enatt0 MAC, index, and driver igc.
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

// resolveConnectionLink matches a configured connection against current
// kernel links. Networkd controls legacy physical device names and requires
// observed identity checks rather than a global driver match.
func resolveConnectionLink(
	log *slog.Logger,
	connection interfaceintent.Connection,
) (resolvedLink, error) {
	if connection.Link == nil {
		return resolvedLink{link: nil}, nil
	}

	if connection.Owner == interfaceintent.OwnerNetworkd &&
		(connection.Link.Kind == interfaceintent.KindPhysical || connection.Link.Kind == "") {
		observed, err := ObserveLegacyLink(connection)
		if IsLinkNotFound(err) {
			return resolvedLink{link: nil}, nil
		}

		return resolvedLink{link: observed.Link}, err
	}

	links, err := netlink.LinkList()
	if err != nil {
		log.Warn("link: LinkList failed", "connection", connection.ID, "err", err)

		return resolvedLink{link: nil}, fmt.Errorf("list links for %s: %w", connection.ID, err)
	}

	var matches []netlink.Link

	for _, link := range links {
		if linkMatchesConnection(link, connection) {
			matches = append(matches, link)
		}
	}

	if len(matches) > 1 {
		log.Warn(
			"connection matches multiple kernel links",
			"connection",
			connection.ID,
			"count",
			len(matches),
			"err",
			errMultipleMatchingLinks,
		)

		return resolvedLink{link: nil}, fmt.Errorf(
			"%w: %s (%d links)",
			errMultipleMatchingLinks,
			connection.ID,
			len(matches),
		)
	}

	if len(matches) == 0 {
		return resolvedLink{link: nil}, nil
	}

	return resolvedLink{link: matches[0]}, nil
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
		if link.Type() == linkTypeVLAN || link.Type() == virtualBridgeKind {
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
