package networkd

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/daemon/interfaceintent"
)

const (
	sectionLink   = "Link"
	sectionDHCPv6 = "DHCPv6"
)

var errDuplicateTypedKey = errors.New("remove one")

// FileKind identifies the networkd unit file category.
type FileKind string

const (
	// FileLink identifies a .link unit.
	FileLink FileKind = "link"
	// FileNetwork identifies a .network unit.
	FileNetwork FileKind = "network"
	// FileNetdev identifies a .netdev unit.
	FileNetdev FileKind = "netdev"
)

type placement struct {
	File    FileKind
	Section string
	Key     string
}

var placements = map[string]placement{
	"match.driver":                    {FileLink, sectionMatch, "Driver"},
	"match.hardware-address":          {FileLink, sectionMatch, "MACAddress"},
	"name":                            {FileLink, sectionLink, "Name"},
	"hardware-address":                {FileLink, sectionLink, "MACAddress"},
	"mtu":                             {FileLink, sectionLink, "MTUBytes"},
	"vlan.id":                         {FileNetdev, "VLAN", "Id"},
	"bridge-master":                   {FileNetwork, sectionNetwork, "Bridge"},
	"ipv4.address":                    {FileNetwork, sectionNetwork, "Address"},
	"ipv6.address":                    {FileNetwork, sectionNetwork, "Address"},
	"ipv4.dns":                        {FileNetwork, sectionNetwork, "DNS"},
	"ipv6.dns":                        {FileNetwork, sectionNetwork, "DNS"},
	"ipv4.search":                     {FileNetwork, sectionNetwork, "Domains"},
	"ipv6.search":                     {FileNetwork, sectionNetwork, "Domains"},
	"ipv4.dhcp":                       {FileNetwork, sectionNetwork, "DHCP"},
	"ipv6.dhcp":                       {FileNetwork, sectionNetwork, "DHCP"},
	"ipv6.accept-ra":                  {FileNetwork, sectionNetwork, "IPv6AcceptRA"},
	"ipv4.forwarding":                 {FileNetwork, sectionNetwork, "IPv4Forwarding"},
	"ipv6.forwarding":                 {FileNetwork, sectionNetwork, "IPv6Forwarding"},
	"ipv4.route-metric":               {FileNetwork, "DHCPv4", "RouteMetric"},
	"ipv6.route-metric":               {FileNetwork, "IPv6AcceptRA", "RouteMetric"},
	"route.destination":               {FileNetwork, sectionRoute, "Destination"},
	"route.gateway":                   {FileNetwork, sectionRoute, "Gateway"},
	"route.table":                     {FileNetwork, sectionRoute, "Table"},
	"route.metric":                    {FileNetwork, sectionRoute, "Metric"},
	"delegation.duid-type":            {FileNetwork, sectionDHCPv6, "DUIDType"},
	"delegation.duid":                 {FileNetwork, sectionDHCPv6, "DUIDRawData"},
	"delegation.hint":                 {FileNetwork, sectionDHCPv6, "PrefixDelegationHint"},
	"delegation.without-ra":           {FileNetwork, sectionDHCPv6, "WithoutRA"},
	"delegation.use-delegated-prefix": {FileNetwork, sectionDHCPv6, "UseDelegatedPrefix"},
	"delegation.router-lifetime-seconds": {
		FileNetwork,
		"IPv6PrefixDelegation",
		"RouterLifetimeSec",
	},
}

// Validate rejects free-form unit entries that collide with keys generated
// from typed connection fields.
//
// Configuration decoding calls Validate on networkd-owned connections before
// rendering unit files. It returns an error identifying the colliding
// section, key, and typed leaf name so operators remove one duplicate.
//
// Example:
//
//	A free-form Network/Address entry on a link that already sets typed
//	ipv4/address fails validation before any unit file is written.
func Validate(connection interfaceintent.Connection) error {
	occupied := make(map[placement]string, len(placements))

	for _, leaf := range typedLeaves(connection) {
		occupied[placements[leaf]] = leaf
	}

	for _, file := range connection.Networkd {
		for _, section := range file.Sections {
			for _, entry := range section.Entries {
				key := placement{File: FileKind(file.Kind), Section: section.Name, Key: entry.Key}
				if leaf, taken := occupied[key]; taken {
					slog.Error(
						"networkd: free-form entry duplicates typed leaf",
						"section",
						section.Name,
						"key",
						entry.Key,
						"leaf",
						leafLabel(leaf),
						"err",
						errDuplicateTypedKey,
					)

					return fmt.Errorf(
						"networkd section %s key %s is set by the %s leaf; %w",
						section.Name,
						entry.Key,
						leafLabel(leaf),
						errDuplicateTypedKey,
					)
				}
			}
		}
	}

	return nil
}

func typedLeaves(connection interfaceintent.Connection) []string {
	leaves := []string{"name"}
	if connection.Link == nil {
		return leaves
	}

	link := connection.Link
	if link.Match.Driver != "" {
		leaves = append(leaves, "match.driver")
	}

	if link.Match.HardwareAddress != "" {
		leaves = append(leaves, "match.hardware-address")
	}

	if link.HardwareAddress != "" {
		leaves = append(leaves, "hardware-address")
	}

	if link.MTU != nil {
		leaves = append(leaves, "mtu")
	}

	if link.VLAN != nil {
		leaves = append(leaves, "vlan.id")
	}

	if link.BridgeMaster != "" {
		leaves = append(leaves, "bridge-master")
	}

	if connection.IPv4 != nil {
		leaves = append(leaves, familyLeaves("ipv4", connection.IPv4.Family)...)
	}

	if connection.IPv6 != nil {
		leaves = append(leaves, familyLeaves("ipv6", connection.IPv6.Family)...)
		if connection.IPv6.AcceptRA != nil {
			leaves = append(leaves, "ipv6.accept-ra")
		}

		if connection.IPv6.Delegation != nil {
			leaves = append(leaves, delegationLeaves(*connection.IPv6.Delegation)...)
		}
	}

	return leaves
}

func familyLeaves(name string, family interfaceintent.Family) []string {
	var leaves []string
	if len(family.Routes) > 0 {
		leaves = append(leaves, "route.destination", "route.table", "route.metric")

		for _, route := range family.Routes {
			if route.Gateway.IsValid() {
				leaves = append(leaves, "route.gateway")

				break
			}
		}
	}

	if family.Forwarding != nil {
		leaves = append(leaves, name+".forwarding")
	}

	if len(family.Addresses) > 0 {
		leaves = append(leaves, name+".address")
	}

	if len(family.DNS) > 0 {
		leaves = append(leaves, name+".dns")
	}

	if len(family.SearchDomains) > 0 {
		leaves = append(leaves, name+".search")
	}

	if family.DHCP != nil {
		leaves = append(leaves, name+".dhcp")
	}

	if leasesMetric(family) {
		leaves = append(leaves, name+".route-metric")
	}

	return leaves
}

func leasesMetric(family interfaceintent.Family) bool {
	return family.RouteMetric != nil && !family.Gateway.IsValid()
}

func delegationLeaves(delegation interfaceintent.Delegation) []string {
	var leaves []string
	if delegation.Hint.IsValid() {
		leaves = append(leaves, "delegation.hint")
	}

	if delegation.DUIDType != "" {
		leaves = append(leaves, "delegation.duid-type")
	}

	if delegation.DUID != "" {
		leaves = append(leaves, "delegation.duid")
	}

	if delegation.WithoutRA != "" {
		leaves = append(leaves, "delegation.without-ra")
	}

	if delegation.UseDelegatedPrefix != nil {
		leaves = append(leaves, "delegation.use-delegated-prefix")
	}

	if delegation.RouterLifetimeSeconds != nil {
		leaves = append(leaves, "delegation.router-lifetime-seconds")
	}

	return leaves
}

func leafLabel(leaf string) string {
	return strings.ReplaceAll(leaf, ".", " ")
}
