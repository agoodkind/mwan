// Package dhcp implements concrete DHCPv4, DHCPv6,
// NDP Router Advertisement, and [net.Interface]
// transports for core/dhcp interfaces.
package dhcp

import (
	"fmt"
	"log/slog"
	"net"

	coredhcp "goodkind.io/mwan/core/dhcp"
)

// NetLinkOps implements core/dhcp.LinkOps using the
// Go standard library [net.InterfaceByName] lookup.
type NetLinkOps struct{}

// LookupLink resolves iface via [net.InterfaceByName]
// and copies its index, MAC address, and flags into
// a core/dhcp.LinkInfo value.
//
// Callstack: dhcp > [backends/dhcp] > net
//
// Called by:
//
//	core/dhcp.Client4 and core/dhcp.Client6 callers.
//
// What it does:
//  1. Calls [net.InterfaceByName] for iface.
//  2. Copies Index, Name, HardwareAddr, FlagUp, and
//     FlagRunning into LinkInfo.
//
// Example:
//
//	LookupLink("enwan0") returns the active link
//	index and MAC address for lease validation.
func (NetLinkOps) LookupLink(iface string) (coredhcp.LinkInfo, error) {
	link, err := net.InterfaceByName(iface)
	if err != nil {
		slog.Warn("dhcp: lookup interface failed", "iface", iface, "err", err)

		return coredhcp.LinkInfo{}, fmt.Errorf("lookup DHCP interface %s: %w", iface, err)
	}

	return coredhcp.LinkInfo{
		Index:        link.Index,
		Name:         link.Name,
		HardwareAddr: append(net.HardwareAddr(nil), link.HardwareAddr...),
		Up:           link.Flags&net.FlagUp != 0,
		Running:      link.Flags&net.FlagRunning != 0,
	}, nil
}
