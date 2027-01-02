package netlink

import (
	"net"
	"net/netip"

	vishnetlink "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/health"
	"goodkind.io/mwan/daemon/internal/netif"
)

// LinkReader implements core/health.LinkStateReader
// using Linux netlink link and address queries.
type LinkReader struct{}

// NewLinkReader constructs a Linux netlink link
// readiness reader for core/health.
//
// Callstack: start > runtime > [netlink readiness]
//
// Called by:
//
//	HealthRunner.startModule (health_service.go)
//
// What it does:
//  1. Returns a LinkReader that inspects Linux links
//     and addresses for health readiness checks.
//
// Example:
//
//	HealthService wires NewLinkReader into
//	health.Dependencies so probes wait for DAD.
func NewLinkReader() LinkReader {
	return LinkReader{}
}

// ReadLink queries Linux netlink for iface existence,
// link oper state, and configured IP addresses.
//
// Callstack: health > readiness > [netlink] > kernel
//
// Called by:
//
//	Module.checker (core/health/readiness.go)
//
// Calls:
//   - vishnetlink.LinkByName (in netlink)
//   - netif.AddrList (in netif)
//
// What it does:
//  1. Looks up iface by name and checks whether flags
//     and oper state report the link up.
//  2. Lists IPv4 and IPv6 addresses and maps DAD flags
//     into health.LinkAddr entries.
//
// Example:
//
//	Reading enwan0 with a tentative IPv6 address sets
//	Tentative true so health waits for DAD to finish.
func (LinkReader) ReadLink(iface string) health.LinkSnapshot {
	link, err := vishnetlink.LinkByName(iface)
	if err != nil {
		return health.LinkSnapshot{Exists: false, Up: false, LookupErr: false, Addrs: nil}
	}

	attrs := link.Attrs()
	if attrs == nil || !linkStateUp(attrs) {
		return health.LinkSnapshot{Exists: true, Up: false, LookupErr: false, Addrs: nil}
	}

	addrs, err := netif.AddrList(link, vishnetlink.FAMILY_ALL)
	if err != nil {
		return health.LinkSnapshot{Exists: true, Up: true, LookupErr: true, Addrs: nil}
	}

	out := make([]health.LinkAddr, 0, len(addrs))
	for _, addr := range addrs {
		ipAddr, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}

		out = append(
			out,
			health.LinkAddr{
				IP:        ipAddr.Unmap(),
				Tentative: addr.Flags&unix.IFA_F_TENTATIVE != 0,
				DADFailed: addr.Flags&unix.IFA_F_DADFAILED != 0,
			},
		)
	}

	return health.LinkSnapshot{
		Exists:    true,
		Up:        true,
		LookupErr: false,
		Addrs:     out,
	}
}

func linkStateUp(attrs *vishnetlink.LinkAttrs) bool {
	if attrs.Flags&net.FlagUp == 0 || attrs.RawFlags&unix.IFF_LOWER_UP == 0 {
		return false
	}

	switch attrs.OperState {
	case vishnetlink.OperUp, vishnetlink.OperUnknown:
		return true
	default:
		return false
	}
}
