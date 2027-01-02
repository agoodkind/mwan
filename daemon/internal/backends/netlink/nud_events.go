//go:build linux

package netlink

import (
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// NeighborUpdateEvent records a Linux neighbor notification relevant to OVS
// tunnel underlay MAC tracking.
type NeighborUpdateEvent struct {
	MsgType uint16
	IP      netip.Addr
	MAC     string
	State   int
}

// NeighUpdateToEvent converts a netlink neighbor update into a
// NeighborUpdateEvent.
//
// What it does:
//  1. Filters updates to IPv4 and IPv6 families.
//  2. Copies the interface index, address, and NUD state
//     into a NeighborUpdateEvent.
//
// Example:
//
//	AF_INET update for 192.0.2.1 -> event, true
func NeighUpdateToEvent(update netlink.NeighUpdate) (NeighborUpdateEvent, bool) {
	var zero NeighborUpdateEvent

	if update.Family != unix.AF_INET && update.Family != unix.AF_INET6 {
		return zero, false
	}

	if update.Type != unix.RTM_NEWNEIGH && update.Type != unix.RTM_DELNEIGH {
		return zero, false
	}

	addr, ok := netip.AddrFromSlice(update.IP)
	if !ok {
		return zero, false
	}

	mac := ""
	if len(update.HardwareAddr) > 0 {
		mac = strings.ToLower(update.HardwareAddr.String())
	}

	return NeighborUpdateEvent{
		MsgType: update.Type,
		IP:      addr.Unmap().WithZone(""),
		MAC:     mac,
		State:   update.State,
	}, true
}
