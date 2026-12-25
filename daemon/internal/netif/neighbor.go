package netif

// Kernel neighbor observation tracks resolved Ethernet hardware addresses on
// watched interfaces through netlink dumps and live RTM_NEWNEIGH or
// RTM_DELNEIGH events. Callers read upstream gateway MAC addresses from these
// kernel notifications.
//
// Example:
//
//	RTM_NEWNEIGH on wan0 for fe80::1 in NUD_REACHABLE -> MAC 00:00:5e:00:53:01

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	ethernetMACLength = 6
	multicastBitMask  = 0x01
	resolvedNUDMask   = netlink.NUD_REACHABLE |
		netlink.NUD_STALE |
		netlink.NUD_DELAY |
		netlink.NUD_PROBE |
		netlink.NUD_PERMANENT
	unresolvedNUDMask = netlink.NUD_INCOMPLETE | netlink.NUD_FAILED
)

var (
	errNeighborProbeInterface = errors.New("neighbor probe requires interface name and index")
	errNeighborProbeTarget    = errors.New("neighbor probe requires a unicast IP address")
)

// CurrentNeighbor records one kernel neighbor entry on a watched interface.
type CurrentNeighbor struct {
	Family       string
	IP           string
	HardwareAddr string
	State        int
}

// IsResolvedNeighborState reports whether a Linux neighbor state contains a
// usable link-layer address.
//
// Kernel entries in NUD_REACHABLE, NUD_STALE, NUD_DELAY, NUD_PROBE, or
// NUD_PERMANENT supply usable hardware addresses. Entries in NUD_INCOMPLETE
// or NUD_FAILED omit usable hardware addresses.
//
//	State NUD_REACHABLE -> true
//	State NUD_INCOMPLETE -> false
func IsResolvedNeighborState(state int) bool {
	return state&resolvedNUDMask != 0 && state&unresolvedNUDMask == 0
}

// ResolvedNeighborMAC returns a lowercase colon-separated unicast Ethernet
// MAC address when state is resolved and hardwareAddr has 6 unicast bytes.
//
// Unresolved neighbor states, all-zero addresses, multicast addresses, and
// non-6-byte addresses return an empty string.
//
//	00:00:5E:00:53:01 in NUD_REACHABLE -> "00:00:5e:00:53:01"
//	01:00:5e:00:00:01 in NUD_REACHABLE -> ""
func ResolvedNeighborMAC(hardwareAddr net.HardwareAddr, state int) string {
	if !IsResolvedNeighborState(state) || len(hardwareAddr) != ethernetMACLength {
		return ""
	}

	zeroMAC := hardwareAddr[0]|hardwareAddr[1]|hardwareAddr[2]|
		hardwareAddr[3]|hardwareAddr[4]|hardwareAddr[5] == 0
	if zeroMAC {
		return ""
	}

	if hardwareAddr[0]&multicastBitMask != 0 {
		return ""
	}

	return strings.ToLower(hardwareAddr.String())
}

func (m *Monitor) snapshotNeighbors(index int) ([]CurrentNeighbor, error) {
	var observed []CurrentNeighbor

	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		neighbors, err := NeighList(index, family)
		if err != nil {
			m.log.Warn("monitor: neighbor snapshot failed", "family", family, "err", err)

			return nil, fmt.Errorf("list %d neighbors: %w", family, err)
		}

		for _, entry := range neighbors {
			current, ok := neighborToCurrent(family, entry)
			if !ok {
				continue
			}

			observed = append(observed, current)
		}
	}

	return observed, nil
}

func neighborToCurrent(family int, entry netlink.Neigh) (CurrentNeighbor, bool) {
	var zero CurrentNeighbor

	addr, ok := parseNeighborIP(family, entry.IP)
	if !ok {
		return zero, false
	}

	familyName := tunnelEndpointRouteFamily
	if family == unix.AF_INET6 {
		familyName = string(httpFamilyV6)
	}

	return CurrentNeighbor{
		Family:       familyName,
		IP:           addr.String(),
		HardwareAddr: ResolvedNeighborMAC(entry.HardwareAddr, entry.State),
		State:        entry.State,
	}, true
}

func parseNeighborIP(family int, raw net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.Addr{}, false
	}

	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, false
	}

	switch family {
	case unix.AF_INET:
		return addr, addr.Is4()
	case unix.AF_INET6:
		return addr, addr.Is6() && !addr.Is4In6()
	default:
		return netip.Addr{}, false
	}
}

func (m *Monitor) neighUpdateToEvent(update netlink.NeighUpdate) Event {
	if update.Family != unix.AF_INET && update.Family != unix.AF_INET6 {
		return unknownEvent()
	}

	if !m.watchesIndex(update.LinkIndex) {
		return unknownEvent()
	}

	current, ok := neighborToCurrent(update.Family, update.Neigh)
	if !ok {
		return unknownEvent()
	}

	var kind EventKind

	switch update.Type {
	case unix.RTM_NEWNEIGH:
		kind = EvNeighUpdated
	case unix.RTM_DELNEIGH:
		kind = EvNeighDeleted
	default:
		return unknownEvent()
	}

	var event Event

	event.Kind = kind
	event.Family = current.Family
	event.Iface = m.cfg.Iface
	event.NeighborIP = current.IP
	event.NeighborHardwareAddr = current.HardwareAddr
	event.NeighborState = current.State

	return m.decorate(event)
}

// ProbeNeighbor sends a netlink RTM_NEWNEIGH request carrying NTF_USE for
// target on ifIndex to initiate kernel ARP or NDP resolution.
//
// Linux handles NTF_USE by creating or refreshing the neighbor entry on
// ifIndex and transmitting an ARP request or ICMPv6 Neighbor Solicitation.
// When resolution succeeds, Linux delivers the hardware address via an
// RTM_NEWNEIGH notification.
//
//	Interface enp3s0f0s12 (ifindex 9), target fe80::1
//	Effect: Linux transmits an ICMPv6 Neighbor Solicitation for fe80::1 on
//	enp3s0f0s12 without sending a UDP packet.
func ProbeNeighbor(
	ctx context.Context,
	ifaceName string,
	ifIndex int,
	target netip.Addr,
) error {
	if err := ctx.Err(); err != nil {
		slog.WarnContext(ctx, "neighbor probe canceled", "iface", ifaceName, "err", err)

		return fmt.Errorf("probe neighbor: %w", err)
	}

	if ifaceName == "" || ifIndex <= 0 || ifIndex > math.MaxUint32 {
		return errNeighborProbeInterface
	}

	addr := target.Unmap().WithZone("")
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return errNeighborProbeTarget
	}

	family := unix.AF_INET6
	if addr.Is4() {
		family = unix.AF_INET
	}

	neigh := &netlink.Neigh{
		LinkIndex:    ifIndex,
		Family:       family,
		State:        netlink.NUD_NONE,
		Type:         0,
		Flags:        unix.NTF_USE,
		FlagsExt:     0,
		IP:           net.IP(addr.AsSlice()),
		HardwareAddr: nil,
		LLIPAddr:     nil,
		Vlan:         0,
		VNI:          0,
		MasterIndex:  0,
		Confirmed:    0,
		Used:         0,
		Updated:      0,
	}
	if err := netlink.NeighSet(neigh); err != nil {
		slog.WarnContext(
			ctx,
			"send netlink neighbor probe failed",
			"iface",
			ifaceName,
			"ifindex",
			ifIndex,
			"target",
			addr,
			"err",
			err,
		)

		return fmt.Errorf("probe neighbor %s on %s: %w", addr, ifaceName, err)
	}

	return nil
}
