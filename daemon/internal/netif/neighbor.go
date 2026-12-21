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
	ethernetMACLength        = 6
	multicastBitMask         = 0x01
	neighborProbeDiscardPort = 9
	resolvedNUDMask          = netlink.NUD_REACHABLE |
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
		neighbors, err := netlink.NeighList(index, family)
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

// ProbeNeighbor sends a single 1-byte UDP datagram with hop limit 1 bound to
// ifaceName toward target to initiate kernel ARP or NDP resolution.
//
// Binding the socket to ifaceName and scoping link-local targets to ifIndex
// keeps the probe on the WAN link. Linux delivers the resolved hardware
// address via an RTM_NEWNEIGH event.
//
//	Interface enp3s0f0s12 (ifindex 9), target fe80::1
//	Effect: Linux transmits a 1-byte UDP hop-limit-1 probe and an ICMPv6
//	Neighbor Solicitation on enp3s0f0s12.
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

	if addr.Is4() {
		return probeNeighborIPv4(ctx, ifaceName, addr)
	}

	return probeNeighborIPv6(ctx, ifaceName, uint32(ifIndex), addr)
}

func probeNeighborIPv4(ctx context.Context, ifaceName string, addr netip.Addr) error {
	sockFD, err := unix.Socket(
		unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		slog.WarnContext(
			ctx,
			"open IPv4 neighbor probe socket failed",
			"iface",
			ifaceName,
			"err",
			err,
		)

		return fmt.Errorf("open IPv4 neighbor probe socket: %w", err)
	}

	defer func() { _ = unix.Close(sockFD) }()

	if err := unix.SetsockoptString(
		sockFD,
		unix.SOL_SOCKET,
		unix.SO_BINDTODEVICE,
		ifaceName,
	); err != nil {
		slog.WarnContext(
			ctx,
			"bind IPv4 neighbor probe socket failed",
			"iface",
			ifaceName,
			"err",
			err,
		)

		return fmt.Errorf("bind IPv4 neighbor probe socket to %s: %w", ifaceName, err)
	}

	if err := unix.SetsockoptInt(sockFD, unix.IPPROTO_IP, unix.IP_TTL, 1); err != nil {
		slog.WarnContext(ctx, "set IPv4 neighbor probe TTL failed", "iface", ifaceName, "err", err)

		return fmt.Errorf("set IPv4 neighbor probe TTL on %s: %w", ifaceName, err)
	}

	sockaddr := &unix.SockaddrInet4{
		Port: neighborProbeDiscardPort,
		Addr: addr.As4(),
	}
	if err := unix.Sendto(sockFD, []byte{0}, 0, sockaddr); err != nil &&
		!errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
		slog.WarnContext(
			ctx,
			"send IPv4 neighbor probe failed",
			"iface",
			ifaceName,
			"target",
			addr,
			"err",
			err,
		)

		return fmt.Errorf("send IPv4 neighbor probe to %s on %s: %w", addr, ifaceName, err)
	}

	return nil
}

func probeNeighborIPv6(
	ctx context.Context,
	ifaceName string,
	zoneID uint32,
	addr netip.Addr,
) error {
	sockFD, err := unix.Socket(
		unix.AF_INET6,
		unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		slog.WarnContext(
			ctx,
			"open IPv6 neighbor probe socket failed",
			"iface",
			ifaceName,
			"err",
			err,
		)

		return fmt.Errorf("open IPv6 neighbor probe socket: %w", err)
	}

	defer func() { _ = unix.Close(sockFD) }()

	if err := unix.SetsockoptString(
		sockFD,
		unix.SOL_SOCKET,
		unix.SO_BINDTODEVICE,
		ifaceName,
	); err != nil {
		slog.WarnContext(
			ctx,
			"bind IPv6 neighbor probe socket failed",
			"iface",
			ifaceName,
			"err",
			err,
		)

		return fmt.Errorf("bind IPv6 neighbor probe socket to %s: %w", ifaceName, err)
	}

	if err := unix.SetsockoptInt(sockFD, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 1); err != nil {
		slog.WarnContext(
			ctx,
			"set IPv6 neighbor probe hop limit failed",
			"iface",
			ifaceName,
			"err",
			err,
		)

		return fmt.Errorf("set IPv6 neighbor probe hop limit on %s: %w", ifaceName, err)
	}

	sockaddr := &unix.SockaddrInet6{
		Port:   neighborProbeDiscardPort,
		ZoneId: 0,
		Addr:   addr.As16(),
	}
	if addr.IsLinkLocalUnicast() {
		sockaddr.ZoneId = zoneID
	}

	if err := unix.Sendto(sockFD, []byte{0}, 0, sockaddr); err != nil &&
		!errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
		slog.WarnContext(
			ctx,
			"send IPv6 neighbor probe failed",
			"iface",
			ifaceName,
			"target",
			addr,
			"err",
			err,
		)

		return fmt.Errorf("send IPv6 neighbor probe to %s on %s: %w", addr, ifaceName, err)
	}

	return nil
}
