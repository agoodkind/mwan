//go:build linux

package host

// Link MAC rotation cycles the interface administratively down and up, which
// causes Linux to delete IPv6 addresses and flush non-kernel static routes on
// that interface and leaves peer neighbor caches pointing at the previous MAC.
// These helpers snapshot global IPv6 addresses and non-kernel routes before
// cycling the link, restore them after carrier returns, broadcast Gratuitous
// ARP announcements for each global IPv4 address on the link, and send
// unsolicited ICMPv6 Neighbor Advertisements for each global IPv6 address.
//
// Example:
//
//	Rotating nic1's MAC in namespace isp saves 2001:db8:30::ffff/64 and
//	2001:db8:10::/48 via 2001:db8:30::1, restores both after carrier
//	returns, broadcasts a Gratuitous ARP frame for 203.0.113.1, and sends an
//	unsolicited ICMPv6 Neighbor Advertisement for 2001:db8:30::ffff.

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	ethernetHeaderLen   = 14
	arpPayloadLen       = 28
	garpFrameLen        = ethernetHeaderLen + arpPayloadLen
	ethernetAddrLen     = 6
	ipv4AddrLen         = 4
	etherTypeARP        = 0x0806
	arpHardwareEthernet = 1
	arpProtocolIPv4     = 0x0800
	arpOperationRequest = 1
)

type linkMACSnapshot struct {
	wasUp     bool
	ipv6Addrs []netlink.Addr
	routes    []netlink.Route
}

func (h *LinuxHost) listGlobalIPv6Addrs(link netlink.Link) ([]netlink.Addr, error) {
	linkName := link.Attrs().Name
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		h.logger.Error("list IPv6 addresses before MAC update failed", "link", linkName, "err", err)

		return nil, fmt.Errorf("list IPv6 addresses on %s: %w", linkName, err)
	}

	saved := make([]netlink.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP == nil || addr.IP.IsLinkLocalUnicast() || addr.IP.IsLinkLocalMulticast() {
			continue
		}

		saved = append(saved, addr)
	}

	return saved, nil
}

func (h *LinuxHost) listNonKernelRoutes(link netlink.Link) ([]netlink.Route, error) {
	linkName := link.Attrs().Name
	routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
	if err != nil {
		h.logger.Error("list routes before MAC update failed", "link", linkName, "err", err)

		return nil, fmt.Errorf("list routes on %s: %w", linkName, err)
	}

	saved := make([]netlink.Route, 0, len(routes))
	for _, route := range routes {
		if route.Protocol == unix.RTPROT_KERNEL {
			continue
		}

		saved = append(saved, route)
	}

	return saved, nil
}

func (h *LinuxHost) applyLinkMAC(
	linkName string,
	parsedMAC net.HardwareAddr,
) (linkMACSnapshot, error) {
	emptySnapshot := linkMACSnapshot{
		wasUp:     false,
		ipv6Addrs: nil,
		routes:    nil,
	}

	link, err := netlink.LinkByName(linkName)
	if err != nil {
		h.logger.Error("find link for MAC update failed", "link", linkName, "err", err)

		return emptySnapshot, fmt.Errorf("find link %s: %w", linkName, err)
	}

	wasUp := link.Attrs().Flags&net.FlagUp != 0
	var savedIPv6Addrs []netlink.Addr
	var savedRoutes []netlink.Route

	if wasUp {
		savedIPv6Addrs, err = h.listGlobalIPv6Addrs(link)
		if err != nil {
			return emptySnapshot, err
		}

		savedRoutes, err = h.listNonKernelRoutes(link)
		if err != nil {
			return emptySnapshot, err
		}

		if err := netlink.LinkSetDown(link); err != nil {
			h.logger.Error("bring link down for MAC update failed", "link", linkName, "err", err)

			return emptySnapshot, fmt.Errorf("bring down %s: %w", linkName, err)
		}
	}

	if err := netlink.LinkSetHardwareAddr(link, parsedMAC); err != nil {
		h.logger.Error(
			"set link MAC failed",
			"link",
			linkName,
			"mac",
			parsedMAC.String(),
			"err",
			err,
		)

		return emptySnapshot, fmt.Errorf("set MAC on %s: %w", linkName, err)
	}

	if wasUp {
		if err := netlink.LinkSetUp(link); err != nil {
			h.logger.Error("bring link up after MAC update failed", "link", linkName, "err", err)

			return emptySnapshot, fmt.Errorf("bring up %s: %w", linkName, err)
		}
	}

	return linkMACSnapshot{
		wasUp:     wasUp,
		ipv6Addrs: savedIPv6Addrs,
		routes:    savedRoutes,
	}, nil
}

func (h *LinuxHost) restoreIPv6Addrs(link netlink.Link, savedAddrs []netlink.Addr) error {
	linkName := link.Attrs().Name

	for _, savedAddr := range savedAddrs {
		restored := savedAddr
		restored.Flags = (restored.Flags | unix.IFA_F_NODAD) &^ unix.IFA_F_TENTATIVE
		if err := netlink.AddrReplace(link, &restored); err != nil {
			h.logger.Error(
				"restore IPv6 address after MAC update failed",
				"link",
				linkName,
				"addr",
				savedAddr.IPNet,
				"err",
				err,
			)

			return fmt.Errorf("restore IPv6 address %s on %s: %w", savedAddr.IPNet, linkName, err)
		}
	}

	return nil
}

func (h *LinuxHost) restoreRoutes(linkName string, savedRoutes []netlink.Route) error {
	for _, route := range savedRoutes {
		if err := netlink.RouteReplace(&route); err != nil {
			h.logger.Error(
				"restore route after MAC update failed",
				"link",
				linkName,
				"dst",
				route.Dst,
				"gw",
				route.Gw,
				"err",
				err,
			)

			return fmt.Errorf(
				"restore route %v via %v on %s: %w",
				route.Dst,
				route.Gw,
				linkName,
				err,
			)
		}
	}

	return nil
}

func (h *LinuxHost) restoreRoutesAndAnnounceMAC(
	nsName string,
	linkName string,
	mac net.HardwareAddr,
	snapshot linkMACSnapshot,
) error {
	return h.inNS(
		nsName,
		func() error {
			link, err := netlink.LinkByName(linkName)
			if err != nil {
				h.logger.Error("find link after MAC update failed", "link", linkName, "err", err)

				return fmt.Errorf("find link %s after MAC update: %w", linkName, err)
			}

			if err := h.restoreIPv6Addrs(link, snapshot.ipv6Addrs); err != nil {
				return err
			}

			if err := h.restoreRoutes(linkName, snapshot.routes); err != nil {
				return err
			}

			if err := h.sendLinkGratuitousARP(link, mac); err != nil {
				return err
			}

			return h.sendLinkUnsolicitedNA(link, mac)
		},
	)
}

func (h *LinuxHost) sendLinkGratuitousARP(link netlink.Link, mac net.HardwareAddr) error {
	linkName := link.Attrs().Name
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		h.logger.Error(
			"list IPv4 addresses for gratuitous ARP failed",
			"link",
			linkName,
			"err",
			err,
		)

		return fmt.Errorf("list IPv4 addresses on %s: %w", linkName, err)
	}

	globalIPv4 := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		ipv4 := addr.IP.To4()
		if ipv4 == nil || !ipv4.IsGlobalUnicast() {
			continue
		}

		globalIPv4 = append(globalIPv4, ipv4)
	}

	if len(globalIPv4) == 0 {
		return nil
	}

	protocol := bits.ReverseBytes16(etherTypeARP)
	socketFD, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		h.logger.Error(
			"open AF_PACKET socket for gratuitous ARP failed",
			"link",
			linkName,
			"err",
			err,
		)

		return fmt.Errorf("open AF_PACKET socket on %s: %w", linkName, err)
	}

	defer func() { _ = unix.Close(socketFD) }()

	sockAddr := &unix.SockaddrLinklayer{
		Protocol: protocol,
		Ifindex:  link.Attrs().Index,
		Halen:    ethernetAddrLen,
		Addr:     [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}

	for _, ipv4 := range globalIPv4 {
		frame := buildGratuitousARPFrame(mac, ipv4)
		if err := unix.Sendto(socketFD, frame, 0, sockAddr); err != nil {
			h.logger.Error(
				"send gratuitous ARP failed",
				"link",
				linkName,
				"ip",
				ipv4.String(),
				"mac",
				mac.String(),
				"err",
				err,
			)

			return fmt.Errorf("send gratuitous ARP for %s on %s: %w", ipv4, linkName, err)
		}
	}

	return nil
}

func buildGratuitousARPFrame(mac net.HardwareAddr, ipv4 net.IP) []byte {
	frame := make([]byte, garpFrameLen)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], mac)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeARP)

	binary.BigEndian.PutUint16(frame[14:16], arpHardwareEthernet)
	binary.BigEndian.PutUint16(frame[16:18], arpProtocolIPv4)
	frame[18] = ethernetAddrLen
	frame[19] = ipv4AddrLen
	binary.BigEndian.PutUint16(frame[20:22], arpOperationRequest)
	copy(frame[22:28], mac)
	copy(frame[28:32], ipv4)
	copy(frame[38:42], ipv4)

	return frame
}

func (h *LinuxHost) sendLinkUnsolicitedNA(link netlink.Link, mac net.HardwareAddr) error {
	linkName := link.Attrs().Name
	addrs, err := h.listGlobalIPv6Addrs(link)
	if err != nil {
		return err
	}

	globalIPv6 := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP == nil || addr.IP.To4() != nil || !addr.IP.IsGlobalUnicast() {
			continue
		}

		globalIPv6 = append(globalIPv6, addr.IP)
	}

	if len(globalIPv6) == 0 {
		return nil
	}

	protocol := bits.ReverseBytes16(etherTypeIPv6)
	socketFD, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		h.logger.Error(
			"open AF_PACKET socket for unsolicited NA failed",
			"link",
			linkName,
			"err",
			err,
		)

		return fmt.Errorf("open AF_PACKET socket for unsolicited NA on %s: %w", linkName, err)
	}

	defer func() { _ = unix.Close(socketFD) }()

	sockAddr := &unix.SockaddrLinklayer{
		Protocol: protocol,
		Ifindex:  link.Attrs().Index,
		Halen:    ethernetAddrLen,
		Addr:     [8]byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x01},
	}

	for _, ipv6 := range globalIPv6 {
		frame, buildErr := BuildUnsolicitedNAFrame(mac, ipv6)
		if buildErr != nil {
			h.logger.Error(
				"build unsolicited NA failed",
				"link",
				linkName,
				"ip",
				ipv6.String(),
				"mac",
				mac.String(),
				"err",
				buildErr,
			)

			return fmt.Errorf("build unsolicited NA for %s on %s: %w", ipv6, linkName, buildErr)
		}

		if err := unix.Sendto(socketFD, frame, 0, sockAddr); err != nil {
			h.logger.Error(
				"send unsolicited NA failed",
				"link",
				linkName,
				"ip",
				ipv6.String(),
				"mac",
				mac.String(),
				"err",
				err,
			)

			return fmt.Errorf("send unsolicited NA for %s on %s: %w", ipv6, linkName, err)
		}
	}

	return nil
}
