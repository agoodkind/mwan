package health

// Health probes run for a provider only after the provider interface and every
// configured required interface exist, report link up, and have ready
// non-link-local IP addresses. For example, when a provider lists a tunnel
// underlay in RequiredInterfaces while that underlay still has a tentative IPv6
// address, runCycle delays probes for that provider until duplicate address
// detection completes.

import (
	"context"
	"log/slog"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/internal/netif"
)

type addressRequirement uint8

const (
	requireAnyAddress addressRequirement = iota
	requireIPv4Address
	requireIPv6Address
)

type interfaceReadinessFunc func(iface string, require addressRequirement) (bool, string)

func (m *Module) setDefaultProbes() {
	if m.probeV4 == nil {
		m.probeV4 = netif.Ping4
	}

	if m.probeV6 == nil {
		m.probeV6 = netif.Ping6
	}

	if m.probeHTTP6 == nil {
		m.probeHTTP6 = netif.HTTPCheck6
	}

	if m.probeHTTP4 == nil {
		m.probeHTTP4 = netif.HTTPCheck4
	}

	if m.checkInterfaceReady == nil {
		m.checkInterfaceReady = checkLinuxInterfaceReady
	}
}

func (m *Module) wanInterfacesReady(ctx context.Context, wan WAN, log *slog.Logger) bool {
	checker := m.checkInterfaceReady
	if checker == nil {
		checker = checkLinuxInterfaceReady
	}

	ready, reason := checker(wan.Iface, wan.addressRequirement(m.cfg))
	if !ready {
		log.DebugContext(
			ctx,
			"health: delaying probe until interface is ready",
			"wan",
			wan.Key(),
			"iface",
			wan.Iface,
			"reason",
			reason,
		)

		return false
	}

	seen := map[string]bool{wan.Iface: true}
	for _, iface := range wan.RequiredInterfaces {
		if seen[iface] {
			continue
		}

		seen[iface] = true
		ready, reason = checker(iface, requireAnyAddress)
		if !ready {
			log.DebugContext(
				ctx,
				"health: delaying probe until required interface is ready",
				"wan",
				wan.Key(),
				"iface",
				iface,
				"reason",
				reason,
			)

			return false
		}
	}

	return true
}

func (wan WAN) addressRequirement(cfg Config) addressRequirement {
	hasV4 := len(wan.targetsV4(cfg)) > 0
	hasV6 := len(wan.targetsV6(cfg)) > 0

	switch {
	case hasV4 && !hasV6:
		return requireIPv4Address
	case hasV6 && !hasV4:
		return requireIPv6Address
	default:
		return requireAnyAddress
	}
}

func checkLinuxInterfaceReady(iface string, require addressRequirement) (bool, string) {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return false, "interface missing"
	}

	attrs := link.Attrs()
	if attrs == nil || !linkStateUp(attrs) {
		return false, "link not up"
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return false, "address lookup failed"
	}

	return addressesReady(addrs, require)
}

func linkStateUp(attrs *netlink.LinkAttrs) bool {
	if attrs.Flags&net.FlagUp == 0 || attrs.RawFlags&unix.IFF_LOWER_UP == 0 {
		return false
	}

	switch attrs.OperState {
	case netlink.OperUp, netlink.OperUnknown:
		return true
	default:
		return false
	}
}

func addressesReady(addrs []netlink.Addr, require addressRequirement) (bool, string) {
	readyV4 := false
	readyV6 := false

	for _, addr := range addrs {
		ipAddr, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}

		ipAddr = ipAddr.Unmap()
		if ipAddr.IsLoopback() || ipAddr.IsLinkLocalUnicast() ||
			ipAddr.IsLinkLocalMulticast() || ipAddr.IsMulticast() {
			continue
		}

		if addr.Flags&unix.IFA_F_TENTATIVE != 0 {
			return false, "tentative address present"
		}

		if addr.Flags&unix.IFA_F_DADFAILED != 0 {
			continue
		}

		if ipAddr.Is4() {
			readyV4 = true
		} else if ipAddr.Is6() {
			readyV6 = true
		}
	}

	switch require {
	case requireIPv4Address:
		if !readyV4 {
			return false, "missing ready IPv4 address"
		}
	case requireIPv6Address:
		if !readyV6 {
			return false, "missing ready IPv6 address"
		}
	case requireAnyAddress:
		if !readyV4 && !readyV6 {
			return false, "missing ready IP address"
		}
	}

	return true, ""
}

func unreadyProbeResult(wan WAN, cfg Config) probeResult {
	return probeResult{
		Passed:         false,
		V6Probed:       len(wan.targetsV6(cfg)) > 0,
		V4Probed:       len(wan.targetsV4(cfg)) > 0,
		V6Passed:       false,
		V4Passed:       false,
		V6Successes:    0,
		V4Successes:    0,
		HTTP6Successes: 0,
		HTTP4Successes: 0,
	}
}
