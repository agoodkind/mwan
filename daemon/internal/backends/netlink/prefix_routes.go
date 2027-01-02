package netlink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	vnetlink "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/prefixdelegation"
)

// NewPrefixProbe returns a netlink-backed
// delegated prefix lookup probe for
// core/prefixdelegation.
//
// Callstack: start > runtime > [netlink]
//
// Called by:
//
//	daemon runtime setup for delegated prefix
//	fallback discovery.
//
// Calls:
//
//	PrefixFromKernelRoutes in this package.
//
// What it does:
//  1. Defaults a nil logger to [slog.Default].
//  2. Binds log into a PrefixProbe callback that
//     queries kernel DHCPv6 routes.
//
// Example:
//
//	Binding the netlink prefix probe resolves delegated
//	IPv6 prefixes installed by DHCPv6 on enwan0.
func NewPrefixProbe(log *slog.Logger) prefixdelegation.PrefixProbe {
	if log == nil {
		log = slog.Default()
	}

	return func(ctx context.Context, iface string) (netip.Prefix, bool, error) {
		return PrefixFromKernelRoutes(ctx, log, iface)
	}
}

// PrefixFromKernelRoutes returns the first IPv6
// DHCP route prefix installed on iface.
//
// Callstack: prefixdelegation > [netlink] > netif
//
// Called by:
//
//	NewPrefixProbe in this package.
//
// Calls:
//
//	Netlink link lookup, filtered route listing, and
//	prefix conversion helpers.
//
// What it does:
//  1. Resolves iface to its Linux link index.
//  2. Lists IPv6 routes on that link with
//     protocol RTPROT_DHCP.
//  3. Returns the first valid IPv6 prefix found.
//
// Example:
//
//	When enwan0 has an RTPROT_DHCP route for
//	2001:db8:abcd::/56, this function returns that prefix.
func PrefixFromKernelRoutes(
	ctx context.Context,
	log *slog.Logger,
	iface string,
) (netip.Prefix, bool, error) {
	if log == nil {
		log = slog.Default()
	}

	link, err := vnetlink.LinkByName(iface)
	if err != nil {
		log.WarnContext(ctx, "pd: netlink LinkByName failed", "iface", iface, "err", err)

		return netip.Prefix{}, false, fmt.Errorf("LinkByName(%s): %w", iface, err)
	}

	filter := &vnetlink.Route{
		LinkIndex: link.Attrs().Index,
		Protocol:  unix.RTPROT_DHCP,
	}
	mask := vnetlink.RT_FILTER_OIF | vnetlink.RT_FILTER_PROTOCOL
	routes, err := RouteListFiltered(unix.AF_INET6, filter, mask)
	if err != nil {
		log.WarnContext(ctx, "pd: netlink RouteListFiltered failed", "iface", iface, "err", err)

		return netip.Prefix{}, false, fmt.Errorf("RouteListFiltered(%s): %w", iface, err)
	}

	for _, route := range routes {
		prefix, ok := prefixFromIPNet(route.Dst)
		if ok {
			return prefix, true, nil
		}
	}

	return netip.Prefix{}, false, nil
}

func prefixFromIPNet(ipNet *net.IPNet) (netip.Prefix, bool) {
	if ipNet == nil {
		return netip.Prefix{}, false
	}

	addrBytes := ipNet.IP.To16()
	if addrBytes == nil || ipNet.IP.To4() != nil {
		return netip.Prefix{}, false
	}

	ones, bits := ipNet.Mask.Size()
	if bits != 128 || ones < 0 {
		return netip.Prefix{}, false
	}

	var addr16 [16]byte
	copy(addr16[:], addrBytes)

	return netip.PrefixFrom(netip.AddrFrom16(addr16), ones).Masked(), true
}
