package netlink

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/bgp/ebgp"
	"goodkind.io/mwan/core/netstate"
)

// BGPTransportAdapter implements core/bgp/ebgp.Transport
// using net and Linux netlink calls.
type BGPTransportAdapter struct{}

// NewBGPTransportAdapter constructs a netlink-backed
// external BGP transport adapter.
//
// The daemon runtime passes this adapter to core/bgp/ebgp when checking
// link presence, address readiness, and table routes over netlink.
//
// Example:
//
//	NewBGPTransportAdapter returns an adapter satisfying ebgp.Transport.
func NewBGPTransportAdapter() BGPTransportAdapter {
	return BGPTransportAdapter{}
}

var _ ebgp.Transport = BGPTransportAdapter{}

// InterfaceByName returns link presence, index, and
// administrative up state for name.
//
// External BGP reconciliation calls InterfaceByName before checking peer
// addresses or installing routes on an interface.
//
// Example:
//
//	Looking up "eth0" returns its kernel index, Up flag, and Found=true.
func (BGPTransportAdapter) InterfaceByName(name string) (ebgp.InterfaceInfo, error) {
	link, err := net.InterfaceByName(name)
	if err != nil {
		slog.Warn("lookup interface by name failed", "iface", name, "err", err)

		return ebgp.InterfaceInfo{Index: 0, Up: false, Found: false}, fmt.Errorf(
			"lookup interface %q: %w",
			name,
			err,
		)
	}

	return ebgp.InterfaceInfo{
		Index: link.Index,
		Up:    link.Flags&net.FlagUp != 0,
		Found: true,
	}, nil
}

// HasReadyAddress reports whether want is assigned on
// the host (or on linkIndex for link-local addresses)
// without the tentative flag.
//
// External BGP reconciliation calls HasReadyAddress before opening a session
// bound to want.
//
// Example:
//
//	A tentative IPv6 address returns false until DAD completes.
func (BGPTransportAdapter) HasReadyAddress(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	linkIndex int,
	want netip.Addr,
) (bool, error) {
	family := unix.AF_INET6
	if want.Is4() {
		family = unix.AF_INET
	}

	addrs, err := AddrList(nil, family)
	if err != nil {
		log.WarnContext(
			ctx,
			"bgp_sessions: session address read failed",
			"iface",
			iface,
			"err",
			err,
		)

		return false, fmt.Errorf("read local addresses for %s: %w", iface, err)
	}

	target := want.Unmap()
	linkLocal := target.IsLinkLocalUnicast()

	for _, addr := range addrs {
		if addr.IP == nil || addr.Flags&unix.IFA_F_TENTATIVE != 0 {
			continue
		}

		if linkLocal && addr.LinkIndex != linkIndex {
			continue
		}

		assigned, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}

		if assigned.Unmap() == target {
			return true, nil
		}
	}

	log.WarnContext(
		ctx,
		"bgp_sessions: session local address not ready",
		"iface",
		iface,
		"local_address",
		target.String(),
	)

	return false, nil
}

// ListProtocolRoutes returns routes in tableID with protocol.
//
// External BGP session reconciliation calls ListProtocolRoutes to read
// routes installed in tableID under the specified kernel routing protocol.
//
// Example:
//
//	Querying table 254 with protocol 186 returns all BGP-originated IPv4
//	routes currently installed in the kernel.
func (BGPTransportAdapter) ListProtocolRoutes(
	ctx context.Context,
	log *slog.Logger,
	family string,
	tableID int,
	protocol int,
) ([]netstate.CurrentRoute, error) {
	return ListProtocolRoutes(ctx, log, family, tableID, protocol)
}

// DeleteTableRoute removes route via netlink.
//
// External BGP session teardown calls DeleteTableRoute to withdraw routes
// owned by a removed or down peer.
//
// Example:
//
//	Deleting an absent route returns nil once netlink confirms the table
//	no longer contains that entry.
func (BGPTransportAdapter) DeleteTableRoute(
	ctx context.Context,
	log *slog.Logger,
	route netstate.RouteSpec,
) error {
	return DeleteTableRoute(ctx, log, route)
}
