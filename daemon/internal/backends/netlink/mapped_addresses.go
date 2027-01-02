package netlink

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/core/netstate"
)

const ipv4HostPrefixBits = 32

// OnLinkMappedAddresses filters static IPv4 NAT mapped addresses down to
// addresses covered by non-/32 connected subnets on the interface.
//
// It excludes addresses already assigned to the link and ignores non-IPv4
// entries in current. A malformed CIDR in current logs a warning and returns
// a wrapped parse error.
//
// Example:
//
//	Input:  link enwan0 has 198.51.100.2/29 and NAT maps 198.51.100.3
//	Output: [198.51.100.3] returned for on-link proxy installation.
func OnLinkMappedAddresses(
	current []netstate.CurrentAddr,
	mapped []netip.Addr,
) ([]netip.Addr, error) {
	var subnets []netip.Prefix
	assigned := make(map[netip.Addr]bool)

	for _, address := range current {
		if address.Family != tunnelEndpointRouteFamily {
			continue
		}

		prefix, err := netip.ParsePrefix(address.CIDR)
		if err != nil {
			slog.Warn("mapped address subnet parse failed", "cidr", address.CIDR, "err", err)

			return nil, fmt.Errorf("parse link address %q: %w", address.CIDR, err)
		}

		if prefix.Bits() < ipv4HostPrefixBits {
			subnets = append(subnets, prefix.Masked())
			assigned[prefix.Addr()] = true
		}
	}

	var selected []netip.Addr

	for _, address := range mapped {
		if !assigned[address] &&
			slices.ContainsFunc(
				subnets,
				func(prefix netip.Prefix) bool { return prefix.Contains(address) },
			) {
			selected = append(selected, address)
		}
	}

	return selected, nil
}
