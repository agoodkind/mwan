package netlink

import (
	vnetlink "github.com/vishvananda/netlink"

	"goodkind.io/mwan/core/kernel/netpolicy"
)

func linkIdentityInfo(link vnetlink.Link) netpolicy.LinkIdentityInfo {
	attrs := link.Attrs()

	return netpolicy.LinkIdentityInfo{
		Index:        attrs.Index,
		Alias:        attrs.Alias,
		PermHWAddr:   attrs.PermHWAddr.String(),
		HardwareAddr: attrs.HardwareAddr.String(),
	}
}

// LinkOwnershipIdentity derives a stable ownership
// token for link during journal recording.
//
// Callstack: journal > [netlink] > netpolicy
//
// Called by:
//
//	Owned link, static route, and kernel policy reconcilers.
//
// What it does:
//  1. Extracts link index, alias, and hardware addresses.
//  2. Delegates to netpolicy.OwnershipIdentity.
//
// Example:
//
//	A link with alias mwan-wan0 produces token alias:mwan-wan0.
func LinkOwnershipIdentity(link vnetlink.Link) string {
	return netpolicy.OwnershipIdentity(linkIdentityInfo(link))
}

func linkMatchesIdentity(
	link vnetlink.Link,
	index int,
	identity string,
) bool {
	return netpolicy.MatchesIdentity(linkIdentityInfo(link), index, identity)
}
