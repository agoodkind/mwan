package netif

import "github.com/vishvananda/netlink"

// LinkOwnershipIdentity derives a stable ownership token for link during
// journal recording and kernel policy reconciliation.
//
// It prefers "alias:<Alias>" when an ownership alias is set, falls back to
// "mac:<PermHWAddr>" when permanent hardware address is available, and
// finally uses "mac:<HardwareAddr>".
//
// Example:
//
//	Input:  VLAN link enwan0.100 with MAC 02:00:00:00:00:01 and alias mwan
//	Output: canonical identity string combining link type, MAC, and alias.
func LinkOwnershipIdentity(link netlink.Link) string {
	if link.Attrs().Alias != "" {
		return "alias:" + link.Attrs().Alias
	}

	if len(link.Attrs().PermHWAddr) != 0 {
		return "mac:" + link.Attrs().PermHWAddr.String()
	}

	return "mac:" + link.Attrs().HardwareAddr.String()
}

// LinkMatchesIdentity verifies that an observed kernel link still matches
// a previously recorded interface index and ownership identity token.
//
// Callers must pass a fresh link from the current kernel boot and verify
// boot identity and interface name separately when required.
//
// Example:
//
//	Input:  live link index 7 compared against journaled index 7 and identity
//	Output: true when index and ownership identity match, false if replaced.
func LinkMatchesIdentity(link netlink.Link, index int, identity string) bool {
	return link.Attrs().Index == index && LinkOwnershipIdentity(link) == identity
}
