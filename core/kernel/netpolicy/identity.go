package netpolicy

// LinkIdentityInfo carries the pure link metadata
// needed to derive or check an ownership token.
type LinkIdentityInfo struct {
	Index        int
	Alias        string
	PermHWAddr   string
	HardwareAddr string
}

// OwnershipIdentity derives a stable ownership
// token for a kernel link.
//
// Callstack: journal > [OwnershipIdentity]
//
// Called by:
//
//	Link ownership helpers and MatchesIdentity.
//
// What it does:
//  1. Prefers "alias:<Alias>" when Alias is set.
//  2. Falls back to "mac:<PermHWAddr>" when set.
//  3. Otherwise returns "mac:<HardwareAddr>".
//
// Example:
//
//	A link with alias mwan-wan0 produces token
//	alias:mwan-wan0.
func OwnershipIdentity(info LinkIdentityInfo) string {
	if info.Alias != "" {
		return "alias:" + info.Alias
	}

	if info.PermHWAddr != "" {
		return "mac:" + info.PermHWAddr
	}

	return "mac:" + info.HardwareAddr
}

// MatchesIdentity checks whether info matches a
// journaled link index and ownership token.
//
// Callstack: journal > [MatchesIdentity]
//
// Called by:
//
//	Netlink link identity verification helpers.
//
// Calls:
//
//	OwnershipIdentity in this package.
//
// What it does:
//  1. Confirms both index and derived token match.
//
// Example:
//
//	A recreated interface with a new ifindex
//	returns false even if its MAC matches.
func MatchesIdentity(
	info LinkIdentityInfo,
	index int,
	identity string,
) bool {
	return info.Index == index &&
		OwnershipIdentity(info) == identity
}
