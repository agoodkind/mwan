package nptpolicy

import (
	"net/netip"
	"slices"
)

// EqualPair reports whether two PrefixPair values share the same ID,
// prefixes, and deduplicated exception address sets.
//
// Policy reconciliation calls EqualPair to detect configuration changes
// before replacing kernel NPTv6 state. Both input slices remain unmodified
// because exception comparisons sort cloned copies.
//
// Example:
//
//	Reordering two source exception addresses on pair 1 between reloads
//	still compares equal and skips replacing kernel NPTv6 rules.
func EqualPair(previous, next PrefixPair) bool {
	return previous.ID == next.ID && previous.Internal == next.Internal &&
		previous.External == next.External &&
		equalExceptions(previous.SourceExceptions, next.SourceExceptions) &&
		equalExceptions(previous.DestinationExceptions, next.DestinationExceptions)
}

func equalExceptions(previous, next []netip.Addr) bool {
	first, second := slices.Clone(previous), slices.Clone(next)
	slices.SortFunc(first, netip.Addr.Compare)
	slices.SortFunc(second, netip.Addr.Compare)

	return slices.Equal(slices.Compact(first), slices.Compact(second))
}
