package bgp

import (
	"cmp"
	"slices"

	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

const communityValueMask = 0xffff

// ExtractCommunities reads RFC 1997 standard and
// RFC 8092 large communities from BGP attributes.
//
// Callstack: bgp > ibgp > [communities]
//
// Called by:
//
//	ibgp.Speaker.applyLearnedBestPathLocked
//	(learned_routes.go)
//
// What it does:
//  1. Extracts all standard 32-bit communities
//     and 96-bit large communities from attrs.
//  2. Sorts and deduplicates both slices so
//     route snapshots compare deterministically.
//
// Example:
//
//	Attributes carrying 65000:2 and 65000:1
//	return [65000:1, 65000:2].
func ExtractCommunities(
	attrs []bgppkt.PathAttributeInterface,
) ([]Community, []LargeCommunity) {
	var standard []Community
	var large []LargeCommunity

	for _, attr := range attrs {
		switch typed := attr.(type) {
		case *bgppkt.PathAttributeCommunities:
			for _, raw := range typed.Value {
				standard = append(
					standard,
					Community{
						ASN:   uint16(raw >> communityASNShift),
						Value: uint16(raw & communityValueMask),
					},
				)
			}
		case *bgppkt.PathAttributeLargeCommunities:
			for _, value := range typed.Values {
				if value == nil {
					continue
				}

				large = append(
					large,
					LargeCommunity{
						GlobalAdmin: value.ASN,
						LocalData1:  value.LocalData1,
						LocalData2:  value.LocalData2,
					},
				)
			}
		}
	}

	slices.SortFunc(standard, compareCommunity)
	standard = slices.Compact(standard)

	slices.SortFunc(large, compareLargeCommunity)
	large = slices.Compact(large)

	return standard, large
}

func compareCommunity(left, right Community) int {
	if order := cmp.Compare(left.ASN, right.ASN); order != 0 {
		return order
	}

	return cmp.Compare(left.Value, right.Value)
}

func compareLargeCommunity(left, right LargeCommunity) int {
	if order := cmp.Compare(left.GlobalAdmin, right.GlobalAdmin); order != 0 {
		return order
	}

	if order := cmp.Compare(left.LocalData1, right.LocalData1); order != 0 {
		return order
	}

	return cmp.Compare(left.LocalData2, right.LocalData2)
}
