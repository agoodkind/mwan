package bgp

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"goodkind.io/mwan/core/bgpsession"
)

const (
	communityASNShift  = 16
	communityValueMask = 0xffff

	// RejectedNoRule reports that no import rule covers a prefix.
	RejectedNoRule = "no import rule covers the prefix"
	// RejectedExported reports that the session originates the prefix.
	RejectedExported = "the session exports the prefix"
	// RejectedNoNextHop reports a missing or invalid path next hop.
	RejectedNoNextHop = "the path has no valid next hop"
	// RejectedNotInstalled reports a kernel route installation error.
	RejectedNotInstalled = "kernel route installation failed"
)

// ImportRejection returns an empty string when cfg accepts
// prefix, or a plain-English rejection reason otherwise.
//
// Callstack: bgp > session > [ImportRejection]
//
// What it does:
//  1. ImportRejection rejects locally originated
//     prefixes and checks prefix bounds against cfg.Import.
//
// Example accepted output:
//
//	""
func ImportRejection(cfg bgpsession.Config, prefix netip.Prefix) string {
	// Originated paths win best-path selection over a peer path
	// for the same prefix, so peer withdrawals produce no event.
	for _, rule := range cfg.Export {
		if rule.Prefix == prefix {
			return RejectedExported
		}
	}

	reason := RejectedNoRule

	for _, rule := range cfg.Import {
		if prefix.Bits() < rule.Prefix.Bits() || !rule.Prefix.Contains(prefix.Addr()) {
			continue
		}

		if prefix.Bits() >= int(rule.MinLength) && prefix.Bits() <= int(rule.MaxLength) {
			return ""
		}

		reason = fmt.Sprintf(
			"prefix length %d is outside the bounds %d to %d of import rule %s",
			prefix.Bits(),
			rule.MinLength,
			rule.MaxLength,
			rule.Prefix,
		)
	}

	return reason
}

// ExportAdvertised reports whether an export rule should
// be originated for the current eligibility and backup state.
//
// Callstack: bgp > session > [ExportAdvertised]
//
// What it does:
//  1. ExportAdvertised requires eligibility and allows
//     ExportAlways rules or active backup rules.
//
// Example result:
//
//	true
func ExportAdvertised(mode bgpsession.ExportMode, eligible, backupActive bool) bool {
	if !eligible {
		return false
	}

	return mode == bgpsession.ExportAlways || backupActive
}

// BuildExportPath converts one session export rule into a
// backend-independent RoutePath.
//
// Callstack: bgp > session > [BuildExportPath]
//
// What it does:
//  1. BuildExportPath maps export attributes into a
//     RoutePath and limits LocalPreference to internal
//     sessions.
//
// Example path prefix:
//
//	"2001:db8::/48"
func BuildExportPath(cfg bgpsession.Config, rule bgpsession.ExportRule) RoutePath {
	var localPref *uint32
	if cfg.Internal() && rule.LocalPreference != nil {
		value := *rule.LocalPreference
		localPref = &value
	}

	var med *uint32
	if rule.MED != nil {
		value := *rule.MED
		med = &value
	}

	var prependASN uint32
	if rule.PrependCount > 0 {
		prependASN = cfg.LocalASN
	}

	return RoutePath{
		Family:           RouteFamilyIPv6Unicast,
		Prefix:           rule.Prefix,
		NextHop:          rule.NextHop,
		PeerAddress:      netip.Addr{},
		Best:             false,
		Stale:            false,
		Withdrawal:       false,
		PrependASN:       prependASN,
		PrependCount:     rule.PrependCount,
		MED:              med,
		LocalPreference:  localPref,
		Communities:      slices.Clone(rule.Communities),
		LargeCommunities: slices.Clone(rule.LargeCommunities),
	}
}

// BuildWithdrawalPath constructs an IPv6 unicast
// withdrawal path for prefix.
//
// Callstack: bgp > [export policy]
//
// Called by:
//
//	Session.reconcileExportLocked (session.go)
//
// What it does:
//  1. Builds a RoutePath with Withdrawal set to true.
//     The speaker retracts prefix from its peer.
//
// Example:
//
//	When primary provider readiness drops, a
//	withdrawal path removes 2001:db8::/48.
func BuildWithdrawalPath(prefix netip.Prefix) RoutePath {
	return RoutePath{
		Family:           RouteFamilyIPv6Unicast,
		Prefix:           prefix,
		NextHop:          netip.Addr{},
		PeerAddress:      netip.Addr{},
		Best:             false,
		Stale:            false,
		Withdrawal:       true,
		PrependASN:       0,
		PrependCount:     0,
		MED:              nil,
		LocalPreference:  nil,
		Communities:      nil,
		LargeCommunities: nil,
	}
}

// EncodeCommunity packs an RFC 1997 community into 32 bits.
//
// Callstack: bgp > [EncodeCommunity]
//
// What it does:
//  1. Places the 16-bit ASN in the upper bits and
//     the 16-bit value in the lower bits.
//
// Example input and output:
//
//	bgpsession.Community{ASN: 64512, Value: 100} -> 0xfbfc0064
func EncodeCommunity(community bgpsession.Community) uint32 {
	return uint32(community.ASN)<<communityASNShift | uint32(community.Value)
}

// DecodeCommunity unpacks a 32-bit RFC 1997 community.
//
// Callstack: bgp > [DecodeCommunity]
//
// What it does:
//  1. DecodeCommunity splits a 32-bit integer into its
//     16-bit ASN and 16-bit value fields.
//
// Example output for 0xfbfc0064:
//
//	bgpsession.Community{ASN: 64512, Value: 100}
func DecodeCommunity(raw uint32) bgpsession.Community {
	return bgpsession.Community{
		ASN:   uint16(raw >> communityASNShift),
		Value: uint16(raw & communityValueMask),
	}
}

// NormalizeCommunities sorts and deduplicates standard and
// large community slices for deterministic snapshot comparison.
//
// Callstack: bgp > [NormalizeCommunities]
//
// What it does:
//  1. NormalizeCommunities clones, sorts, and compacts
//     both slices so callers compare snapshots reliably.
//
// Example standard slice:
//
//	[]bgpsession.Community{{ASN: 64512, Value: 100}}
func NormalizeCommunities(
	standard []bgpsession.Community,
	large []bgpsession.LargeCommunity,
) ([]bgpsession.Community, []bgpsession.LargeCommunity) {
	stdCopy := slices.Clone(standard)
	slices.SortFunc(stdCopy, compareCommunity)
	stdCopy = slices.Compact(stdCopy)

	largeCopy := slices.Clone(large)
	slices.SortFunc(largeCopy, compareLargeCommunity)
	largeCopy = slices.Compact(largeCopy)

	return stdCopy, largeCopy
}

func compareCommunity(left, right bgpsession.Community) int {
	if order := cmp.Compare(left.ASN, right.ASN); order != 0 {
		return order
	}

	return cmp.Compare(left.Value, right.Value)
}

func compareLargeCommunity(left, right bgpsession.LargeCommunity) int {
	if order := cmp.Compare(left.GlobalAdmin, right.GlobalAdmin); order != 0 {
		return order
	}

	if order := cmp.Compare(left.LocalData1, right.LocalData1); order != 0 {
		return order
	}

	return cmp.Compare(left.LocalData2, right.LocalData2)
}
