package netpolicy

import (
	"fmt"
	"log/slog"
	"net/netip"
)

// IPv4UnspecifiedGateway marks a link-scoped IPv4
// route without a next-hop gateway address.
const IPv4UnspecifiedGateway = "0.0.0.0"

// IPv6UnspecifiedGateway marks an unspecified IPv6
// gateway string.
const IPv6UnspecifiedGateway = "::"

// ReleaseReceipts summarizes ownership journal
// entries remaining for one connection.
type ReleaseReceipts struct {
	LinksPresent        bool `json:"links_present"`
	AddressesPresent    bool `json:"addresses_present"`
	KernelPolicyPresent bool `json:"kernel_policy_present"`
	VirtualLinks        int  `json:"virtual_links"`
	Memberships         int  `json:"memberships"`
	OrdinaryObjects     int  `json:"ordinary_objects"`
	Promotions          int  `json:"promotions"`
	KernelFields        int  `json:"kernel_fields"`
	NPTEdges            int  `json:"npt_edges"`
	PreviousBoot        bool `json:"previous_boot"`
}

// Released reports whether ordinary ownership
// receipts are cleared on the current boot.
//
// Callstack: release > [Released]
//
// Called by:
//
//	InspectOwnedRelease callers in the netlink backend.
//
// What it does:
//  1. Requires PreviousBoot to be false.
//  2. Requires zero virtual links, memberships,
//     ordinary objects, promotions, and kernel
//     policy fields.
//  3. Permits current-boot NPT edge receipts.
//
// Example:
//
//	A connection with only one current-boot NPT
//	edge receipt returns true.
func (receipts ReleaseReceipts) Released() bool {
	return !receipts.PreviousBoot &&
		receipts.VirtualLinks == 0 &&
		receipts.Memberships == 0 &&
		receipts.OrdinaryObjects == 0 &&
		receipts.Promotions == 0 &&
		receipts.KernelFields == 0
}

// IsUnspecifiedGateway reports whether gateway
// represents an on-link route without a next hop.
//
// Callstack: records > [IsUnspecifiedGateway]
//
// Called by:
//
//	Owned static route gateway selection helpers.
//
// What it does:
//  1. Returns true for "0.0.0.0" or "::".
//
// Example:
//
//	"0.0.0.0" returns true; "192.0.2.1" returns
//	false.
func IsUnspecifiedGateway(gateway string) bool {
	return gateway == IPv4UnspecifiedGateway ||
		gateway == IPv6UnspecifiedGateway
}

// RetainedPrefix reports whether prefixText parses
// cleanly and appears in prefixes.
//
// Callstack: records > [RetainedPrefix]
//
// Called by:
//
//	OwnedStaticReconciler family pruning helpers.
//
// What it does:
//  1. Returns false when prefixText is empty or
//     prefixes is empty.
//  2. Parses prefixText and checks map membership.
//
// Example:
//
//	"192.0.2.10/24" in the retention set returns
//	true and skips deletion during pruning.
func RetainedPrefix(
	prefixText string,
	prefixes map[netip.Prefix]bool,
) bool {
	if prefixText == "" || len(prefixes) == 0 {
		return false
	}

	prefix, err := netip.ParsePrefix(prefixText)

	return err == nil && prefixes[prefix]
}

// ParseRouteDestination parses a route CIDR string.
// An empty string represents a default route.
//
// Callstack: records > [ParseRouteDestination]
//
// Called by:
//
//	Static route reconciler when applying routes.
//
// What it does:
//  1. Returns a zero prefix and isDefault=true when
//     destination is empty.
//  2. Otherwise parses destination as a CIDR prefix.
//
// Example:
//
//	Parsing 198.51.100.0/24 returns that prefix
//	with the default route flag set to false.
func ParseRouteDestination(
	destination string,
) (netip.Prefix, bool, error) {
	if destination == "" {
		return netip.Prefix{}, true, nil
	}

	prefix, err := netip.ParsePrefix(destination)
	if err != nil {
		slog.Warn(
			"netpolicy: parse route destination failed",
			"destination",
			destination,
			"err",
			err,
		)

		return netip.Prefix{}, false, fmt.Errorf("parse route destination %s: %w", destination, err)
	}

	return prefix, false, nil
}
