package netlink

import (
	"errors"
	"fmt"
	"log/slog"

	vnetlink "github.com/vishvananda/netlink"
	"goodkind.io/mwan/core/dnsresolver"
)

// LinkLookup queries live Linux link identity by
// interface index for core/dnsresolver.
type LinkLookup struct{}

// NewLinkLookup creates a netlink-backed LinkLookup.
//
// Callstack: start > runtime > [netlink] > rtnetlink
//
// Called by:
//
//	daemon runtime and systemd integration tests.
//
// What it does:
//  1. Returns a LinkLookup that reads link attributes
//     through vishvananda/netlink.
//
// Example:
//
//	Resolver ownership checks that ifindex 7 still
//	belongs to wan0 before writing DNS servers.
func NewLinkLookup() LinkLookup {
	return LinkLookup{}
}

// LinkByIndex observes a live link by kernel index.
//
// Callstack: resolver > dnsresolver > [netlink]
//
// Called by:
//
//	dnsresolver.Ownership.Reconcile (dnsresolver.go)
//
// What it does:
//  1. Queries netlink for index and returns found
//     equal to false on LinkNotFoundError.
//  2. Formats ownership identity from interface alias,
//     permanent MAC, or current MAC address.
//
// Example:
//
//	LinkByIndex(7) returns wan0 and its MAC token
//	for journal verification.
func (LinkLookup) LinkByIndex(
	index int,
) (dnsresolver.LinkInfo, bool, error) {
	empty := dnsresolver.LinkInfo{Index: 0, Name: "", Identity: ""}

	link, err := vnetlink.LinkByIndex(index)
	if _, absent := errors.AsType[vnetlink.LinkNotFoundError](err); absent {
		return empty, false, nil
	}

	if err != nil {
		slog.Warn("netlink: link lookup by index failed", "index", index, "err", err)

		return empty, false, fmt.Errorf("link by index %d: %w", index, err)
	}

	attrs := link.Attrs()
	identity := linkIdentity(attrs)

	return dnsresolver.LinkInfo{
		Index:    attrs.Index,
		Name:     attrs.Name,
		Identity: identity,
	}, true, nil
}

func linkIdentity(attrs *vnetlink.LinkAttrs) string {
	if attrs.Alias != "" {
		return "alias:" + attrs.Alias
	}

	if len(attrs.PermHWAddr) != 0 {
		return "mac:" + attrs.PermHWAddr.String()
	}

	return "mac:" + attrs.HardwareAddr.String()
}
