package prefixdelegation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
)

var errFallbackNil = errors.New("fallback source is nil")

// LeasePrefixStore returns the active DHCPv6-PD
// lease snapshot for an mwan-owned
// interface.
type LeasePrefixStore interface {
	Get(iface string) (netstate.DHCPv6PDLease, bool)
}

// AssignmentSource uses negotiated leases for
// owned links and the fallback observer for
// externally managed links.
type AssignmentSource struct {
	connections func() []interfaceintent.Connection
	leases      LeasePrefixStore
	fallback    Source
}

// NewAssignmentSource builds an AssignmentSource
// that checks interface ownership on every
// delegated prefix lookup.
//
// Callstack: start > runtime > [prefixdelegation]
//
// Called by:
//
//	daemon runtime setup for delegated prefix
//	resolution.
//
// What it does:
//  1. Stores the live connection list callback,
//     lease store interface, and fallback observer
//     for externally managed links.
//
// Example:
//
//	When enwan0 is owned by mwan, Prefix reads
//	its valid lease from leases instead of
//	querying kernel DHCPv6 routes.
func NewAssignmentSource(
	connections func() []interfaceintent.Connection,
	leases LeasePrefixStore,
	fallback Source,
) *AssignmentSource {
	return &AssignmentSource{
		connections: connections,
		leases:      leases,
		fallback:    fallback,
	}
}

// Prefix returns a currently valid negotiated
// prefix for an owned interface or queries the
// fallback observer for an external interface.
//
// Callstack: reconcile > nptv6 > prefixdelegation
//
// Called by:
//
//	NPTv6 and status callers holding a Source.
//
// Calls:
//
//	Ownership check, fallback observer, and lease
//	store lookup.
//
// What it does:
//  1. Checks live ownership for iface.
//  2. Queries fallback for externally managed
//     links and returns an error if fallback is
//     nil.
//  3. Returns false when an owned link has a nil
//     lease store or no active delegated prefix.
//
// Example:
//
//	A prefix lookup for owned link enwan0 reads
//	the lease store and returns the active /60.
func (source *AssignmentSource) Prefix(
	ctx context.Context,
	iface string,
) (netip.Prefix, bool, error) {
	if !source.owns(iface) {
		if source.fallback == nil {
			slog.WarnContext(ctx, "pd: fallback source is nil", "iface", iface)

			return netip.Prefix{}, false, errFallbackNil
		}

		prefix, found, err := source.fallback.Prefix(ctx, iface)
		if err != nil {
			slog.WarnContext(
				ctx,
				"pd: fallback prefix observation failed",
				"iface",
				iface,
				"err",
				err,
			)

			return netip.Prefix{}, false, fmt.Errorf("observe delegated prefix: %w", err)
		}

		return prefix, found, nil
	}

	if source.leases == nil {
		return netip.Prefix{}, false, nil
	}

	lease, ok := source.leases.Get(iface)
	if !ok {
		return netip.Prefix{}, false, nil
	}

	now := time.Now()

	for _, prefix := range lease.Prefixes {
		if now.Before(prefix.ValidUntil) {
			return prefix.Prefix, true, nil
		}
	}

	return netip.Prefix{}, false, nil
}

func (source *AssignmentSource) owns(iface string) bool {
	if source.connections == nil {
		return false
	}

	return slices.ContainsFunc(
		source.connections(),
		func(connection interfaceintent.Connection) bool {
			return connection.Name == iface && connection.Owner == interfaceintent.OwnerMWAN
		},
	)
}
