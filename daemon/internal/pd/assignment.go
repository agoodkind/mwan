package pd

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/clock"
	"goodkind.io/mwan/daemon/internal/netif"
)

// AssignmentSource selects negotiated leases for owned links and the legacy
// observer for links still managed by networkd.
type AssignmentSource struct {
	connections func() []interfaceintent.Connection
	leases      *netif.DHCPv6PDStore
	fallback    Source
	clock       clock.Clock
}

// NewAssignmentSource builds an AssignmentSource that checks interface
// ownership on every delegated prefix lookup.
//
// Runtime callers wire NewAssignmentSource with the live connection list,
// DHCPv6-PD lease store, fallback observer for networkd-managed links, and
// clock so leases are checked against the current time.
//
// Example:
//
//	When enatt0 is owned by mwan, Prefix reads its valid lease from
//	DHCPv6PDStore instead of querying systemd-networkd over D-Bus.
func NewAssignmentSource(
	connections func() []interfaceintent.Connection,
	leases *netif.DHCPv6PDStore,
	fallback Source,
	currentClock clock.Clock,
) *AssignmentSource {
	return &AssignmentSource{
		connections: connections,
		leases:      leases,
		fallback:    fallback,
		clock:       currentClock,
	}
}

// Prefix returns a currently valid negotiated prefix for an owned interface.
//
// Delegated prefix callers invoke Prefix on AssignmentSource to pick between
// negotiated DHCPv6-PD leases for mwan-owned links and the fallback observer
// for networkd-managed links. It returns false when leases are nil, missing,
// or expired against the configured clock.
//
// Example:
//
//	A prefix lookup for owned link enatt0 checks DHCPv6PDStore against the
//	current clock and returns the active delegated /60 prefix.
func (source *AssignmentSource) Prefix(
	ctx context.Context,
	iface string,
) (netip.Prefix, bool, error) {
	if !source.owns(iface) {
		prefix, found, err := source.fallback.Prefix(ctx, iface)
		if err != nil {
			slog.WarnContext(
				ctx,
				"pd: networkd prefix observation failed",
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

	now := source.clock.Now()

	for _, prefix := range lease.Prefixes {
		if now.Before(prefix.ValidUntil) {
			return prefix.Prefix, true, nil
		}
	}

	return netip.Prefix{}, false, nil
}

func (source *AssignmentSource) owns(iface string) bool {
	return slices.ContainsFunc(
		source.connections(),
		func(connection interfaceintent.Connection) bool {
			return connection.Name == iface && connection.Owner == interfaceintent.OwnerMWAN
		},
	)
}
