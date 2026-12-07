package pd

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/clock"
	"goodkind.io/mwan/gateway/internal/netif"
)

// AssignmentSource selects negotiated leases for owned links and the legacy
// observer for links still managed by networkd.
type AssignmentSource struct {
	connections func() []interfaceintent.Connection
	leases      *netif.DHCPv6PDStore
	fallback    Source
	clock       clock.Clock
}

// NewAssignmentSource checks current ownership for each delegated prefix read.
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
func (source *AssignmentSource) Prefix(
	ctx context.Context,
	iface string,
) (netip.Prefix, bool, error) {
	if !source.owns(iface) {
		prefix, ok, err := source.fallback.Prefix(ctx, iface)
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

		return prefix, ok, nil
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
