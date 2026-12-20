package pd

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/netif"
)

type assignmentClock struct{ now time.Time }

func (clock assignmentClock) Now() time.Time { return clock.now }

type assignmentFallback struct{ value netip.Prefix }

func (fallback assignmentFallback) Prefix(context.Context, string) (netip.Prefix, bool, error) {
	return fallback.value, true, nil
}

func TestAssignmentSourceUsesNewOwnershipAfterReload(t *testing.T) {
	t.Parallel()

	const iface = "wan1"
	now := time.Unix(1700000000, 0)
	ownedPrefix := netip.MustParsePrefix("2001:db8:1::/56")
	legacyPrefix := netip.MustParsePrefix("2001:db8:2::/56")
	leases := netif.NewDHCPv6PDStore()

	var connections []interfaceintent.Connection
	source := NewAssignmentSource(
		func() []interfaceintent.Connection { return connections },
		leases,
		assignmentFallback{value: legacyPrefix},
		assignmentClock{now: now},
	)

	checkPrefix := func(want netip.Prefix) {
		t.Helper()
		got, ok, err := source.Prefix(t.Context(), iface)
		if err != nil || !ok || got != want {
			t.Fatalf("prefix = %s, found = %v, err = %v, want %s", got, ok, err, want)
		}
	}
	checkPrefix(legacyPrefix)
	connections = []interfaceintent.Connection{{Name: iface, Owner: interfaceintent.OwnerMWAN}}
	leases.Set(
		iface,
		netif.DHCPv6PDLease{
			Prefixes: []netif.DelegatedPrefix{
				{
					Prefix:     ownedPrefix,
					ValidUntil: now.Add(time.Hour),
				},
			},
		},
	)
	checkPrefix(ownedPrefix)
}
