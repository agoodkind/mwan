package wanstate

import (
	"net/netip"
	"testing"

	"goodkind.io/mwan/core/bgpsession"
)

func TestStoreLearnedRoutesSnapshotAndListener(t *testing.T) {
	t.Parallel()

	store := New()
	notifications := 0
	store.SetLearnedRoutesListener(func() {
		notifications++
	})

	routeV6 := bgpsession.LearnedRoute{
		Family:  bgpsession.LearnedRouteFamilyIPv6,
		Prefix:  netip.MustParsePrefix("fd00:20::/48"),
		NextHop: netip.MustParseAddr("fd00:10::2"),
		Peer:    netip.MustParseAddr("fd00:10::2"),
		LargeCommunities: []bgpsession.LargeCommunity{
			{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2},
		},
	}
	routeV4 := bgpsession.LearnedRoute{
		Family:  bgpsession.LearnedRouteFamilyIPv4,
		Prefix:  netip.MustParsePrefix("10.20.0.0/24"),
		NextHop: netip.MustParseAddr("10.0.0.2"),
		Peer:    netip.MustParseAddr("10.0.0.2"),
		Communities: []bgpsession.Community{
			{ASN: 65000, Value: 1},
		},
	}

	store.SetLearnedRoutes([]bgpsession.LearnedRoute{routeV6, routeV4})
	if notifications != 1 {
		t.Fatalf("notifications after initial write = %d, want 1", notifications)
	}

	got := store.LearnedRoutes()
	if len(got) != 2 {
		t.Fatalf("LearnedRoutes len = %d, want 2", len(got))
	}

	if got[0].Family != bgpsession.LearnedRouteFamilyIPv4 ||
		got[1].Family != bgpsession.LearnedRouteFamilyIPv6 {
		t.Fatalf("unexpected route order: %+v", got)
	}

	// Mutating the returned slice must not mutate store state.
	got[0].Communities[0].Value = 99
	reRead := store.LearnedRoutes()
	if reRead[0].Communities[0].Value != 1 {
		t.Fatalf(
			"store mutated through returned slice: got %d, want 1",
			reRead[0].Communities[0].Value,
		)
	}

	// Rewriting the same snapshot in a different order does not re-notify.
	store.SetLearnedRoutes([]bgpsession.LearnedRoute{routeV4, routeV6})
	if notifications != 1 {
		t.Fatalf("notifications after identical write = %d, want 1", notifications)
	}

	// Changing a community triggers a new notification.
	routeV4.Communities = []bgpsession.Community{{ASN: 65000, Value: 2}}
	store.SetLearnedRoutes([]bgpsession.LearnedRoute{routeV4, routeV6})
	if notifications != 2 {
		t.Fatalf("notifications after community change = %d, want 2", notifications)
	}
}
