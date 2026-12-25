package ibgp

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"goodkind.io/mwan/daemon/internal/bgp"
)

type recordingRouteSink struct {
	mu        sync.Mutex
	snapshots [][]bgp.LearnedRoute
}

func (r *recordingRouteSink) SetLearnedRoutes(routes []bgp.LearnedRoute) {
	r.mu.Lock()
	defer r.mu.Unlock()

	copied := slices.Clone(routes)
	slices.SortFunc(copied, bgp.CompareLearnedRoutes)
	r.snapshots = append(r.snapshots, copied)
}

func (r *recordingRouteSink) latest() []bgp.LearnedRoute {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.snapshots) == 0 {
		return nil
	}

	return r.snapshots[len(r.snapshots)-1]
}

func TestSpeakerPublishesLearnedRoutesAndCommunitiesWithoutFIB(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fake := newFakeBGPServer()
	speaker := newSpeakerWithFake(baseGRConfig(true), fake)
	sink := &recordingRouteSink{}
	speaker.SetRouteSink(sink)

	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	prefixV4 := netip.MustParsePrefix("10.20.0.0/24")
	nlriV4, err := bgppkt.NewIPAddrPrefix(prefixV4)
	if err != nil {
		t.Fatalf("NewIPAddrPrefix v4: %v", err)
	}

	peerV4 := netip.MustParseAddr("10.0.0.2")
	nextHopV4, err := bgppkt.NewPathAttributeNextHop(peerV4)
	if err != nil {
		t.Fatalf("NewPathAttributeNextHop: %v", err)
	}

	commAttr := bgppkt.NewPathAttributeCommunities([]uint32{65000<<16 | 1})
	largeAttr := bgppkt.NewPathAttributeLargeCommunities([]*bgppkt.LargeCommunity{
		bgppkt.NewLargeCommunity(65000, 1, 2),
	})

	defaultNLRI, err := bgppkt.NewIPAddrPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	if err != nil {
		t.Fatalf("NewIPAddrPrefix default: %v", err)
	}

	// Send a learned subnet, a default route (ignored), and a local route (ignored).
	speaker.handleBestPaths(
		ctx,
		[]*apiutil.Path{
			{
				Family:      bgppkt.RF_IPv4_UC,
				Nlri:        nlriV4,
				PeerAddress: peerV4,
				Attrs:       []bgppkt.PathAttributeInterface{nextHopV4, commAttr, largeAttr},
			},
			{
				Family:      bgppkt.RF_IPv4_UC,
				Nlri:        defaultNLRI,
				PeerAddress: peerV4,
				Attrs:       []bgppkt.PathAttributeInterface{nextHopV4},
			},
			{
				Family: bgppkt.RF_IPv4_UC,
				Nlri:   nlriV4,
				Attrs:  []bgppkt.PathAttributeInterface{nextHopV4},
			},
		},
	)

	got := sink.latest()
	if len(got) != 1 {
		t.Fatalf("learned routes len = %d, want 1: %+v", len(got), got)
	}

	route := got[0]
	if route.Family != bgp.LearnedRouteFamilyIPv4 || route.Prefix != prefixV4 ||
		route.NextHop != peerV4 || route.Peer != peerV4 {
		t.Fatalf("unexpected route: %+v", route)
	}

	wantComm := []bgp.Community{{ASN: 65000, Value: 1}}
	if !slices.Equal(route.Communities, wantComm) {
		t.Fatalf("Communities = %+v, want %+v", route.Communities, wantComm)
	}

	wantLarge := []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}}
	if !slices.Equal(route.LargeCommunities, wantLarge) {
		t.Fatalf("LargeCommunities = %+v, want %+v", route.LargeCommunities, wantLarge)
	}

	// Peer down removes routes learned from that peer.
	speaker.handlePeerDown(ctx, peerV4.String())
	if remaining := sink.latest(); len(remaining) != 0 {
		t.Fatalf("learned routes after peer down = %+v, want empty", remaining)
	}
}
