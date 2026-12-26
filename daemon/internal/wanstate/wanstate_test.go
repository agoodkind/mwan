package wanstate

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/netif"
)

// TestStore_SnapshotCarriesEveryWrite pins the store round-trip: what the
// modules write is exactly what a provider's snapshot reads.
func TestStore_SnapshotCarriesEveryWrite(t *testing.T) {
	t.Parallel()
	store := New()
	transition := time.Date(2026, 8, 20, 1, 2, 3, 0, time.UTC)
	store.SetHealth(map[string]MemberHealth{
		"isp1": {
			Verdict:             HealthHealthy,
			ConsecutiveFailures: 0,
			LastTransition:      transition,
			V4:                  ProbePass,
			V6:                  ProbePass,
		},
	})
	store.SetRouting(
		1,
		map[string]MemberRouting{
			"isp1":         {Carrying: false},
			"monkeybrains": {Carrying: true},
		},
	)
	if got := store.Snapshot().RoutingGeneration; got != 1 {
		t.Fatalf("routing generation = %d, want 1", got)
	}

	translation := MemberTranslation{
		V4: FamilyTranslation{
			Mode:           "native",
			Ready:          true,
			Reason:         "",
			InternalPrefix: netip.Prefix{},
			ExternalPrefix: netip.Prefix{},
		},
		V6: FamilyTranslation{
			Mode:           "ietf-nat:nptv6",
			Ready:          false,
			Reason:         "kernel verification failed",
			InternalPrefix: netip.MustParsePrefix("2001:db8:1::/60"),
			ExternalPrefix: netip.MustParsePrefix("2001:db8:a::/60"),
		},
	}
	store.SetTranslation(map[string]MemberTranslation{"isp1": translation})
	store.SetBGP(BGP{
		Peers:         []BGPPeer{{Address: "2001:db8::1", Established: true}},
		ReadAt:        transition,
		PollSucceeded: true,
	})

	snap := store.Snapshot()
	if snap.Health["isp1"].Verdict != HealthHealthy || snap.Health["isp1"].V6 != ProbePass {
		t.Fatalf("health snapshot = %+v", snap.Health["isp1"])
	}

	if !snap.TierValid || snap.ActiveTier != 1 {
		t.Fatalf("tier snapshot = valid=%v tier=%d", snap.TierValid, snap.ActiveTier)
	}

	if snap.RoutingGeneration != 1 {
		t.Fatalf("routing generation = %d, want 1", snap.RoutingGeneration)
	}

	if !snap.Routing["monkeybrains"].Carrying || snap.Routing["isp1"].Carrying {
		t.Fatalf("routing snapshot = %+v", snap.Routing)
	}

	if snap.Translation["isp1"] != translation {
		t.Fatalf("translation snapshot = %+v", snap.Translation["isp1"])
	}

	if !snap.BGP.PollSucceeded || len(snap.BGP.Peers) != 1 || !snap.BGP.Peers[0].Established {
		t.Fatalf("bgp snapshot = %+v", snap.BGP)
	}
}

// recordingObserver collects the events the store forwards.
type recordingObserver struct {
	health []string
	tiers  []string
}

func (o *recordingObserver) HealthTransition(member string, from Health, to Health) {
	o.health = append(o.health, member+":"+string(from)+">"+string(to))
}

func (o *recordingObserver) TierChange(from uint8, to uint8) {
	o.tiers = append(o.tiers, fmt.Sprintf("%d>%d", from, to))
}

// TestStore_TierChangeReachesTheObserver pins the tier seam: the first
// valid write is a baseline and stays silent, a write with the same tier
// stays silent, and only a write that installs a different tier reaches
// the observer with both tiers.
func TestStore_TierChangeReachesTheObserver(t *testing.T) {
	t.Parallel()
	store := New()
	observer := &recordingObserver{health: nil, tiers: nil}
	store.Observe(observer)

	store.SetRouting(0, map[string]MemberRouting{"isp1": {Carrying: true}})
	if len(observer.tiers) != 0 {
		t.Fatalf("baseline write produced events: %v", observer.tiers)
	}

	store.SetRouting(0, map[string]MemberRouting{"isp1": {Carrying: true}})
	if len(observer.tiers) != 0 {
		t.Fatalf("same-tier write produced events: %v", observer.tiers)
	}

	store.SetRouting(1, map[string]MemberRouting{"isp1": {Carrying: false}})
	if len(observer.tiers) != 1 || observer.tiers[0] != "0>1" {
		t.Fatalf("tier events = %v, want [0>1]", observer.tiers)
	}
}

// TestStore_HealthTransitionForwarded pins the health seam: the health
// module's committed transition reaches the observer unchanged, and a
// store without an observer swallows it.
func TestStore_HealthTransitionForwarded(t *testing.T) {
	t.Parallel()
	store := New()
	store.NotifyHealthTransition("isp1", HealthUnknown, HealthHealthy)

	observer := &recordingObserver{health: nil, tiers: nil}
	store.Observe(observer)
	store.NotifyHealthTransition("isp1", HealthHealthy, HealthUnhealthy)
	if len(observer.health) != 1 || observer.health[0] != "isp1:healthy>unhealthy" {
		t.Fatalf("health events = %v, want [isp1:healthy>unhealthy]", observer.health)
	}
}

// TestStore_SnapshotIsIsolated pins that mutating a snapshot or the maps
// handed to the setters never reaches the store, so a provider read can
// never corrupt what the next reader sees.
func TestStore_SnapshotIsIsolated(t *testing.T) {
	t.Parallel()
	store := New()
	written := map[string]MemberHealth{"isp1": {Verdict: HealthHealthy}}
	store.SetHealth(written)
	written["isp1"] = MemberHealth{Verdict: HealthUnhealthy}

	first := store.Snapshot()
	first.Health["isp1"] = MemberHealth{Verdict: HealthUnknown}
	first.BGP.Peers = append(first.BGP.Peers, BGPPeer{Address: "intruder"})

	second := store.Snapshot()
	if second.Health["isp1"].Verdict != HealthHealthy {
		t.Fatalf("store mutated through a snapshot or setter map: %+v", second.Health["isp1"])
	}

	if len(second.BGP.Peers) != 0 {
		t.Fatalf("bgp peers mutated through a snapshot: %+v", second.BGP.Peers)
	}
}

func TestSetConnectionsReplacesConfiguredIdentity(t *testing.T) {
	t.Parallel()

	store := New()
	store.SetConnections([]interfaceintent.Connection{
		{ID: "isp", Name: "wan0", Owner: interfaceintent.OwnerExternal},
		{ID: "removed", Name: "wan1"},
	})
	store.SetApplyResult("isp", ApplyResult{Operation: "configure", Result: "ready"})

	store.SetConnections([]interfaceintent.Connection{
		{ID: "isp", Name: "wan2", Owner: interfaceintent.OwnerMWAN},
		{ID: "added", Name: "wan3"},
	})
	store.RecordObservation(netif.Event{
		ConnectionID: "removed",
		Kind:         netif.EvObservationStale,
	})

	connections := store.Snapshot().Connections
	if _, found := connections["removed"]; found || len(connections) != 2 {
		t.Fatalf("published connections after replacement = %+v", connections)
	}

	renamed := connections["isp"]
	if renamed.ConfiguredName != "wan2" || renamed.Owner != interfaceintent.OwnerMWAN ||
		renamed.LastApply.Result != "ready" {
		t.Fatalf("retained connection after replacement = %+v", renamed)
	}

	added := connections["added"]
	if added.ConfiguredName != "wan3" || added.Observation != "unknown" {
		t.Fatalf("added connection after replacement = %+v", added)
	}
}

func TestObservationListenerNotifiedOnNUDFailed(t *testing.T) {
	t.Parallel()

	store := New()
	store.SetConnections([]interfaceintent.Connection{
		{ID: "isp", Name: "wan0", Owner: interfaceintent.OwnerMWAN},
	})

	var notifications int
	store.SetObservationListener(func() {
		notifications++
	})

	store.RecordObservation(netif.Event{
		Kind:         netif.EvResync,
		ConnectionID: "isp",
		Iface:        "wan0",
		ActualIface:  "wan0",
		IfIndex:      5,
		ObservedAt:   time.Now(),
		Snapshot: &netif.Snapshot{
			ConnectionID: "isp",
			Iface:        "wan0",
			ActualIface:  "wan0",
			IfIndex:      5,
			LinkUp:       true,
			ObservedAt:   time.Now(),
		},
	})
	before := notifications

	// Transition from absent to NUD_FAILED must notify observation listener.
	store.RecordObservation(netif.Event{
		Kind:                 netif.EvNeighUpdated,
		ConnectionID:         "isp",
		Iface:                "wan0",
		Family:               "inet6",
		NeighborIP:           "fe80::1",
		NeighborHardwareAddr: "",
		NeighborState:        netlink.NUD_FAILED,
		ObservedAt:           time.Now(),
	})
	if notifications != before+1 {
		t.Fatalf("notifications after absent->NUD_FAILED = %d, want %d", notifications, before+1)
	}

	// Transition from NUD_FAILED to NUD_REACHABLE must notify observation listener.
	store.RecordObservation(netif.Event{
		Kind:                 netif.EvNeighUpdated,
		ConnectionID:         "isp",
		Iface:                "wan0",
		Family:               "inet6",
		NeighborIP:           "fe80::1",
		NeighborHardwareAddr: "00:00:5e:00:53:01",
		NeighborState:        netlink.NUD_REACHABLE,
		ObservedAt:           time.Now(),
	})
	if notifications != before+2 {
		t.Fatalf("notifications after NUD_FAILED->REACHABLE = %d, want %d", notifications, before+2)
	}
}
