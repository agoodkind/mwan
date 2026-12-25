package restconf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

// Use two translating WAN members and one member without translation.
func liveTestGateway() wanconfig.Gateway {
	return wanconfig.Gateway{
		InternalInterfaces: []string{"eninternal0"},
		Members: []wanconfig.Member{
			{
				TranslationIDV6: wanconfig.TranslationInstanceID("isp1", "ipv6"),
				Name:            "isp1",
				Iface:           "enwan0",
				Tier:            0,
				ProbePolicy:     "isp1",
				TranslationV6:   testNPTPolicy("2001:db8:a::/60"),
			},
			{Name: "monkeybrains", Iface: "enmbrains0", Tier: 1, ProbePolicy: "monkeybrains"},
			{
				TranslationIDV6: wanconfig.TranslationInstanceID("webpass", "ipv6"),
				Name:            "webpass",
				Iface:           "enwebpass0",
				Tier:            0,
				ProbePolicy:     "webpass",
				TranslationV6:   testNPTPolicy("2001:db8:b::/60"),
			},
		},
	}
}

func TestInterfacesLiveItems_ServesTheSnapshot(t *testing.T) {
	t.Parallel()
	store := wanstate.New()
	transition := time.Date(2026, 8, 20, 3, 4, 5, 0, time.UTC)
	store.SetHealth(map[string]wanstate.MemberHealth{
		"isp1": {
			Verdict:             wanstate.HealthHealthy,
			ConsecutiveFailures: 0,
			LastTransition:      transition,
			V4:                  wanstate.ProbePass,
			V6:                  wanstate.ProbePass,
		},
	})
	store.SetRouting(
		0,
		map[string]wanstate.MemberRouting{
			"isp1": {Carrying: true},
		},
	)
	store.SetTranslation(map[string]wanstate.MemberTranslation{
		"isp1": {
			V6: wanstate.FamilyTranslation{
				ExternalPrefix: netip.MustParsePrefix("2001:db8:a::/60"),
				Ready:          true,
			},
		},
	})
	now := time.Date(2026, 8, 20, 3, 4, 6, 0, time.UTC)
	store.SetBGP(wanstate.BGP{
		Peers:         []wanstate.BGPPeer{{Address: "3d06:bad:b01:201::2", Established: true}},
		ReadAt:        now,
		PollSucceeded: true,
	})
	store.SetIntendedRuleset("chain prerouting:\nchain postrouting:\n")
	store.SetOwnedIntendedRuleset(
		"firewall",
		"inet mwan_filter input:\n",
		errors.New("chain input was not installed"),
	)

	items := InterfacesLiveItems(store.Snapshot(), liveTestGateway(), nil, now)

	isp1Base := "/ietf-interfaces:interfaces/interface[name='enwan0']/goodkind-mwan-steering:steering/state"
	peerBase := "/ietf-interfaces:interfaces/goodkind-mwan-steering:steering-group/state/bgp-peer[address='3d06:bad:b01:201::2']"
	want := map[string]string{
		isp1Base + "/health":                           "healthy",
		isp1Base + "/consecutive-failures":             "0",
		isp1Base + "/probe[family='ipv4']/last-result": "pass",
		isp1Base + "/probe[family='ipv6']/last-result": "pass",
		isp1Base + "/last-transition":                  "2026-08-20T03:04:05Z",
		isp1Base + "/carrying":                         "true",
		"/ietf-interfaces:interfaces/interface[name='enwan0']/ietf-ip:ipv6/goodkind-mwan-steering:translation/state/resolved-external-prefix": "2001:db8:a::/60",
		"/ietf-interfaces:interfaces/goodkind-mwan-steering:steering-group/state/active-tier":                                                 "0",
		"/ietf-interfaces:interfaces/goodkind-mwan-steering:steering-group/state/intended-ruleset":                                            "firewall:\ninet mwan_filter input:\nerror: chain input was not installed\nnpt:\nchain prerouting:\nchain postrouting:\n",
		peerBase + "/established": "true",
		peerBase + "/stale":       "false",
	}
	served := map[string]string{}

	for _, item := range items {
		served[item.Path] = item.Value
	}

	for path, value := range want {
		if served[path] != value {
			t.Fatalf("path %s = %q, want %q (all: %v)", path, served[path], value, served)
		}
	}

	// Omit fields for members without a state record.
	for _, item := range items {
		if item.Path == "/ietf-interfaces:interfaces/interface[name='enwebpass0']/goodkind-mwan-steering:steering/state/health" {
			t.Fatalf("webpass has no snapshot but was served: %v", item)
		}
	}
}

func TestInterfacesLiveItems_ServesOwnedAddresses(t *testing.T) {
	t.Parallel()
	store := wanstate.New()
	store.SetRouting(
		0,
		map[string]wanstate.MemberRouting{
			"isp1": {Carrying: true, OwnedAddresses: nil},
			"webpass": {
				Carrying: true,
				OwnedAddresses: []netip.Addr{
					netip.MustParseAddr("203.0.113.3"),
					netip.MustParseAddr("203.0.113.4"),
				},
			},
		},
	)

	items := InterfacesLiveItems(store.Snapshot(), liveTestGateway(), nil, time.Now())

	served := map[string][]string{}

	for _, item := range items {
		served[item.Path] = append(served[item.Path], item.Value)
	}

	webpassWAN := "/ietf-interfaces:interfaces/interface[name='enwebpass0']/goodkind-mwan-steering:wan"
	if got := served[webpassWAN+"/owned-address"]; len(got) != 2 || got[0] != "203.0.113.3" ||
		got[1] != "203.0.113.4" {
		t.Fatalf("webpass owned-address = %v, want [203.0.113.3 203.0.113.4]", got)
	}

	if got := served[webpassWAN+"/name"]; len(got) != 1 || got[0] != "webpass" {
		t.Fatalf("webpass wan name = %v, want [webpass]", got)
	}

	isp1WAN := "/ietf-interfaces:interfaces/interface[name='enwan0']/goodkind-mwan-steering:wan"

	for path := range served {
		if len(path) >= len(isp1WAN) && path[:len(isp1WAN)] == isp1WAN {
			t.Fatalf("isp1 owns no address but served %s", path)
		}
	}
}

func TestInterfacesLiveItems_MarksAStaleAgentAnswer(t *testing.T) {
	t.Parallel()
	store := wanstate.New()
	now := time.Date(2026, 8, 20, 3, 4, 5, 0, time.UTC)
	store.SetBGP(wanstate.BGP{
		Peers:         []wanstate.BGPPeer{{Address: "3d06:bad:b01:201::2", Established: true}},
		ReadAt:        now.Add(-time.Hour),
		PollSucceeded: true,
	})
	items := InterfacesLiveItems(store.Snapshot(), liveTestGateway(), nil, now)
	stalePath := "/ietf-interfaces:interfaces/goodkind-mwan-steering:steering-group/state/bgp-peer[address='3d06:bad:b01:201::2']/stale"

	for _, item := range items {
		if item.Path == stalePath {
			if item.Value != "true" {
				t.Fatalf("stale = %q, want true", item.Value)
			}

			return
		}
	}

	t.Fatalf("stale leaf not served: %v", items)
}

func TestRefreshBGPStateLifecycle(t *testing.T) {
	t.Parallel()

	const peerBase = "/ietf-interfaces:interfaces/goodkind-mwan-steering:steering-group/state/bgp-peer"
	now := time.Date(2026, 8, 20, 3, 4, 5, 0, time.UTC)
	store := wanstate.New()
	log := quietLogger()

	// Disabled BGP leaves snapshot untouched.
	refreshBGPState(t.Context(), log, store, nil, now)
	if got := store.Snapshot().BGP; len(got.Peers) != 0 || got.PollSucceeded {
		t.Fatalf("disabled BGP mutated snapshot: %+v", got)
	}

	// Successful read populates established and disconnected peers.
	initial := []wanstate.BGPPeer{
		{Address: "10.0.0.2", Established: true},
		{Address: "10.0.0.3", Established: false},
	}
	refreshBGPState(
		t.Context(),
		log,
		store,
		func(context.Context) ([]wanstate.BGPPeer, error) { return initial, nil },
		now,
	)
	items := InterfacesLiveItems(store.Snapshot(), liveTestGateway(), nil, now)
	values := itemMap(items)
	if values[peerBase+"[address='10.0.0.2']/established"] != "true" ||
		values[peerBase+"[address='10.0.0.2']/stale"] != "false" {
		t.Fatalf("unexpected established peer items: %v", values)
	}

	if values[peerBase+"[address='10.0.0.3']/established"] != "false" ||
		values[peerBase+"[address='10.0.0.3']/stale"] != "false" {
		t.Fatalf("unexpected disconnected peer items: %v", values)
	}

	// Failed read retains prior peers and marks snapshot stale.
	refreshBGPState(
		t.Context(),
		log,
		store,
		func(context.Context) ([]wanstate.BGPPeer, error) {
			return nil, context.DeadlineExceeded
		},
		now.Add(5*time.Second),
	)
	staleSnap := store.Snapshot().BGP
	if len(staleSnap.Peers) != 2 || staleSnap.PollSucceeded || !staleSnap.ReadAt.Equal(now) {
		t.Fatalf("failed read did not preserve stale snapshot: %+v", staleSnap)
	}

	staleValues := itemMap(InterfacesLiveItems(store.Snapshot(), liveTestGateway(), nil, now))
	if staleValues[peerBase+"[address='10.0.0.2']/stale"] != "true" {
		t.Fatalf("expected stale=true after failed read, got %v", staleValues)
	}

	// Recovery clears stale state.
	recoveredAt := now.Add(10 * time.Second)
	refreshBGPState(
		t.Context(),
		log,
		store,
		func(context.Context) ([]wanstate.BGPPeer, error) { return initial[:1], nil },
		recoveredAt,
	)
	recoveredValues := itemMap(
		InterfacesLiveItems(store.Snapshot(), liveTestGateway(), nil, recoveredAt),
	)
	if recoveredValues[peerBase+"[address='10.0.0.2']/stale"] != "false" {
		t.Fatalf("expected stale=false after recovery, got %v", recoveredValues)
	}

	if _, exists := recoveredValues[peerBase+"[address='10.0.0.3']/established"]; exists {
		t.Fatalf("expected removed peer to disappear after recovery: %v", recoveredValues)
	}

	// Successful zero-peer read clears peers rather than retaining stale ones.
	clearedAt := now.Add(15 * time.Second)
	refreshBGPState(
		t.Context(),
		log,
		store,
		func(context.Context) ([]wanstate.BGPPeer, error) { return nil, nil },
		clearedAt,
	)
	clearedSnap := store.Snapshot().BGP
	if len(clearedSnap.Peers) != 0 || !clearedSnap.PollSucceeded {
		t.Fatalf("zero-peer read did not clear peers: %+v", clearedSnap)
	}
}

func itemMap(items []yangpub.Item) map[string]string {
	values := make(map[string]string, len(items))
	for _, item := range items {
		values[item.Path] = item.Value
	}

	return values
}

func TestNatLiveItems_NumbersInstancesLikeTheConfigPublish(t *testing.T) {
	t.Parallel()
	store := wanstate.New()
	store.SetTranslation(map[string]wanstate.MemberTranslation{
		"isp1": {
			V6: wanstate.FamilyTranslation{
				ExternalPrefix: netip.MustParsePrefix("2001:db8:a::/60"),
				Ready:          true,
			},
		},
		"webpass": {V6: wanstate.FamilyTranslation{Ready: false}},
	})
	items := NATLiveItems(store.Snapshot(), liveTestGateway())
	want := []yangpub.Item{
		{
			Path: fmt.Sprintf(
				"/ietf-nat:nat/instances/instance[id='%d']/goodkind-mwan-steering:kernel-present",
				wanconfig.TranslationInstanceID("isp1", "ipv6"),
			),
			Value: "true",
		},
		{
			Path: fmt.Sprintf(
				"/ietf-nat:nat/instances/instance[id='%d']/goodkind-mwan-steering:kernel-present",
				wanconfig.TranslationInstanceID("webpass", "ipv6"),
			),
			Value: "false",
		},
	}
	if len(items) != len(want) {
		t.Fatalf("items = %v, want %v", items, want)
	}

	for i := range want {
		if items[i] != want[i] {
			t.Fatalf("item[%d] = %v, want %v", i, items[i], want[i])
		}
	}
}

func quietLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestSurfaceNotifier_RendersTheNotifications(t *testing.T) {
	t.Parallel()
	notifier := NewSurfaceNotifier(quietLogger(), liveTestGateway())

	notifier.HealthTransition("isp1", wanstate.HealthHealthy, wanstate.HealthUnhealthy)
	notifier.TierChange(0, 1)

	health := <-notifier.queue
	if health.path != "/goodkind-mwan-steering:health-transition" {
		t.Fatalf("health path = %s", health.path)
	}

	wantHealth := map[string]string{
		"interface":       "enwan0",
		"health":          "unhealthy",
		"previous-health": "healthy",
	}
	assertItems(t, health, wantHealth)

	tier := <-notifier.queue
	if tier.path != "/goodkind-mwan-steering:tier-change" {
		t.Fatalf("tier path = %s", tier.path)
	}

	assertItems(t, tier, map[string]string{"active-tier": "1", "previous-tier": "0"})
}

func TestSurfaceObserverRemovalPreservesNewRegistration(t *testing.T) {
	t.Parallel()
	store := wanstate.New()
	oldNotifier := NewSurfaceNotifier(quietLogger(), liveTestGateway())
	currentNotifier := NewSurfaceNotifier(quietLogger(), liveTestGateway())
	removeOld := store.Observe(oldNotifier)
	removeCurrent := store.Observe(currentNotifier)

	removeOld()
	store.NotifyHealthTransition("isp1", wanstate.HealthHealthy, wanstate.HealthUnhealthy)
	if len(oldNotifier.queue) != 0 || len(currentNotifier.queue) != 1 {
		t.Fatalf(
			"observer events: old=%d current=%d",
			len(oldNotifier.queue),
			len(currentNotifier.queue),
		)
	}

	removeCurrent()
	store.NotifyHealthTransition("isp1", wanstate.HealthUnhealthy, wanstate.HealthHealthy)
	if len(currentNotifier.queue) != 1 {
		t.Fatalf("removed observer received %d events", len(currentNotifier.queue))
	}
}

func assertItems(t *testing.T, event surfaceEvent, want map[string]string) {
	t.Helper()
	got := map[string]string{}

	for _, item := range event.items {
		got[item.Path] = item.Value
	}

	if len(got) != len(want) {
		t.Fatalf("items = %v, want %v", got, want)
	}

	for leaf, value := range want {
		if got[leaf] != value {
			t.Fatalf("leaf %s = %q, want %q", leaf, got[leaf], value)
		}
	}
}

// Block one notification send until the test releases it.
type blockingNotifier struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingNotifier) SendNotification(_ context.Context, _ string, _ []yangpub.Item) error {
	close(b.entered)
	<-b.release

	return nil
}

func (b *blockingNotifier) SubscribeNotifications(
	_ context.Context,
	_ string,
	_ yangpub.NotificationFunc,
) error {
	return nil
}

// Wait for the sender before closing its sysrepo connection. A native send may still use
// it.
func TestStartNotifierSender_DoneWaitsForTheInFlightSend(t *testing.T) {
	t.Parallel()
	notifier := NewSurfaceNotifier(quietLogger(), liveTestGateway())
	binding := &blockingNotifier{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := StartNotifierSender(ctx, quietLogger(), notifier, binding)

	notifier.TierChange(0, 1)
	<-binding.entered
	cancel()
	select {
	case <-done:
		t.Fatal("done closed while the send was still inside the binding")
	case <-time.After(50 * time.Millisecond):
	}

	close(binding.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("done never closed after the send returned")
	}
}

func TestSurfaceNotifier_UnknownMemberAndFullQueue(t *testing.T) {
	t.Parallel()
	notifier := NewSurfaceNotifier(quietLogger(), liveTestGateway())

	notifier.HealthTransition("stranger", wanstate.HealthHealthy, wanstate.HealthUnhealthy)
	if len(notifier.queue) != 0 {
		t.Fatalf("unknown member queued %d events", len(notifier.queue))
	}

	for range notifyQueueDepth + 3 {
		notifier.TierChange(0, 1)
	}

	if len(notifier.queue) != notifyQueueDepth {
		t.Fatalf("queue holds %d events, want the cap %d", len(notifier.queue), notifyQueueDepth)
	}
}
