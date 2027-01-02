package bgp_test

import (
	"context"
	"log/slog"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/core/bfd"
	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/netstate"
)

type fakeTimer struct {
	stopped bool
	fn      func()
	fireAt  time.Time
}

func (t *fakeTimer) Stop() bool {
	if t.stopped {
		return false
	}

	t.stopped = true

	return true
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, fn func()) bgp.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()

	timer := &fakeTimer{
		fn:     fn,
		fireAt: c.now.Add(d),
	}
	c.timers = append(c.timers, timer)

	return bgp.NewTimer(timer.Stop)
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer

	for _, timer := range c.timers {
		if !timer.stopped && !timer.fireAt.After(c.now) {
			timer.stopped = true
			due = append(due, timer)
		}
	}

	c.mu.Unlock()

	for _, timer := range due {
		timer.fn()
	}
}

type fakeSpeaker struct {
	mu          sync.Mutex
	started     bool
	stopped     bool
	lastAllowGR bool
	events      []string
	addedPaths  []bgp.RoutePath
	deleted     []bgp.RoutePath
	addedPeers  []bgp.PeerConfig
	listedPeers []bgp.PeerState
	listedPaths []bgp.RoutePath
	handlers    bgp.WatchHandlers
}

func (s *fakeSpeaker) Start(_ context.Context, _ bgp.SpeakerGlobalConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = true
	s.events = append(s.events, "start")

	return nil
}

func (s *fakeSpeaker) Stop(_ context.Context, allowGR bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	s.lastAllowGR = allowGR
	s.events = append(s.events, "stop")

	return nil
}

func (s *fakeSpeaker) AddPeer(_ context.Context, peer bgp.PeerConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addedPeers = append(s.addedPeers, peer)
	s.events = append(s.events, "add-peer:"+peer.Address)

	return nil
}

func (s *fakeSpeaker) UpdatePeer(_ context.Context, _ bgp.PeerConfig) error { return nil }
func (s *fakeSpeaker) DeletePeer(_ context.Context, _ string) error         { return nil }

func (s *fakeSpeaker) ListPeers(_ context.Context) ([]bgp.PeerState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]bgp.PeerState(nil), s.listedPeers...), nil
}

func (s *fakeSpeaker) AddPeerGroup(_ context.Context, _ bgp.PeerGroupConfig) error    { return nil }
func (s *fakeSpeaker) UpdatePeerGroup(_ context.Context, _ bgp.PeerGroupConfig) error { return nil }
func (s *fakeSpeaker) DeletePeerGroup(_ context.Context, _ string) error              { return nil }
func (s *fakeSpeaker) AddDynamicNeighbor(_ context.Context, _ netip.Prefix, _ string) error {
	return nil
}

func (s *fakeSpeaker) DeleteDynamicNeighbor(_ context.Context, _ netip.Prefix, _ string) error {
	return nil
}

func (s *fakeSpeaker) AddPath(path bgp.RoutePath) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addedPaths = append(s.addedPaths, path)
	s.events = append(s.events, "add-path:"+path.Prefix.String())

	return nil
}

func (s *fakeSpeaker) DeletePath(path bgp.RoutePath) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleted = append(s.deleted, path)
	s.events = append(s.events, "del-path:"+path.Prefix.String())

	return nil
}

func (s *fakeSpeaker) ListPaths(_ bgp.RouteFamily) ([]bgp.RoutePath, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]bgp.RoutePath(nil), s.listedPaths...), nil
}

func (s *fakeSpeaker) Watch(
	_ context.Context,
	handlers bgp.WatchHandlers,
	_ bgp.WatchOptions,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers = handlers

	return nil
}

type fakeFIBWriter struct {
	mu         sync.Mutex
	reconciled []netstate.RouteSpec
	deleted    []netstate.RouteSpec
	routes     []netstate.CurrentRoute
}

func (w *fakeFIBWriter) ReconcileTableRoute(
	_ context.Context,
	_ *slog.Logger,
	route netstate.RouteSpec,
) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reconciled = append(w.reconciled, route)

	return nil
}

func (w *fakeFIBWriter) DeleteTableRoute(
	_ context.Context,
	_ *slog.Logger,
	route netstate.RouteSpec,
) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.deleted = append(w.deleted, route)

	return nil
}

func (w *fakeFIBWriter) ListProtocolRoutes(
	_ context.Context,
	_ *slog.Logger,
	family string,
	tableID int,
	protocol int,
) ([]netstate.CurrentRoute, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []netstate.CurrentRoute

	for _, r := range w.routes {
		if r.Family == family && r.TableID == tableID && r.Protocol == protocol {
			out = append(out, r)
		}
	}

	return out, nil
}

func (w *fakeFIBWriter) ListTableRoutes(
	_ context.Context,
	_ *slog.Logger,
	family string,
	tableID int,
) ([]netstate.CurrentRoute, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []netstate.CurrentRoute

	for _, r := range w.routes {
		if r.Family == family && r.TableID == tableID {
			out = append(out, r)
		}
	}

	return out, nil
}

func TestExportPolicy(t *testing.T) {
	t.Parallel()

	if !bgp.ExportAdvertised(bgpsession.ExportAlways, true, false) {
		t.Fatal("expected ExportAlways to advertise when eligible")
	}

	if bgp.ExportAdvertised(bgpsession.ExportAlways, false, true) {
		t.Fatal("expected ExportAlways not to advertise when ineligible")
	}

	if bgp.ExportAdvertised(bgpsession.ExportBackup, true, false) {
		t.Fatal("expected ExportBackup not to advertise when backup inactive")
	}

	if !bgp.ExportAdvertised(bgpsession.ExportBackup, true, true) {
		t.Fatal("expected ExportBackup to advertise when eligible and backup active")
	}

	cfg := bgpsession.Config{
		LocalASN: 64512,
		Export: []bgpsession.ExportRule{
			{Prefix: netip.MustParsePrefix("2001:db8:1::/48")},
		},
		Import: []bgpsession.ImportRule{
			{
				Prefix:    netip.MustParsePrefix("2001:db8::/32"),
				MinLength: 32,
				MaxLength: 48,
			},
		},
	}

	if got := bgp.ImportRejection(
		cfg,
		netip.MustParsePrefix("2001:db8:1::/48"),
	); got != bgp.RejectedExported {
		t.Fatalf("got %q, want %q", got, bgp.RejectedExported)
	}

	if got := bgp.ImportRejection(cfg, netip.MustParsePrefix("2001:db8:2::/48")); got != "" {
		t.Fatalf("expected prefix to be accepted, got %q", got)
	}

	if got := bgp.ImportRejection(cfg, netip.MustParsePrefix("2001:db8:2::/64")); got == "" {
		t.Fatal("expected out-of-bounds prefix length to be rejected")
	}

	if got := bgp.ImportRejection(
		cfg,
		netip.MustParsePrefix("2001:db9::/48"),
	); got != bgp.RejectedNoRule {
		t.Fatalf("got %q, want %q", got, bgp.RejectedNoRule)
	}
}

func TestForwardingGateOrdersPathsBeforePeers(t *testing.T) {
	t.Parallel()

	gate := bgp.NewForwardingGate()
	announce := bgp.AnnounceConfig{
		IPv4: []string{"0.0.0.0/0"},
		IPv6: []string{"::/0"},
	}

	unknown := gate.Evaluate(announce, forwarding.StatusUnknown, forwarding.StatusUnknown)
	if unknown.StartBGP {
		t.Fatal("expected gate to stay stopped while both families are unknown")
	}

	v4Up := gate.Evaluate(announce, forwarding.StatusUp, forwarding.StatusUnknown)
	if !v4Up.StartBGP {
		t.Fatal("expected StartBGP when IPv4 becomes determined")
	}

	if !reflect.DeepEqual(v4Up.AddIPv4, []string{"0.0.0.0/0"}) {
		t.Fatalf("unexpected AddIPv4: %v", v4Up.AddIPv4)
	}

	if !v4Up.AddIPv4Peers || v4Up.AddIPv6Peers || v4Up.AddDynamicPeers {
		t.Fatalf("unexpected peer actions: %+v", v4Up)
	}

	v6Down := gate.Evaluate(announce, forwarding.StatusUp, forwarding.StatusDown)
	if !v6Down.AddIPv6Peers || !v6Down.AddDynamicPeers {
		t.Fatalf("expected IPv6 and dynamic peers after both families determined: %+v", v6Down)
	}

	if gate.Announcing() {
		t.Fatal("expected Announcing=false while IPv6 is down")
	}

	bothUp := gate.Evaluate(announce, forwarding.StatusUp, forwarding.StatusUp)
	if !reflect.DeepEqual(bothUp.AddIPv6, []string{"::/0"}) {
		t.Fatalf("unexpected AddIPv6: %v", bothUp.AddIPv6)
	}

	if !gate.Announcing() {
		t.Fatal("expected Announcing=true when both families are up")
	}
}

func TestGracefulRestartDecisionsAndTracker(t *testing.T) {
	t.Parallel()

	if bgp.ShouldStopRetaining(0, true, true) {
		t.Fatal("expected false when GR disabled")
	}

	if bgp.ShouldStopRetaining(120, false, true) {
		t.Fatal("expected false when session not established")
	}

	if bgp.ShouldStopRetaining(120, true, false) {
		t.Fatal("expected false when peer did not advertise IPv6 GR")
	}

	if !bgp.ShouldStopRetaining(120, true, true) {
		t.Fatal("expected true when GR enabled, established, and peer supports IPv6 GR")
	}

	clock := newFakeClock(time.Unix(1000, 0))
	tracker := bgp.NewRetainedTracker()
	expired := make(chan uint64, 1)
	p1 := netip.MustParsePrefix("2001:db8:10::/48")
	p2 := netip.MustParsePrefix("2001:db8:20::/48")

	gen := tracker.Start(
		[]netip.Prefix{p2, p1},
		clock.Now().Add(30*time.Second),
		clock,
		func(g uint64) {
			expired <- g
		},
	)
	if !tracker.MatchesGeneration(gen) {
		t.Fatal("expected active generation match")
	}

	if !tracker.MarkReceived(p1) {
		t.Fatal("expected p1 to be marked received")
	}

	clock.Advance(30 * time.Second)
	select {
	case got := <-expired:
		if got != gen {
			t.Fatalf("got generation %d, want %d", got, gen)
		}
	default:
		t.Fatal("expected timer to expire at deadline")
	}

	remaining := tracker.End()
	if !reflect.DeepEqual(remaining, []netip.Prefix{p2}) {
		t.Fatalf("got remaining %v, want [%v]", remaining, p2)
	}
}

func TestLearnedRouteTableSortingAndWithdraw(t *testing.T) {
	t.Parallel()

	table := bgp.NewLearnedRouteTable()
	peerA := netip.MustParseAddr("10.0.0.1")
	peerB := netip.MustParseAddr("10.0.0.2")

	table.Apply(bgp.RoutePath{
		Family:      bgp.RouteFamilyIPv6Unicast,
		Prefix:      netip.MustParsePrefix("fd00:10::/48"),
		NextHop:     peerB,
		PeerAddress: peerB,
		Communities: []bgpsession.Community{
			{ASN: 65000, Value: 2},
			{ASN: 65000, Value: 1},
			{ASN: 65000, Value: 1},
		},
	})
	table.Apply(bgp.RoutePath{
		Family:      bgp.RouteFamilyIPv4Unicast,
		Prefix:      netip.MustParsePrefix("10.10.0.0/24"),
		NextHop:     peerA,
		PeerAddress: peerA,
	})

	snap := table.Snapshot()
	if len(snap) != 2 {
		t.Fatalf("got %d routes, want 2", len(snap))
	}

	if snap[0].Prefix.String() != "10.10.0.0/24" {
		t.Fatalf("expected IPv4 route first, got %s", snap[0].Prefix)
	}

	if len(snap[1].Communities) != 2 || snap[1].Communities[0].Value != 1 {
		t.Fatalf("expected sorted deduplicated communities, got %v", snap[1].Communities)
	}

	if !table.WithdrawPeer(peerA) {
		t.Fatal("expected WithdrawPeer(peerA) to report change")
	}

	if got := len(table.Snapshot()); got != 1 {
		t.Fatalf("got %d routes after peerA withdrawal, want 1", got)
	}
}

func TestBFDParamsAndAlertTracker(t *testing.T) {
	t.Parallel()

	params := bgp.BFDParamsFromTimers(
		&bfd.Timers{MinTxMillis: 50, MinRxMillis: 100, Multiplier: 3},
		bgp.BFDSingleHopPort,
		false,
	)
	if params.MinTxMicros != 50000 || params.MinRxMicros != 100000 ||
		params.DetectionMultiplier != 3 {
		t.Fatalf("unexpected BFD params: %+v", params)
	}

	ll := bgp.BFDPeerAddress(netip.MustParseAddr("fe80::1"), "lan0")
	if ll.Zone() != "lan0" {
		t.Fatalf("expected link-local zone lan0, got %q", ll.Zone())
	}

	tracker := bgp.NewBFDAlertTracker()
	diff1 := tracker.Evaluate(
		[]bgp.PeerState{{Address: "10.0.0.2", BFDConfigured: true, BFDState: "DOWN"}},
		nil,
	)
	if len(diff1.Notify) != 1 || diff1.Notify[0].Address != "10.0.0.2" {
		t.Fatalf("unexpected first alert diff: %+v", diff1)
	}

	diff2 := tracker.Evaluate(
		[]bgp.PeerState{{Address: "10.0.0.2", BFDConfigured: true, BFDState: "UP"}},
		nil,
	)
	if !reflect.DeepEqual(diff2.Resolve, []string{"10.0.0.2"}) {
		t.Fatalf("unexpected resolve diff: %+v", diff2)
	}
}

func TestResolveProviderGatewayCycleSafe(t *testing.T) {
	t.Parallel()

	routes := bgp.ProviderResolutionRoutes{
		Learned: []netstate.CurrentRoute{
			{Dest: "2001:db8:1::/48", Via: "2001:db8:2::1", Dev: "lan0", Type: bgp.RTNUnicast},
			{Dest: "2001:db8:2::/48", Via: "2001:db8:1::1", Dev: "lan0", Type: bgp.RTNUnicast},
		},
	}
	if _, ok := bgp.ResolveProviderGateway(
		netip.MustParseAddr("2001:db8:1::1"),
		"lan0",
		routes,
	); ok {
		t.Fatal("expected recursive cycle to fail resolution")
	}

	routes.Kernel = []netstate.CurrentRoute{
		{Dest: "2001:db8:2::/64", Via: "", Dev: "lan0", Type: bgp.RTNUnicast},
	}
	gw, ok := bgp.ResolveProviderGateway(netip.MustParseAddr("2001:db8:1::1"), "lan0", routes)
	if !ok || gw.String() != "2001:db8:2::1" {
		t.Fatalf("got (%v, %v), want (2001:db8:2::1, true)", gw, ok)
	}
}

func TestSpeakerReconcileForwardingWithFakeSpeaker(t *testing.T) {
	t.Parallel()

	speakerFake := &fakeSpeaker{}
	clock := newFakeClock(time.Unix(2000, 0))
	speaker := bgp.NewSpeaker(
		bgp.Config{
			Enabled:      true,
			RequireReady: true,
			ASN:          64512,
			RouterID:     "10.0.0.1",
			ListenPort:   179,
			Announce:     bgp.AnnounceConfig{IPv4: []string{"0.0.0.0/0"}},
			Neighbors:    []bgp.NeighborConfig{{Address: "10.0.0.2"}},
		},
		slog.Default(),
		bgp.SpeakerDependencies{Speaker: speakerFake, Clock: clock},
	)

	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	if err := speaker.ReconcileForwarding(
		context.Background(),
		forwarding.StatusUp,
		forwarding.StatusUnknown,
	); err != nil {
		t.Fatalf("reconcile forwarding: %v", err)
	}

	want := []string{"start", "add-path:0.0.0.0/0", "add-peer:10.0.0.2"}
	if !reflect.DeepEqual(speakerFake.events, want) {
		t.Fatalf("got events %v, want %v", speakerFake.events, want)
	}
}

func TestSessionGracefulRestartRetentionWithFakePorts(t *testing.T) {
	t.Parallel()

	speakerFake := &fakeSpeaker{}
	fibFake := &fakeFIBWriter{}
	clock := newFakeClock(time.Unix(3000, 0))
	p1 := netip.MustParsePrefix("2001:db8:40::/48")
	fibFake.routes = []netstate.CurrentRoute{
		{
			Family:   "inet6",
			Dest:     p1.String(),
			Dev:      "enwan0",
			TableID:  100,
			Protocol: netstate.EBGPRouteProtocol,
			Metric:   100,
		},
	}

	cfg := bgpsession.Config{
		Name:                   "isp1",
		LocalASN:               64512,
		RemoteASN:              64513,
		RouterID:               netip.MustParseAddr("192.0.2.1"),
		PeerAddress:            netip.MustParseAddr("2001:db8::1"),
		PeerPort:               179,
		Interface:              "enwan0",
		Tables:                 []int{100},
		RouteMetric:            100,
		Families:               []bgpsession.Family{bgpsession.FamilyIPv6Unicast},
		KeepaliveSeconds:       10,
		HoldSeconds:            30,
		ConnectRetrySeconds:    5,
		GracefulRestartSeconds: 60,
		Import: []bgpsession.ImportRule{
			{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
		},
	}

	sess, err := bgp.NewSession(
		cfg,
		slog.Default(),
		bgp.SessionDependencies{
			Speaker:   speakerFake,
			FIBWriter: fibFake,
			Clock:     clock,
		},
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}

	if err := sess.KeepRoutes(context.Background(), clock.Now().Add(60*time.Second)); err != nil {
		t.Fatalf("keep routes: %v", err)
	}

	if err := sess.Start(context.Background()); err != nil {
		t.Fatalf("start session: %v", err)
	}

	if len(speakerFake.addedPeers) != 0 {
		t.Fatal("expected Start after KeepRoutes not to add peer immediately")
	}

	if err := sess.Connect(context.Background()); err != nil {
		t.Fatalf("connect session: %v", err)
	}

	if len(speakerFake.addedPeers) != 1 || !speakerFake.addedPeers[0].LocalRestarting {
		t.Fatalf("expected peer added with LocalRestarting=true, got %+v", speakerFake.addedPeers)
	}

	speakerFake.handlers.OnEndOfRIB(bgp.RouteFamilyIPv6Unicast)
	if len(fibFake.deleted) != 1 || fibFake.deleted[0].Dest != p1.String() {
		t.Fatalf(
			"expected unrefreshed retained route to be deleted on End-of-RIB, got %+v",
			fibFake.deleted,
		)
	}
}
