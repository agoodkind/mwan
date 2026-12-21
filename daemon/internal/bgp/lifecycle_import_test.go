package bgp_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/bgpsessions"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestSessionImportAcceptsOnlyDeclaredPrefixes(t *testing.T) {
	t.Parallel()

	loopback := netip.IPv6Loopback()
	allowed := netip.MustParsePrefix("2001:db8:100::/48")
	tooLong := netip.MustParsePrefix("2001:db8:200::/56")
	undeclared := netip.MustParsePrefix("3fff:100::/32")
	peerNextHop := netip.MustParseAddr("2001:db8:ffff::2")

	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	cfg := baseSessionConfig("import", externalPeerASN, peer)
	cfg.Import = []bgp.ImportRule{
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
	}
	session, err := bgp.NewSession(cfg, sessionLogger())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	changes := make(chan bgp.SessionState, 64)
	session.OnChange(func(state bgp.SessionState) {
		changes <- state
	})
	waitChange := func(description string, condition func(bgp.SessionState) bool) bgp.SessionState {
		t.Helper()
		timeout := time.After(waitTimeout)

		for {
			select {
			case state := <-changes:
				if condition(state) {
					return state
				}
			case <-timeout:
				t.Fatalf("timed out waiting for a change signal with %s", description)
			}
		}
	}
	if err := session.Start(t.Context()); err != nil {
		t.Fatalf("start session: %v", err)
	}

	t.Cleanup(func() {
		if err := session.Stop(t.Context()); err != nil {
			t.Errorf("stop session: %v", err)
		}
	})

	established := waitChange(
		"an established session",
		func(state bgp.SessionState) bool {
			return state.Established
		},
	)
	if established.UpSince.IsZero() {
		t.Error("established state has a zero uptime start")
	}

	if got, want := established.FSMState, bgppkt.BGP_FSM_ESTABLISHED.String(); got != want {
		t.Errorf("established FSM state = %q, want %q", got, want)
	}

	peer.announce(t, allowed, peerNextHop)
	peer.announce(t, tooLong, peerNextHop)
	peer.announce(t, undeclared, peerNextHop)
	state := waitChange(
		"one accepted and two rejected prefixes",
		func(state bgp.SessionState) bool {
			return len(state.Accepted) == 1 && len(state.Rejected) == 2
		},
	)
	if got, want := state.Accepted, []netip.Prefix{allowed}; !slices.Equal(got, want) {
		t.Errorf("accepted prefixes = %v, want %v", got, want)
	}

	reasons := make(map[netip.Prefix]string, len(state.Rejected))
	for _, rejection := range state.Rejected {
		reasons[rejection.Prefix] = rejection.Reason
	}

	if got, want := reasons[undeclared], "no import rule covers the prefix"; got != want {
		t.Errorf("undeclared prefix rejection reason = %q, want %q", got, want)
	}

	if got, want := reasons[tooLong], "prefix length 56 is outside the bounds"; !strings.Contains(
		got,
		want,
	) {
		t.Errorf("over-long prefix rejection reason = %q, want a reason containing %q", got, want)
	}

	peer.withdraw(t, allowed)
	waitChange(
		"no accepted prefix after the peer withdrawal",
		func(state bgp.SessionState) bool {
			return len(state.Accepted) == 0
		},
	)

	peer.announce(t, allowed, peerNextHop)
	waitChange(
		"the prefix accepted again",
		func(state bgp.SessionState) bool {
			return slices.Equal(state.Accepted, []netip.Prefix{allowed})
		},
	)
	peer.server.Stop()
	lost := waitChange(
		"a lost session",
		func(state bgp.SessionState) bool {
			return !state.Established
		},
	)
	if len(lost.Accepted) != 0 {
		t.Errorf("accepted prefixes after peer loss = %v, want none", lost.Accepted)
	}

	if !lost.UpSince.IsZero() {
		t.Errorf("uptime start after peer loss = %s, want the zero time", lost.UpSince)
	}
}

func TestSessionRejectsLearnedPrefixThatTheSessionExports(t *testing.T) {
	t.Parallel()

	loopback := netip.IPv6Loopback()
	exported := netip.MustParsePrefix("2001:db8:a::/48")
	other := netip.MustParsePrefix("2001:db8:100::/48")
	hop := netip.MustParseAddr("2001:db8:ffff::2")
	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	cfg := baseSessionConfig("own-export", externalPeerASN, peer)
	cfg.Import = []bgp.ImportRule{
		{Prefix: netip.MustParsePrefix("::/0"), MinLength: 0, MaxLength: 48},
	}
	cfg.Export = []bgp.ExportRule{{Prefix: exported, Mode: bgp.ExportAlways, NextHop: hop}}
	session := startSession(t, cfg)
	waitEstablished(t, session)

	peer.announce(t, exported, hop)
	peer.announce(t, other, hop)
	eventually(
		t,
		"one accepted prefix and one rejected prefix",
		func() bool {
			state := session.State()

			return len(state.Accepted) == 1 && len(state.Rejected) == 1
		},
	)
	state := session.State()
	if got, want := state.Accepted, []netip.Prefix{other}; !slices.Equal(got, want) {
		t.Errorf("accepted prefixes = %v, want %v", got, want)
	}

	wantRejected := []bgp.Rejection{{Prefix: exported, Reason: "the session exports the prefix"}}
	if got := state.Rejected; !slices.Equal(got, wantRejected) {
		t.Errorf("rejected prefixes = %v, want %v", got, wantRejected)
	}

	peer.withdraw(t, exported)
	peer.withdraw(t, other)
	eventually(
		t,
		"no accepted prefix after the peer withdrawals",
		func() bool {
			return len(session.State().Accepted) == 0
		},
	)
}

func TestSessionsWithSameASNsReportIndependentState(t *testing.T) {
	t.Parallel()

	loopback := netip.IPv6Loopback()
	firstLearned := netip.MustParsePrefix("2001:db8:100::/48")
	secondLearned := netip.MustParsePrefix("2001:db8:200::/48")
	exported := netip.MustParsePrefix("3fff:a::/48")
	hop := netip.MustParseAddr("2001:db8:ffff::2")
	importRules := []bgp.ImportRule{
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
	}
	exportRules := []bgp.ExportRule{{Prefix: exported, Mode: bgp.ExportAlways, NextHop: hop}}

	firstPeer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	secondPeer := startTestPeer(t, externalPeerASN, "192.0.2.3", loopback, loopback, sessionASN)
	firstConfig := baseSessionConfig("first", externalPeerASN, firstPeer)
	firstConfig.Import = importRules
	firstConfig.Export = exportRules
	secondConfig := baseSessionConfig("second", externalPeerASN, secondPeer)
	secondConfig.Import = importRules
	secondConfig.Export = exportRules
	first := startSession(t, firstConfig)
	second := startSession(t, secondConfig)
	waitEstablished(t, first)
	waitEstablished(t, second)

	firstPeer.announce(t, firstLearned, hop)
	secondPeer.announce(t, secondLearned, hop)
	eventually(
		t,
		"each session to accept its own peer's prefix",
		func() bool {
			return slices.Equal(first.State().Accepted, []netip.Prefix{firstLearned}) &&
				slices.Equal(second.State().Accepted, []netip.Prefix{secondLearned})
		},
	)

	if err := first.SetAdvertisement(true, nil); err != nil {
		t.Fatalf("first SetAdvertisement: %v", err)
	}

	waitReceived(t, firstPeer, exported)
	if got := secondPeer.receivedPrefixes(t); len(got) != 0 {
		t.Errorf("second peer received %v from a session that advertises no prefix", got)
	}

	if got := second.State().Advertised; len(got) != 0 {
		t.Errorf("second session advertised prefixes = %v, want none", got)
	}

	if got, want := first.State().Name, "first"; got != want {
		t.Errorf("first session name = %q, want %q", got, want)
	}

	firstPeer.server.Stop()
	eventually(
		t,
		"the first session to lose its peer",
		func() bool {
			return !first.State().Established
		},
	)
	secondState := second.State()
	if !secondState.Established {
		t.Error("second session lost its peer when the first session's peer stopped")
	}

	if got, want := secondState.Accepted, []netip.Prefix{secondLearned}; !slices.Equal(got, want) {
		t.Errorf("second session accepted prefixes = %v, want %v", got, want)
	}
}

func TestSessionOutlivesStartContext(t *testing.T) {
	t.Parallel()

	loopback := netip.IPv6Loopback()
	learned := netip.MustParsePrefix("2001:db8:100::/48")
	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	cfg := baseSessionConfig("start-context", externalPeerASN, peer)
	cfg.Import = []bgp.ImportRule{
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
	}
	session, err := bgp.NewSession(cfg, sessionLogger())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	startContext, cancelStart := context.WithCancel(t.Context())
	if err := session.Start(startContext); err != nil {
		t.Fatalf("start session: %v", err)
	}

	cancelStart()
	t.Cleanup(func() {
		if err := session.Stop(t.Context()); err != nil {
			t.Errorf("stop session: %v", err)
		}
	})

	waitEstablished(t, session)
	peer.announce(t, learned, netip.MustParseAddr("2001:db8:ffff::2"))
	eventually(
		t,
		"the session to accept a prefix after the Start context ended",
		func() bool {
			return slices.Equal(session.State().Accepted, []netip.Prefix{learned})
		},
	)
}

// The test verifies that Stop does not run a second delivery while the test
// blocks one delivery. The OnChange contract excludes listeners that block.
func TestSessionDeliversChangesOneAtATimeInOrder(t *testing.T) {
	t.Parallel()

	loopback := netip.IPv6Loopback()
	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	session, err := bgp.NewSession(
		baseSessionConfig("ordered", externalPeerASN, peer),
		sessionLogger(),
	)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	var active atomic.Int32
	var overlapped atomic.Bool
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	delivered := make(chan bgp.SessionState, 8)
	session.OnChange(func(state bgp.SessionState) {
		if active.Add(1) > 1 {
			overlapped.Store(true)
		}

		if state.Established {
			entered <- struct{}{}
			<-release
		}

		delivered <- state
		active.Add(-1)
	})
	if err := session.Start(t.Context()); err != nil {
		t.Fatalf("start session: %v", err)
	}

	select {
	case <-entered:
	case <-time.After(waitTimeout):
		t.Fatal("timed out waiting for the established change")
	}

	if err := session.Stop(t.Context()); err != nil {
		t.Fatalf("stop session: %v", err)
	}

	close(release)

	wantEstablished := []bool{true, false}
	for index, want := range wantEstablished {
		select {
		case state := <-delivered:
			if state.Established != want {
				t.Fatalf(
					"delivered state %d established = %t, want %t",
					index,
					state.Established,
					want,
				)
			}
		case <-time.After(waitTimeout):
			t.Fatalf("timed out waiting for delivered state %d", index)
		}
	}

	if overlapped.Load() {
		t.Error("two change deliveries ran at the same time")
	}
}

func TestOVSProviderChangesPeerAdvertisement(t *testing.T) {
	loopback := netip.IPv6Loopback()
	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	session := baseSessionConfig("upstream", externalPeerASN, peer)
	session.RouteMetric = 101
	prefix := netip.MustParsePrefix("2001:db8:ab::/48")
	session.Export = []bgp.ExportRule{
		{Prefix: prefix, Mode: bgp.ExportAlways, NextHop: netip.MustParseAddr("2001:db8:ffff::2")},
	}

	module, err := bgpsessions.New(bgpsessions.Config{
		OVSDataplane: true,
		StateFile:    filepath.Join(t.TempDir(), "sessions.json"),
		Sessions: []bgpsessions.Session{
			{WANRef: controller.WANRef{ID: "wan-a", Name: "wan-a", Iface: "lo"}, Config: session},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	store := wanstate.New()
	store.SetConnections([]interfaceintent.Connection{
		{ID: "wan-a", Name: "lo", IPv6: new(interfaceintent.IPv6)},
	})

	log := sessionLogger()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		module.Wait()
	})

	if err := module.Init(ctx, &controller.Env{Log: log, LiveState: store}); err != nil {
		t.Fatal(err)
	}

	if err := module.Reconcile(ctx, log); err != nil {
		t.Fatal(err)
	}

	for _, ready := range []string{"ready", "not-ready", "ready"} {
		store.SetReadiness("wan-a", "ipv6", ready)
		module.OnFamilyReadiness(ctx, log)
		if ready == "ready" {
			waitReceived(t, peer, prefix)
		} else {
			waitReceived(t, peer)
		}
	}
}

const sessionRestartSeconds uint32 = 60

func startGracefulTestPeer(t *testing.T, address netip.Addr) *testPeer {
	t.Helper()

	return startTestPeerWithOptions(
		t,
		testPeerOptions{
			asn:          externalPeerASN,
			routerID:     "192.0.2.2",
			listen:       address,
			neighbor:     address,
			neighborASN:  sessionASN,
			neighborPort: 0,
			families:     []apipb.Family_Afi{apipb.Family_AFI_IP6},
			restartTime:  sessionRestartSeconds,
		},
	)
}

// peerPath reports whether the Adj-RIB-In of the peer lists a path for prefix
// and whether the peer marked that path stale after the session stopped.
func peerPath(t *testing.T, peer *testPeer, prefix netip.Prefix) (present, stale bool) {
	t.Helper()
	path, found := peer.received(t)[prefix]
	if !found {
		return false, false
	}

	return true, path.Stale
}

// advertiseThenStopRetaining advertises the exported prefix on an established
// session, calls StopRetaining, and waits until the peer marks the path stale.
func advertiseThenStopRetaining(
	t *testing.T,
	session *bgp.Session,
	peer *testPeer,
	exported netip.Prefix,
) {
	t.Helper()
	waitEstablished(t, session)
	if err := session.SetAdvertisement(true, nil); err != nil {
		t.Fatalf("SetAdvertisement: %v", err)
	}

	waitReceived(t, peer, exported)
	if err := session.StopRetaining(t.Context()); err != nil {
		t.Fatalf("StopRetaining: %v", err)
	}

	eventually(
		t,
		"the peer to mark the exported path stale",
		func() bool {
			present, stale := peerPath(t, peer, exported)

			return present && stale
		},
	)
}

func restartRetainingRoutes(t *testing.T, cfg bgp.SessionConfig) *bgp.Session {
	t.Helper()
	session, err := bgp.NewSession(cfg, sessionLogger())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	if err := session.KeepRoutes(
		t.Context(),
		time.Now().Add(time.Duration(sessionRestartSeconds)*time.Second),
	); err != nil {
		t.Fatalf("KeepRoutes: %v", err)
	}

	if err := session.Start(t.Context()); err != nil {
		t.Fatalf("start session: %v", err)
	}

	t.Cleanup(func() {
		if err := session.Stop(t.Context()); err != nil {
			t.Errorf("stop session: %v", err)
		}
	})

	return session
}

func gracefulExportConfig(name string, peer *testPeer, exported netip.Prefix) bgp.SessionConfig {
	cfg := baseSessionConfig(name, externalPeerASN, peer)
	cfg.GracefulRestartSeconds = sessionRestartSeconds
	cfg.Export = []bgp.ExportRule{
		{
			Prefix:  exported,
			Mode:    bgp.ExportAlways,
			NextHop: netip.MustParseAddr("2001:db8:ffff::2"),
		},
	}

	return cfg
}

func TestSessionRestartRefreshesTheAdvertisedPrefixAtThePeer(t *testing.T) {
	t.Parallel()

	exported := netip.MustParsePrefix("3fff:a::/48")
	peer := startGracefulTestPeer(t, netip.IPv6Loopback())
	cfg := gracefulExportConfig("restart", peer, exported)
	advertiseThenStopRetaining(t, startSession(t, cfg), peer, exported)

	restarted := restartRetainingRoutes(t, cfg)
	if present, stale := peerPath(t, peer, exported); restarted.State().Established || !present ||
		!stale {
		t.Fatalf(
			"restarted session established=%t, peer path present=%t stale=%t, want no connection before Connect",
			restarted.State().Established,
			present,
			stale,
		)
	}

	if err := restarted.SetAdvertisement(true, nil); err != nil {
		t.Fatalf("SetAdvertisement: %v", err)
	}

	if err := restarted.Connect(t.Context()); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	waitEstablished(t, restarted)
	eventually(
		t,
		"the peer to replace the stale path with the advertised path",
		func() bool {
			present, stale := peerPath(t, peer, exported)

			return present && !stale
		},
	)
}

func TestSessionReportsGracefulRestartOnlyForAPeerThatAdvertisesIt(t *testing.T) {
	for _, peerRestart := range []uint32{0, sessionRestartSeconds} {
		peer := startTestPeerWithOptions(
			t,
			testPeerOptions{
				asn:          externalPeerASN,
				routerID:     "192.0.2.2",
				listen:       netip.IPv6Loopback(),
				neighbor:     netip.IPv6Loopback(),
				neighborASN:  sessionASN,
				neighborPort: 0,
				families:     []apipb.Family_Afi{apipb.Family_AFI_IP6},
				restartTime:  peerRestart,
			},
		)
		cfg := baseSessionConfig("negotiated", externalPeerASN, peer)
		cfg.GracefulRestartSeconds = sessionRestartSeconds
		session := startSession(t, cfg)
		waitEstablished(t, session)
		if got, want := session.GracefulRestartNegotiated(), peerRestart > 0; got != want {
			t.Errorf(
				"peer restart time %d: GracefulRestartNegotiated = %t, want %t",
				peerRestart,
				got,
				want,
			)
		}
	}
}

func TestSessionRestartExpiresTheAdvertisedPrefixWithoutReconnect(t *testing.T) {
	const restartSeconds = 3
	exported := netip.MustParsePrefix("3fff:a::/48")
	peer := startGracefulTestPeer(t, netip.IPv6Loopback())
	cfg := gracefulExportConfig("expires", peer, exported)
	cfg.GracefulRestartSeconds = restartSeconds
	advertiseThenStopRetaining(t, startSession(t, cfg), peer, exported)
	waitReceived(t, peer)
}

func TestSessionRestartWithdrawsAPrefixThatTheNextProcessDoesNotAdvertise(t *testing.T) {
	t.Parallel()

	exported := netip.MustParsePrefix("3fff:a::/48")
	peer := startGracefulTestPeer(t, netip.IPv6Loopback())
	cfg := gracefulExportConfig("withdrawn", peer, exported)
	advertiseThenStopRetaining(t, startSession(t, cfg), peer, exported)

	// The next process exports no prefix. The test wait ends before the peer
	// restart time expires. The stale path remains until the restarted session
	// sends its End-of-RIB marker.
	withoutExport := cfg
	withoutExport.Export = nil
	restarted := restartRetainingRoutes(t, withoutExport)
	if err := restarted.SetAdvertisement(true, nil); err != nil {
		t.Fatalf("SetAdvertisement: %v", err)
	}

	if err := restarted.Connect(t.Context()); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	waitEstablished(t, restarted)
	waitReceived(t, peer)
}
