//go:build netns

package bgp_test

import (
	"io"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"

	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/daemon/internal/backends/gobgp"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

const (
	sessionASN        uint32 = 64512
	externalPeerASN   uint32 = 64513
	sessionRouterID          = "192.0.2.1"
	keepaliveSeconds  uint32 = 3
	holdSeconds       uint32 = 9
	waitTimeout              = 30 * time.Second
	pollInterval             = 50 * time.Millisecond
	peerStartAttempts        = 5
	sessionRestartSeconds    = uint32(60)
)

type testPeer struct {
	server   *server.BgpServer
	port     uint16
	neighbor netip.Addr
}

func sessionLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestSpeaker(cfg bgp.Config, log *slog.Logger) *bgp.Speaker {
	return bgp.NewSpeaker(
		cfg,
		log,
		bgp.SpeakerDependencies{
			Speaker: gobgp.NewSpeaker(log),
			Alerts:  nil,
			Clock:   bgp.SystemClock{},
		},
	)
}

func newTestFIB(cfg bgp.FIBConfig, log *slog.Logger) *bgp.FIB {
	adapter := nlbackend.NewBGPFIBAdapter()

	return bgp.NewFIB(cfg, log, adapter, adapter)
}

func newTestSession(t *testing.T, cfg bgpsession.Config) *bgp.Session {
	t.Helper()
	fib := nlbackend.NewBGPFIBAdapter()
	session, err := bgp.NewSession(
		cfg,
		sessionLogger(),
		bgp.SessionDependencies{
			Speaker:     gobgp.NewSpeaker(sessionLogger()),
			FIBWriter:   fib,
			RouteLookup: fib,
			Clock:       bgp.SystemClock{},
		},
	)
	if err != nil {
		t.Fatalf("create session %q: %v", cfg.Name, err)
	}

	return session
}

func speakerEstablished(ctx context.Context, speaker *bgp.Speaker) bool {
	status, err := speaker.Status(ctx)
	if err != nil || len(status.Peers) == 0 {
		return false
	}

	for _, peer := range status.Peers {
		if !peer.Established {
			return false
		}
	}

	return true
}

func unusedPort(t *testing.T, address netip.Addr) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(address.String(), "0"))
	if err != nil {
		t.Fatalf("reserve a TCP port on %s: %v", address, err)
	}

	port := netip.MustParseAddrPort(listener.Addr().String()).Port()
	if err := listener.Close(); err != nil {
		t.Fatalf("release the reserved TCP port: %v", err)
	}

	return port
}

type testPeerOptions struct {
	asn          uint32
	routerID     string
	listen       netip.Addr
	neighbor     netip.Addr
	neighborASN  uint32
	neighborPort uint16
	families     []apipb.Family_Afi
	restartTime  uint32
}

func startTestPeer(
	t *testing.T,
	asn uint32,
	routerID string,
	listen netip.Addr,
	neighbor netip.Addr,
	neighborASN uint32,
) *testPeer {
	t.Helper()

	return startTestPeerWithOptions(
		t,
		testPeerOptions{
			asn:          asn,
			routerID:     routerID,
			listen:       listen,
			neighbor:     neighbor,
			neighborASN:  neighborASN,
			neighborPort: 0,
			families:     []apipb.Family_Afi{apipb.Family_AFI_IP6},
			restartTime:  0,
		},
	)
}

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

func startTestPeerWithOptions(t *testing.T, options testPeerOptions) *testPeer {
	t.Helper()
	var bgpServer *server.BgpServer
	var port uint16
	var startErr error

	for range peerStartAttempts {
		port = unusedPort(t, options.listen)
		bgpServer = server.NewBgpServer()
		go bgpServer.Serve()
		global := &apipb.Global{
			Asn:             options.asn,
			RouterId:        options.routerID,
			ListenPort:      int32(port),
			ListenAddresses: []string{options.listen.String()},
		}
		startErr = bgpServer.StartBgp(t.Context(), &apipb.StartBgpRequest{Global: global})
		if startErr == nil {
			break
		}

		bgpServer.Stop()
	}

	if startErr != nil {
		t.Fatalf("start test peer after %d attempts: %v", peerStartAttempts, startErr)
	}

	t.Cleanup(bgpServer.Stop)
	transport := &apipb.Transport{PassiveMode: true}
	if options.neighborPort != 0 {
		transport = &apipb.Transport{
			LocalAddress: options.listen.String(),
			RemotePort:   uint32(options.neighborPort),
		}
	}

	afiSafis := make([]*apipb.AfiSafi, 0, len(options.families))
	for _, family := range options.families {
		afiSafi := &apipb.AfiSafi{
			Config: &apipb.AfiSafiConfig{
				Family:  &apipb.Family{Afi: family, Safi: apipb.Family_SAFI_UNICAST},
				Enabled: true,
			},
		}
		if options.restartTime > 0 {
			afiSafi.MpGracefulRestart = &apipb.MpGracefulRestart{
				Config: &apipb.MpGracefulRestartConfig{Enabled: true},
			}
		}

		afiSafis = append(afiSafis, afiSafi)
	}

	var gracefulRestart *apipb.GracefulRestart
	if options.restartTime > 0 {
		gracefulRestart = &apipb.GracefulRestart{Enabled: true, RestartTime: options.restartTime}
	}

	peer := &apipb.Peer{
		GracefulRestart: gracefulRestart,
		Conf: &apipb.PeerConf{
			NeighborAddress: options.neighbor.String(),
			PeerAsn:         options.neighborASN,
		},
		Transport: transport,
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{
				KeepaliveInterval: uint64(keepaliveSeconds),
				HoldTime:          uint64(holdSeconds),
			},
		},
		AfiSafis: afiSafis,
	}
	if err := bgpServer.AddPeer(t.Context(), &apipb.AddPeerRequest{Peer: peer}); err != nil {
		t.Fatalf("add the session as a test peer neighbor: %v", err)
	}

	return &testPeer{server: bgpServer, port: port, neighbor: options.neighbor}
}

func prefixRouteFamily(prefix netip.Prefix) bgppkt.Family {
	if prefix.Addr().Is4() {
		return bgppkt.RF_IPv4_UC
	}

	return bgppkt.RF_IPv6_UC
}

func nextHopAttribute(
	t *testing.T,
	nlri bgppkt.NLRI,
	prefix netip.Prefix,
	nextHop netip.Addr,
) bgppkt.PathAttributeInterface {
	t.Helper()
	if prefix.Addr().Is4() {
		attribute, err := bgppkt.NewPathAttributeNextHop(nextHop)
		if err != nil {
			t.Fatalf("build IPv4 NEXT_HOP path attribute: %s: %v", prefix, err)
		}

		return attribute
	}

	mpReach, err := bgppkt.NewPathAttributeMpReachNLRI(
		bgppkt.RF_IPv6_UC,
		[]bgppkt.PathNLRI{{NLRI: nlri}},
		nextHop,
	)
	if err != nil {
		t.Fatalf("build MP_REACH_NLRI for %s: %v", prefix, err)
	}

	return mpReach
}

func (p *testPeer) announce(t *testing.T, prefix netip.Prefix, nextHop netip.Addr) {
	t.Helper()
	p.announceWithMED(t, prefix, nextHop, 0)
}

func (p *testPeer) announceWithMED(
	t *testing.T,
	prefix netip.Prefix,
	nextHop netip.Addr,
	med uint32,
) {
	t.Helper()
	nlri, err := bgppkt.NewIPAddrPrefix(prefix)
	if err != nil {
		t.Fatalf("build NLRI for %s: %v", prefix, err)
	}

	path := &apiutil.Path{
		Family: prefixRouteFamily(prefix),
		Nlri:   nlri,
		Attrs: []bgppkt.PathAttributeInterface{
			bgppkt.NewPathAttributeOrigin(bgppkt.BGP_ORIGIN_ATTR_TYPE_IGP),
			nextHopAttribute(t, nlri, prefix, nextHop),
			bgppkt.NewPathAttributeMultiExitDisc(med),
		},
	}
	if _, err := p.server.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{path},
	}); err != nil {
		t.Fatalf("test peer announce %s: %v", prefix, err)
	}
}

func (p *testPeer) withdraw(t *testing.T, prefix netip.Prefix) {
	t.Helper()
	nlri, err := bgppkt.NewIPAddrPrefix(prefix)
	if err != nil {
		t.Fatalf("build NLRI for %s: %v", prefix, err)
	}

	path := &apiutil.Path{Family: prefixRouteFamily(prefix), Nlri: nlri, Withdrawal: true}
	request := apiutil.DeletePathRequest{Paths: []*apiutil.Path{path}}
	if err := p.server.DeletePath(request); err != nil {
		t.Fatalf("test peer withdraw %s: %v", prefix, err)
	}
}

func (p *testPeer) received(t *testing.T) map[netip.Prefix]*apiutil.Path {
	t.Helper()
	request := apiutil.ListPathRequest{
		TableType: apipb.TableType_TABLE_TYPE_ADJ_IN,
		Name:      p.neighbor.String(),
		Family:    bgppkt.RF_IPv6_UC,
	}
	learned := make(map[netip.Prefix]*apiutil.Path)
	err := p.server.ListPath(
		request,
		func(nlri bgppkt.NLRI, paths []*apiutil.Path) {
			for _, path := range paths {
				learned[netip.MustParsePrefix(nlri.String())] = path
			}
		},
	)
	if err != nil {
		t.Fatalf("list the test peer's received paths: %v", err)
	}

	return learned
}

func (p *testPeer) receivedPrefixes(t *testing.T) []netip.Prefix {
	t.Helper()
	prefixes := make([]netip.Prefix, 0)

	for prefix := range p.received(t) {
		prefixes = append(prefixes, prefix)
	}

	slices.SortFunc(prefixes, netip.Prefix.Compare)

	return prefixes
}

func eventually(t *testing.T, description string, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}

		time.Sleep(pollInterval)
	}

	t.Fatalf("timed out waiting for %s", description)
}

func baseSessionConfig(name string, remoteASN uint32, peer *testPeer) bgpsession.Config {
	return bgpsession.Config{
		Name:             name,
		RouterID:         netip.MustParseAddr(sessionRouterID),
		Families:         []bgpsession.Family{bgpsession.FamilyIPv6Unicast},
		LocalASN:         sessionASN,
		RemoteASN:        remoteASN,
		PeerAddress:      peer.neighbor,
		PeerPort:         peer.port,
		KeepaliveSeconds: keepaliveSeconds,
		HoldSeconds:      holdSeconds,
	}
}

func startSession(t *testing.T, cfg bgpsession.Config) *bgp.Session {
	t.Helper()
	fib := nlbackend.NewBGPFIBAdapter()
	session, err := bgp.NewSession(
		cfg,
		sessionLogger(),
		bgp.SessionDependencies{
			Speaker:     gobgp.NewSpeaker(sessionLogger()),
			FIBWriter:   fib,
			RouteLookup: fib,
			Clock:       bgp.SystemClock{},
		},
	)
	if err != nil {
		t.Fatalf("create session %q: %v", cfg.Name, err)
	}

	if err := session.Start(t.Context()); err != nil {
		t.Fatalf("start session %q: %v", cfg.Name, err)
	}

	t.Cleanup(func() {
		if err := session.Stop(t.Context()); err != nil {
			t.Errorf("stop session %q: %v", cfg.Name, err)
		}
	})

	return session
}

func restartRetainingRoutes(t *testing.T, cfg bgpsession.Config) *bgp.Session {
	t.Helper()
	fib := nlbackend.NewBGPFIBAdapter()
	session, err := bgp.NewSession(
		cfg,
		sessionLogger(),
		bgp.SessionDependencies{
			Speaker:     gobgp.NewSpeaker(sessionLogger()),
			FIBWriter:   fib,
			RouteLookup: fib,
			Clock:       bgp.SystemClock{},
		},
	)
	if err != nil {
		t.Fatalf("create session %q: %v", cfg.Name, err)
	}

	if err := session.KeepRoutes(
		t.Context(),
		time.Now().Add(time.Duration(sessionRestartSeconds)*time.Second),
	); err != nil {
		t.Fatalf("KeepRoutes: %v", err)
	}

	if err := session.Start(t.Context()); err != nil {
		t.Fatalf("start session %q: %v", cfg.Name, err)
	}

	t.Cleanup(func() {
		if err := session.Stop(t.Context()); err != nil {
			t.Errorf("stop session %q: %v", cfg.Name, err)
		}
	})

	return session
}

func waitEstablished(t *testing.T, session *bgp.Session) {
	t.Helper()
	eventually(
		t,
		"the session to establish",
		func() bool {
			return session.State().Established
		},
	)
}
