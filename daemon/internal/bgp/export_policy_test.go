package bgp_test

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"

	"goodkind.io/mwan/daemon/internal/bgp"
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
)

type testPeer struct {
	server   *server.BgpServer
	port     uint16
	neighbor netip.Addr
}

func sessionLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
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
	// A nonzero restartTime enables graceful restart on the test peer.
	restartTime uint32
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

func startTestPeerWithOptions(t *testing.T, options testPeerOptions) *testPeer {
	t.Helper()
	// The test retries each failed start on a new port because another process
	// can bind the reserved port before GoBGP binds that port.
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

// GoBGP sends no update for a path that differs from the announced path only
// in the next hop. A different MED makes GoBGP send the new next hop.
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

func waitReceived(t *testing.T, peer *testPeer, want ...netip.Prefix) {
	t.Helper()
	var got []netip.Prefix
	eventually(
		t,
		"the test peer to receive the wanted prefixes",
		func() bool {
			got = peer.receivedPrefixes(t)

			return slices.Equal(got, want)
		},
	)
}

func baseSessionConfig(name string, remoteASN uint32, peer *testPeer) bgp.SessionConfig {
	return bgp.SessionConfig{
		Name:             name,
		RouterID:         netip.MustParseAddr(sessionRouterID),
		Families:         []bgp.Family{bgp.FamilyIPv6Unicast},
		LocalASN:         sessionASN,
		RemoteASN:        remoteASN,
		PeerAddress:      peer.neighbor,
		PeerPort:         peer.port,
		KeepaliveSeconds: keepaliveSeconds,
		HoldSeconds:      holdSeconds,
	}
}

func startSession(t *testing.T, cfg bgp.SessionConfig) *bgp.Session {
	t.Helper()
	session, err := bgp.NewSession(cfg, sessionLogger())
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

func TestNewSessionRejectsInvalidConfiguration(t *testing.T) {
	valid := bgp.SessionConfig{
		Name:             "invalid",
		RouterID:         netip.MustParseAddr(sessionRouterID),
		Families:         []bgp.Family{bgp.FamilyIPv6Unicast},
		LocalASN:         sessionASN,
		RemoteASN:        externalPeerASN,
		PeerAddress:      netip.MustParseAddr("2001:db8:ffff::2"),
		PeerPort:         179,
		KeepaliveSeconds: keepaliveSeconds,
		HoldSeconds:      holdSeconds,
	}
	hop := netip.MustParseAddr("2001:db8:ffff::1")
	exportPrefix := netip.MustParsePrefix("2001:db8:a::/48")

	cases := []struct {
		name    string
		mutate  func(*bgp.SessionConfig)
		wantErr string
	}{
		{"missing name", func(c *bgp.SessionConfig) { c.Name = "" }, "name is required"},
		{"zero local ASN", func(c *bgp.SessionConfig) { c.LocalASN = 0 }, "local ASN is required"},
		{
			"zero remote ASN",
			func(c *bgp.SessionConfig) { c.RemoteASN = 0 },
			"remote ASN is required",
		},
		{
			"invalid peer address",
			func(c *bgp.SessionConfig) { c.PeerAddress = netip.Addr{} },
			"peer address",
		},
		{"zero peer port", func(c *bgp.SessionConfig) { c.PeerPort = 0 }, "peer port is required"},
		{
			"no address family",
			func(c *bgp.SessionConfig) { c.Families = nil },
			"at least one address family is required",
		},
		{
			"IPv4 import prefix",
			func(c *bgp.SessionConfig) {
				c.Import = []bgp.ImportRule{
					{Prefix: netip.MustParsePrefix("192.0.2.0/24"), MinLength: 24, MaxLength: 24},
				}
			},
			"is not an IPv6 prefix",
		},
		{
			"import minimum below the prefix length",
			func(c *bgp.SessionConfig) {
				c.Import = []bgp.ImportRule{
					{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 24, MaxLength: 48},
				}
			},
			"inconsistent length bounds",
		},
		{
			"import maximum below the minimum",
			func(c *bgp.SessionConfig) {
				c.Import = []bgp.ImportRule{
					{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 48, MaxLength: 40},
				}
			},
			"inconsistent length bounds",
		},
		{
			"IPv4 export prefix",
			func(c *bgp.SessionConfig) {
				c.Export = []bgp.ExportRule{
					{
						Prefix:  netip.MustParsePrefix("192.0.2.0/24"),
						Mode:    bgp.ExportAlways,
						NextHop: hop,
					},
				}
			},
			"is not an IPv6 prefix",
		},
		{
			"duplicate export prefix",
			func(c *bgp.SessionConfig) {
				c.Export = []bgp.ExportRule{
					{Prefix: exportPrefix, Mode: bgp.ExportAlways, NextHop: hop},
					{Prefix: exportPrefix, Mode: bgp.ExportBackup, NextHop: hop},
				}
			},
			"configured more than once",
		},
		{
			"unspecified router ID",
			func(c *bgp.SessionConfig) {
				c.RouterID = netip.IPv4Unspecified()
			},
			"is not a usable IPv4 address",
		},
		{
			"hold timer below three seconds",
			func(c *bgp.SessionConfig) {
				c.KeepaliveSeconds = 1
				c.HoldSeconds = 2
			},
			"hold timer 2 is outside the range",
		},
		{
			"hold timer above 16 bits",
			func(c *bgp.SessionConfig) {
				c.HoldSeconds = 65536
			},
			"hold timer 65536 is outside the range",
		},
		{
			"zero route metric with kernel tables",
			func(c *bgp.SessionConfig) {
				c.Interface = "bgpext0"
				c.Tables = []int{100}
			},
			"route metric 0 collides",
		},
		{
			"kernel default route metric with kernel tables",
			func(c *bgp.SessionConfig) {
				c.Interface = "bgpext0"
				c.Tables = []int{100}
				c.RouteMetric = 1024
			},
			"route metric 1024 collides",
		},
		{
			"prepend on an iBGP session",
			func(c *bgp.SessionConfig) {
				c.RemoteASN = c.LocalASN
				c.Export = []bgp.ExportRule{
					{Prefix: exportPrefix, Mode: bgp.ExportAlways, PrependCount: 1, NextHop: hop},
				}
			},
			"prepends the local ASN on an iBGP session",
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				cfg := valid
				testCase.mutate(&cfg)
				session, err := bgp.NewSession(cfg, sessionLogger())
				if err == nil {
					t.Fatalf(
						"NewSession returned session %v, want an error containing %q",
						session,
						testCase.wantErr,
					)
				}

				if !strings.Contains(err.Error(), testCase.wantErr) {
					t.Errorf(
						"NewSession error = %q, want an error containing %q",
						err,
						testCase.wantErr,
					)
				}
			},
		)
	}
}

func TestSessionWithdrawsExportsAtPeerLoss(t *testing.T) {
	t.Parallel()

	loopback := netip.IPv6Loopback()
	exported := netip.MustParsePrefix("2001:db8:a::/48")
	learned := netip.MustParsePrefix("2001:db8:f::/48")
	hop := netip.MustParseAddr("2001:db8:ffff::1")
	peer := startTestPeer(t, externalPeerASN, "192.0.2.2", loopback, loopback, sessionASN)
	cfg := baseSessionConfig("peer-loss", externalPeerASN, peer)
	cfg.Export = []bgp.ExportRule{{Prefix: exported, Mode: bgp.ExportAlways, NextHop: hop}}
	cfg.Import = []bgp.ImportRule{{Prefix: learned, MinLength: 48, MaxLength: 48}}
	session := startSession(t, cfg)
	waitEstablished(t, session)
	if err := session.SetAdvertisement(true, nil); err != nil {
		t.Fatalf("SetAdvertisement: %v", err)
	}

	waitReceived(t, peer, exported)

	neighbor := peer.neighbor.String()
	if err := peer.server.DeletePeer(
		t.Context(),
		&apipb.DeletePeerRequest{Address: neighbor},
	); err != nil {
		t.Fatalf("delete the session as a test peer neighbor: %v", err)
	}

	eventually(
		t,
		"the session to report the peer loss",
		func() bool {
			return !session.State().Established
		},
	)
	if advertised := session.State().Advertised; len(advertised) != 0 {
		t.Fatalf("advertised prefixes after the peer loss = %v, want none", advertised)
	}

	returned := &apipb.Peer{
		Conf:      &apipb.PeerConf{NeighborAddress: neighbor, PeerAsn: sessionASN},
		Transport: &apipb.Transport{PassiveMode: true},
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{
				KeepaliveInterval: uint64(keepaliveSeconds),
				HoldTime:          uint64(holdSeconds),
			},
		},
		AfiSafis: []*apipb.AfiSafi{
			{
				Config: &apipb.AfiSafiConfig{
					Family: &apipb.Family{
						Afi:  apipb.Family_AFI_IP6,
						Safi: apipb.Family_SAFI_UNICAST,
					},
					Enabled: true,
				},
			},
		},
	}
	if err := peer.server.AddPeer(t.Context(), &apipb.AddPeerRequest{Peer: returned}); err != nil {
		t.Fatalf("add the session as a test peer neighbor: %v", err)
	}

	waitEstablished(t, session)
	peer.announce(t, learned, hop)
	eventually(
		t,
		"the session to accept the peer's prefix",
		func() bool {
			return slices.Equal(session.State().Accepted, []netip.Prefix{learned})
		},
	)
	if received := peer.receivedPrefixes(t); len(received) != 0 {
		t.Fatalf("prefixes received before the next SetAdvertisement = %v, want none", received)
	}

	if err := session.SetAdvertisement(true, nil); err != nil {
		t.Fatalf("SetAdvertisement after the peer return: %v", err)
	}

	waitReceived(t, peer, exported)
}

func asPathLength(path *apiutil.Path) int {
	length := 0

	for _, attribute := range path.Attrs {
		asPath, ok := attribute.(*bgppkt.PathAttributeAsPath)
		if !ok {
			continue
		}

		for _, segment := range asPath.Value {
			length += segment.ASLen()
		}
	}

	return length
}

func multiExitDisc(path *apiutil.Path) (uint32, bool) {
	for _, attribute := range path.Attrs {
		if med, ok := attribute.(*bgppkt.PathAttributeMultiExitDisc); ok {
			return med.Value, true
		}
	}

	return 0, false
}

func localPreference(path *apiutil.Path) (uint32, bool) {
	for _, attribute := range path.Attrs {
		if localPref, ok := attribute.(*bgppkt.PathAttributeLocalPref); ok {
			return localPref.Value, true
		}
	}

	return 0, false
}

func communities(path *apiutil.Path) []uint32 {
	for _, attribute := range path.Attrs {
		if value, ok := attribute.(*bgppkt.PathAttributeCommunities); ok {
			return value.Value
		}
	}

	return nil
}

func largeCommunities(path *apiutil.Path) []bgppkt.LargeCommunity {
	values := make([]bgppkt.LargeCommunity, 0)

	for _, attribute := range path.Attrs {
		large, ok := attribute.(*bgppkt.PathAttributeLargeCommunities)
		if !ok {
			continue
		}

		for _, value := range large.Values {
			values = append(values, *value)
		}
	}

	return values
}

func nextHop(path *apiutil.Path) netip.Addr {
	for _, attribute := range path.Attrs {
		if mpReach, ok := attribute.(*bgppkt.PathAttributeMpReachNLRI); ok {
			return mpReach.Nexthop
		}
	}

	return netip.Addr{}
}

func TestSessionAdvertisesExportPrefixes(t *testing.T) {
	t.Parallel()

	loopback := netip.IPv6Loopback()
	alwaysPrefix := netip.MustParsePrefix("2001:db8:a::/48")
	backupPrefix := netip.MustParsePrefix("2001:db8:b::/48")
	inactiveBackupPrefix := netip.MustParsePrefix("2001:db8:c::/48")
	exportNextHop := netip.MustParseAddr("2001:db8:ffff::1")
	med := uint32(50)
	localPref := uint32(250)

	cases := []struct {
		name             string
		peerASN          uint32
		peerRouterID     string
		prependCount     uint8
		wantASPathLength int
		wantLocalPref    bool
	}{
		{
			name:             "ebgp",
			peerASN:          externalPeerASN,
			peerRouterID:     "192.0.2.2",
			prependCount:     2,
			wantASPathLength: 3,
			wantLocalPref:    false,
		},
		{
			name:             "ibgp",
			peerASN:          sessionASN,
			peerRouterID:     "192.0.2.3",
			prependCount:     0,
			wantASPathLength: 0,
			wantLocalPref:    true,
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				peer := startTestPeer(
					t,
					testCase.peerASN,
					testCase.peerRouterID,
					loopback,
					loopback,
					sessionASN,
				)
				cfg := baseSessionConfig("export-"+testCase.name, testCase.peerASN, peer)
				cfg.Export = []bgp.ExportRule{
					{
						Prefix:          alwaysPrefix,
						Mode:            bgp.ExportAlways,
						LocalPreference: &localPref,
						MED:             &med,
						PrependCount:    testCase.prependCount,
						Communities:     []bgp.Community{{ASN: 64512, Value: 100}},
						LargeCommunities: []bgp.LargeCommunity{
							{GlobalAdmin: 64512, LocalData1: 1, LocalData2: 2},
						},
						NextHop: exportNextHop,
					},
					{Prefix: backupPrefix, Mode: bgp.ExportBackup, NextHop: exportNextHop},
					{Prefix: inactiveBackupPrefix, Mode: bgp.ExportBackup, NextHop: exportNextHop},
				}
				session := startSession(t, cfg)
				waitEstablished(t, session)
				if got := peer.receivedPrefixes(t); len(got) != 0 {
					t.Fatalf(
						"prefixes received before the first SetAdvertisement = %v, want none",
						got,
					)
				}

				if err := session.SetAdvertisement(true, nil); err != nil {
					t.Fatalf("SetAdvertisement(true, nil): %v", err)
				}

				waitReceived(t, peer, alwaysPrefix)
				path := peer.received(t)[alwaysPrefix]
				if got, ok := multiExitDisc(path); !ok || got != med {
					t.Errorf("MED = %d (present %t), want %d", got, ok, med)
				}

				if got, want := communities(
					path,
				), []uint32{64512<<16 | 100}; !slices.Equal(got, want) {
					t.Errorf("communities = %v, want %v", got, want)
				}

				wantLarge := []bgppkt.LargeCommunity{{ASN: 64512, LocalData1: 1, LocalData2: 2}}
				if got := largeCommunities(path); !slices.Equal(got, wantLarge) {
					t.Errorf("large communities = %v, want %v", got, wantLarge)
				}

				if got := asPathLength(path); got != testCase.wantASPathLength {
					t.Errorf("AS_PATH length = %d, want %d", got, testCase.wantASPathLength)
				}

				gotLocalPref, hasLocalPref := localPreference(path)
				if hasLocalPref != testCase.wantLocalPref {
					t.Errorf(
						"LOCAL_PREF present = %t, want %t",
						hasLocalPref,
						testCase.wantLocalPref,
					)
				}

				if testCase.wantLocalPref && gotLocalPref != localPref {
					t.Errorf("LOCAL_PREF = %d, want %d", gotLocalPref, localPref)
				}

				if got := nextHop(path); got != exportNextHop {
					t.Errorf("next hop = %s, want %s", got, exportNextHop)
				}

				active := map[netip.Prefix]bool{backupPrefix: true, inactiveBackupPrefix: false}
				if err := session.SetAdvertisement(true, active); err != nil {
					t.Fatalf("SetAdvertisement(true, %v): %v", active, err)
				}

				waitReceived(t, peer, alwaysPrefix, backupPrefix)
				wantAdvertised := []netip.Prefix{alwaysPrefix, backupPrefix}
				if got := session.State().Advertised; !slices.Equal(got, wantAdvertised) {
					t.Errorf("advertised prefixes = %v, want %v", got, wantAdvertised)
				}

				if err := session.SetAdvertisement(false, active); err != nil {
					t.Fatalf("SetAdvertisement(false, %v): %v", active, err)
				}

				waitReceived(t, peer)
				if got := session.State().Advertised; len(got) != 0 {
					t.Errorf("advertised prefixes after withdrawal = %v, want none", got)
				}
			},
		)
	}
}
