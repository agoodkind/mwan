//go:build netns

package bgpsessions_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/bgp"
	"goodkind.io/mwan/core/bgp/ebgp"
	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
	gobgpbackend "goodkind.io/mwan/daemon/internal/backends/gobgp"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

const (
	sweepPeerDevice   = "sweeppeer0"
	sweepLocalAddress = "2001:db8:1::2"
	sweepLocalASN     = 64512
	sweepPeerASN      = 64513
	sweepRestartTime  = 8
	sweepWait         = 30 * time.Second
)

// startModule runs Init and one Reconcile. The returned function cancels the
// module context and waits for the shutdown path.
func startModule(t *testing.T, cfg ebgp.Config) func() {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	module, err := ebgp.New(cfg, ebgp.Dependencies{
		NewSession: func(sessionCfg bgpsession.Config, sessionLog *slog.Logger) (*bgp.Session, error) {
			fib := nlbackend.NewBGPFIBAdapter()

			return bgp.NewSession(
				sessionCfg,
				sessionLog,
				bgp.SessionDependencies{
					Speaker:     gobgpbackend.NewSpeaker(sessionLog),
					FIBWriter:   fib,
					RouteLookup: fib,
					Clock:       bgp.SystemClock{},
				},
			)
		},
		Transport: nlbackend.NewBGPTransportAdapter(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	if err := module.Init(ctx, &controller.Env{Log: log, LiveState: wanstate.New()}); err != nil {
		cancel()
		t.Fatalf("Init: %v", err)
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			module.Wait()
		})
	}
	t.Cleanup(stop)
	if err := module.Reconcile(ctx, log); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return stop
}

func sweepRestartSession() ebgp.Session {
	return ebgp.Session{
		WANRef: controller.WANRef{ID: "transit", Name: "transit", Iface: sweepDevice},
		Config: bgpsession.Config{
			Name:                   "upstream",
			RouterID:               netip.MustParseAddr("192.0.2.1"),
			Families:               []bgpsession.Family{bgpsession.FamilyIPv6Unicast},
			LocalASN:               sweepLocalASN,
			RemoteASN:              sweepPeerASN,
			PeerAddress:            netip.MustParseAddr(sweepGateway),
			PeerPort:               179,
			KeepaliveSeconds:       1,
			HoldSeconds:            3,
			GracefulRestartSeconds: sweepRestartTime,
			RouteMetric:            sweepMetric,
		},
	}
}

func TestSweepRelearnsARouteLeftByACrashedSession(t *testing.T) {
	if !runSweepIsolated(t) {
		return
	}
	link, peer := startSweepPeer(t)
	session := sweepRestartSession()
	prefix := netip.MustParsePrefix(sweepStale)
	length := uint8(prefix.Bits())
	session.Config.Import = []bgpsession.ImportRule{{Prefix: prefix, MinLength: length, MaxLength: length}}
	if err := netlink.RouteAdd(sweepRoute(t, link, sweepStale)); err != nil {
		t.Fatalf("add %s: %v", sweepStale, err)
	}
	startModule(
		t,
		ebgp.Config{Sessions: []ebgp.Session{session}},
	)
	waitSweepPeerEstablished(t, peer)
	eorDeadline := time.Now().Add(sweepWait)
	for time.Now().Before(eorDeadline) && sweepRoutePresent(t, link, sweepStale) {
		time.Sleep(50 * time.Millisecond)
	}
	if sweepRoutePresent(t, link, sweepStale) {
		t.Fatalf("the restarted session kept %s without a new announcement", prefix)
	}
	nlri, err := bgppkt.NewIPAddrPrefix(prefix)
	if err != nil {
		t.Fatal(err)
	}
	nextHop, err := bgppkt.NewPathAttributeMpReachNLRI(
		bgppkt.RF_IPv6_UC,
		[]bgppkt.PathNLRI{{NLRI: nlri}},
		netip.MustParseAddr(sweepGateway),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{
			{
				Family: bgppkt.RF_IPv6_UC,
				Nlri:   nlri,
				Attrs: []bgppkt.PathAttributeInterface{
					bgppkt.NewPathAttributeOrigin(bgppkt.BGP_ORIGIN_ATTR_TYPE_IGP),
					nextHop,
				},
			},
		},
	}); err != nil {
		t.Fatalf("announce %s: %v", prefix, err)
	}
	deadline := time.Now().Add(sweepWait)
	for time.Now().Before(deadline) {
		if sweepRoutePresent(t, link, sweepStale) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the restarted session did not install %s after a new announcement", prefix)
}

func TestSweepRetainsRoutesUntilTheRestartDeadline(t *testing.T) {
	if !runSweepIsolated(t) {
		return
	}
	link, peer := startSweepPeer(t)
	session := sweepRestartSession()
	session.Config.GracefulRestartSeconds = 2
	cfg := ebgp.Config{
		Sessions: []ebgp.Session{session},
	}

	stopFirst := startModule(t, cfg)
	waitSweepPeerEstablished(t, peer)
	if err := netlink.RouteAdd(sweepRoute(t, link, sweepStale)); err != nil {
		t.Fatalf("add %s: %v", sweepStale, err)
	}
	stopFirst()
	if !sweepRoutePresent(t, link, sweepStale) {
		t.Fatalf("clean shutdown deleted retained route %s", sweepStale)
	}

	// Stop the peer so the restarted session must rely on its in-memory
	// RFC 4724 deferral timer instead of End-of-RIB.
	peer.Stop()

	stopSecond := startModule(t, cfg)
	if !sweepRoutePresent(t, link, sweepStale) {
		t.Fatalf("the sweep deleted the retained route %s before the deferral deadline", sweepStale)
	}

	expiryDeadline := time.Now().Add(sweepWait)
	for time.Now().Before(expiryDeadline) && sweepRoutePresent(t, link, sweepStale) {
		time.Sleep(50 * time.Millisecond)
	}
	stopSecond()
	if sweepRoutePresent(t, link, sweepStale) {
		t.Fatalf("the sweep did not delete the route %s after the deferral deadline", sweepStale)
	}
}

func setLinkAddress(t *testing.T, handle *netlink.Handle, name, address string) {
	t.Helper()
	link, err := handle.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Flags = unix.IFA_F_NODAD
	if err := handle.AddrAdd(link, parsed); err != nil {
		t.Fatalf("add %s to %s: %v", address, name, err)
	}
	if err := handle.LinkSetUp(link); err != nil {
		t.Fatalf("set %s up: %v", name, err)
	}
}

// startSweepPeer creates a veth pair, assigns one interface to a second network
// namespace, and starts a GoBGP peer in that namespace.
func startSweepPeer(t *testing.T) (netlink.Link, *server.BgpServer) {
	t.Helper()
	runtime.LockOSThread()
	original, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	peerNamespace, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peerNamespace.Close() })
	if err := netns.Set(original); err != nil {
		t.Fatal(err)
	}
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: sweepDevice},
		PeerName:  sweepPeerDevice,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	peerLink, err := netlink.LinkByName(sweepPeerDevice)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(peerLink, int(peerNamespace)); err != nil {
		t.Fatal(err)
	}
	local, err := netlink.NewHandle()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.Delete)
	setLinkAddress(t, local, sweepDevice, sweepLocalAddress+"/64")
	remote, err := netlink.NewHandleAt(peerNamespace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.Delete)
	setLinkAddress(t, remote, sweepPeerDevice, sweepGateway+"/64")

	bgpServer := server.NewBgpServer()
	entered := make(chan error, 1)
	go func() {
		// GoBGP opens the listening socket on the goroutine that runs Serve.
		runtime.LockOSThread()
		enterErr := netns.Set(peerNamespace)
		entered <- enterErr
		if enterErr == nil {
			bgpServer.Serve()
		}
	}()
	if err := <-entered; err != nil {
		t.Fatalf("enter the peer namespace: %v", err)
	}
	global := &apipb.Global{
		Asn:             sweepPeerASN,
		RouterId:        "192.0.2.2",
		ListenPort:      179,
		ListenAddresses: []string{sweepGateway},
	}
	if err := bgpServer.StartBgp(t.Context(), &apipb.StartBgpRequest{Global: global}); err != nil {
		t.Fatalf("start the peer: %v", err)
	}
	t.Cleanup(bgpServer.Stop)
	peer := &apipb.Peer{
		Conf: &apipb.PeerConf{
			NeighborAddress: sweepLocalAddress,
			PeerAsn:         sweepLocalASN,
		},
		Transport: &apipb.Transport{PassiveMode: true},
		Timers: &apipb.Timers{
			Config: &apipb.TimersConfig{KeepaliveInterval: 1, HoldTime: 3},
		},
		GracefulRestart: &apipb.GracefulRestart{Enabled: true, RestartTime: sweepRestartTime},
		AfiSafis: []*apipb.AfiSafi{
			{
				Config: &apipb.AfiSafiConfig{
					Family: &apipb.Family{
						Afi:  apipb.Family_AFI_IP6,
						Safi: apipb.Family_SAFI_UNICAST,
					},
					Enabled: true,
				},
				MpGracefulRestart: &apipb.MpGracefulRestart{
					Config: &apipb.MpGracefulRestartConfig{Enabled: true},
				},
			},
		},
	}
	if err := bgpServer.AddPeer(t.Context(), &apipb.AddPeerRequest{Peer: peer}); err != nil {
		t.Fatalf("add the gateway as a peer neighbor: %v", err)
	}
	link, err := netlink.LinkByName(sweepDevice)
	if err != nil {
		t.Fatal(err)
	}
	return link, bgpServer
}

func waitSweepPeerEstablished(t *testing.T, peer *server.BgpServer) {
	t.Helper()
	deadline := time.Now().Add(sweepWait)
	for time.Now().Before(deadline) {
		established := false
		err := peer.ListPeer(
			t.Context(),
			&apipb.ListPeerRequest{Address: sweepLocalAddress},
			func(listed *apipb.Peer) {
				established = listed.GetState().GetSessionState() == apipb.PeerState_SESSION_STATE_ESTABLISHED
			},
		)
		if err != nil {
			t.Fatalf("list the peer neighbors: %v", err)
		}
		if established {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the gateway session did not establish within %s", sweepWait)
}

const (
	sweepChildEnv   = "MWAN_BGP_SWEEP_TEST_CHILD"
	sweepDevice     = "enold0"
	sweepMetric     = 300
	sweepGateway    = "2001:db8:1::1"
	sweepConfigured = "2001:db8:c0::/48"
	sweepStale      = "2001:db8:5a::/48"
	sweepLater      = "2001:db8:5b::/48"
)

func sweepRoute(t *testing.T, link netlink.Link, destination string) *netlink.Route {
	t.Helper()
	_, network, err := net.ParseCIDR(destination)
	if err != nil {
		t.Fatal(err)
	}
	return &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       network,
		Gw:        net.ParseIP(sweepGateway),
		Priority:  sweepMetric,
		Protocol:  netstate.EBGPRouteProtocol,
		Table:     unix.RT_TABLE_MAIN,
	}
}

func sweepRoutePresent(t *testing.T, link netlink.Link, destination string) bool {
	t.Helper()
	routes, err := netlink.RouteListFiltered(
		netlink.FAMILY_V6,
		sweepRoute(t, link, destination),
		netlink.RT_FILTER_DST|netlink.RT_FILTER_OIF,
	)
	if err != nil {
		t.Fatal(err)
	}
	return len(routes) == 1
}

func reconcileSweepModule(t *testing.T) {
	t.Helper()
	startModule(
		t,
		ebgp.Config{
			ConfiguredRoutes: []ebgp.ConfiguredRoute{
				{
					Interface: sweepDevice,
					Dest:      sweepConfigured,
					Via:       sweepGateway,
					Metric:    sweepMetric,
				},
			},
		},
	)
}

// runSweepIsolated reports true in the child process, which runs in a new
// network namespace.
func runSweepIsolated(t *testing.T) bool {
	t.Helper()
	if os.Getenv(sweepChildEnv) == "1" {
		return true
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: uintptr(unix.CLONE_NEWNET)}
	child.Env = append(os.Environ(), sweepChildEnv+"=1")
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated sweep test: %v: %s", err, output)
	}
	return false
}

func TestSweepKeepsConfiguredRoutesOfARemovedSession(t *testing.T) {
	if !runSweepIsolated(t) {
		return
	}
	link := addSweepLink(t)
	for _, destination := range []string{sweepConfigured, sweepStale} {
		if err := netlink.RouteAdd(sweepRoute(t, link, destination)); err != nil {
			t.Fatalf("add %s: %v", destination, err)
		}
	}

	reconcileSweepModule(t)
	if !sweepRoutePresent(t, link, sweepConfigured) {
		t.Fatalf("the sweep deleted the configured route %s", sweepConfigured)
	}
	if sweepRoutePresent(t, link, sweepStale) {
		t.Fatalf("the sweep did not delete the route %s of the removed session", sweepStale)
	}
}

func addSweepLink(t *testing.T) netlink.Link {
	t.Helper()
	attributes := netlink.NewLinkAttrs()
	attributes.Name = sweepDevice
	link := netlink.Link(&netlink.Dummy{LinkAttrs: attributes})
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	address, err := netlink.ParseAddr("2001:db8:1::2/64")
	if err != nil {
		t.Fatal(err)
	}
	address.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	link, err = netlink.LinkByName(sweepDevice)
	if err != nil {
		t.Fatal(err)
	}
	return link
}
