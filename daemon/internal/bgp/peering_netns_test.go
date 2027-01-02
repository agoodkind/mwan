//go:build netns

package bgp_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/bgp"
	"goodkind.io/mwan/daemon/internal/bgp/ibgp"
)

func TestSessionRestartRetainsKernelRoutesUntilTheEndOfRIB(t *testing.T) {
	const childEnv = "MWAN_BGP_SESSION_RESTART_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated session restart test: %v: %s", err, output)
		}
		return
	}

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find the loopback link: %v", err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("set the loopback link up: %v", err)
	}
	sessionLink := addDummyLink(t, "bgpext0", "2001:db8:ffff::1/64")
	transport := netip.MustParseAddr("2001:db8:ffff::1")
	nextHop := netip.MustParseAddr("2001:db8:ffff::2")
	resent := netip.MustParsePrefix("2001:db8:100::/48")
	withdrawn := netip.MustParsePrefix("2001:db8:200::/48")

	peer := startGracefulTestPeer(t, transport)
	cfg := baseSessionConfig("restart", externalPeerASN, peer)
	cfg.LocalAddress = transport
	cfg.Interface = sessionLink.Attrs().Name
	cfg.Tables = []int{sessionRouteTable}
	cfg.RouteMetric = sessionRouteMetric
	cfg.GracefulRestartSeconds = sessionRestartSeconds
	cfg.Import = []bgp.ImportRule{
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
	}

	first := startSession(t, cfg)
	waitEstablished(t, first)
	peer.announce(t, resent, nextHop)
	peer.announce(t, withdrawn, nextHop)
	eventually(
		t,
		"the first session to install both routes",
		func() bool {
			return hasKernelRoute(
				t,
				resent,
				sessionLink,
			) && hasKernelRoute(t, withdrawn, sessionLink)
		},
	)
	if err := first.StopRetaining(t.Context()); err != nil {
		t.Fatalf("StopRetaining: %v", err)
	}
	assertKernelRoute(
		t,
		resent,
		sessionLink,
		nextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		withdrawn,
		sessionLink,
		nextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	peer.withdraw(t, withdrawn)

	restarted := restartRetainingRoutes(t, cfg)
	if got, want := restarted.State().Retained, []netip.Prefix{
		resent,
		withdrawn,
	}; !slices.Equal(got, want) {
		t.Fatalf("restarted session retained prefixes = %v, want %v", got, want)
	}
	assertKernelRoute(
		t,
		resent,
		sessionLink,
		nextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		withdrawn,
		sessionLink,
		nextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	if err := restarted.Connect(t.Context()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	eventually(
		t,
		"the End-of-RIB marker to end the route retention",
		func() bool {
			state := restarted.State()
			return len(state.Retained) == 0 && slices.Equal(state.Accepted, []netip.Prefix{resent})
		},
	)
	assertKernelRoute(
		t,
		resent,
		sessionLink,
		nextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	assertNoKernelRoute(t, withdrawn, sessionLink)
}

func TestSessionConnectsAfterTheRestartDeadlineDeletesTheRetainedRoutes(t *testing.T) {
	const childEnv = "MWAN_BGP_SESSION_DEADLINE_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated session deadline test: %v: %s", err, output)
		}
		return
	}

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find the loopback link: %v", err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("set the loopback link up: %v", err)
	}
	sessionLink := addDummyLink(t, "bgpext0", "2001:db8:ffff::1/64")
	transport := netip.MustParseAddr("2001:db8:ffff::1")
	nextHop := netip.MustParseAddr("2001:db8:ffff::2")
	retained := netip.MustParsePrefix("2001:db8:100::/48")

	peer := startGracefulTestPeer(t, transport)
	cfg := baseSessionConfig("deadline", externalPeerASN, peer)
	cfg.LocalAddress = transport
	cfg.Interface = sessionLink.Attrs().Name
	cfg.Tables = []int{sessionRouteTable}
	cfg.RouteMetric = sessionRouteMetric
	cfg.GracefulRestartSeconds = sessionRestartSeconds
	cfg.Import = []bgp.ImportRule{
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), MinLength: 32, MaxLength: 48},
	}

	first := startSession(t, cfg)
	waitEstablished(t, first)
	peer.announce(t, retained, nextHop)
	eventually(
		t,
		"the first session to install the learned route",
		func() bool {
			return hasKernelRoute(t, retained, sessionLink)
		},
	)
	if err := first.StopRetaining(t.Context()); err != nil {
		t.Fatalf("StopRetaining: %v", err)
	}
	assertKernelRoute(
		t,
		retained,
		sessionLink,
		nextHop,
		sessionRouteMetric,
		netstate.EBGPRouteProtocol,
	)
	peer.withdraw(t, retained)

	restarted, err := bgp.NewSession(cfg, sessionLogger())
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	synctest.Test(
		t,
		func(t *testing.T) {
			restartTime := time.Duration(cfg.GracefulRestartSeconds) * time.Second
			deadline := time.Now().Add(restartTime)
			if err := restarted.KeepRoutes(t.Context(), deadline); err != nil {
				t.Fatalf("KeepRoutes: %v", err)
			}
			<-time.After(restartTime - time.Nanosecond)
			synctest.Wait()
			if got := restarted.State().Retained; !slices.Equal(got, []netip.Prefix{retained}) {
				t.Fatalf("retained prefixes before the deadline = %v, want %s", got, retained)
			}
			assertKernelRoute(
				t,
				retained,
				sessionLink,
				nextHop,
				sessionRouteMetric,
				netstate.EBGPRouteProtocol,
			)
			<-time.After(time.Until(deadline))
			synctest.Wait()
			assertNoKernelRoute(t, retained, sessionLink)
		},
	)
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("start session: %v", err)
	}
	t.Cleanup(func() {
		if err := restarted.Stop(t.Context()); err != nil {
			t.Errorf("stop session: %v", err)
		}
	})
	if err := restarted.Connect(t.Context()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitEstablished(t, restarted)
	assertNoKernelRoute(t, retained, sessionLink)
}

const kernelDefaultIPv4Metric = 0

func TestSpeakerInstallsLearnedRoutesInKernel(t *testing.T) {
	const childEnv = "MWAN_BGP_SPEAKER_KERNEL_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(os.Args[0], "-test.run=^TestSpeakerInstallsLearnedRoutesInKernel$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated speaker kernel test child process failed: %v: %s", err, output)
		}
		return
	}

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find the loopback link: %v", err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("set the loopback link up: %v", err)
	}
	internalLink := addDummyLink(t, "bgpint0", "192.0.2.1/29", "2001:db8:ffff::1/64")

	transport := netip.MustParseAddr("2001:db8:ffff::1")
	ipv4Transit := netip.MustParsePrefix("192.0.2.0/29")
	ipv6Transit := netip.MustParsePrefix("2001:db8:ffff::/64")
	ipv4NextHop := netip.MustParseAddr("192.0.2.2")
	ipv6NextHop := netip.MustParseAddr("2001:db8:ffff::2")
	ipv4Default := netip.MustParsePrefix("0.0.0.0/0")
	ipv6Default := netip.MustParsePrefix("::/0")
	ipv4Learned := netip.MustParsePrefix("198.51.100.0/24")
	ipv6Learned := netip.MustParsePrefix("2001:db8:5::/48")
	ipv4Retained := netip.MustParsePrefix("203.0.113.0/25")
	ipv6Retained := netip.MustParsePrefix("2001:db8:6::/48")
	ipv4Leftover := netip.MustParsePrefix("203.0.113.128/25")
	ipv6Leftover := netip.MustParsePrefix("2001:db8:7::/48")

	fibConfig := bgp.FIBConfig{
		Tables:        []int{sessionRouteTable},
		InternalIface: internalLink.Attrs().Name,
	}
	previousFIB := bgp.NewFIB(fibConfig, sessionLogger())
	for _, prefix := range []netip.Prefix{ipv4Leftover, ipv4Default} {
		applyFIB(
			t,
			previousFIB,
			bgp.PathEvent{Peer: "previous", Prefix: prefix, NextHop: ipv4NextHop},
		)
	}
	for _, prefix := range []netip.Prefix{ipv6Leftover, ipv6Default} {
		applyFIB(
			t,
			previousFIB,
			bgp.PathEvent{Peer: "previous", Prefix: prefix, NextHop: ipv6NextHop},
		)
	}

	fib := bgp.NewFIB(fibConfig, sessionLogger())
	fib.ArmSweep()
	listenPort := unusedPort(t, transport)
	speaker := ibgp.New(
		bgp.Config{
			Enabled:                 true,
			ASN:                     sessionASN,
			RouterID:                sessionRouterID,
			KeepaliveSeconds:        keepaliveSeconds,
			HoldSeconds:             holdSeconds,
			ListenPort:              int32(listenPort),
			DynamicNeighborPrefixes: []netip.Prefix{ipv6Transit},
		},
		sessionLogger(),
	)
	speaker.SetFIB(fib)
	if err := speaker.Start(t.Context()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}
	t.Cleanup(func() {
		if err := speaker.Stop(context.WithoutCancel(t.Context())); err != nil {
			t.Errorf("stop speaker: %v", err)
		}
	})
	peer := startTestPeerWithOptions(
		t,
		testPeerOptions{
			asn:          sessionASN,
			routerID:     "192.0.2.2",
			listen:       transport,
			neighbor:     transport,
			neighborASN:  sessionASN,
			neighborPort: listenPort,
			families:     []apipb.Family_Afi{apipb.Family_AFI_IP, apipb.Family_AFI_IP6},
			restartTime:  0,
		},
	)
	eventually(
		t,
		"speaker peer session established",
		func() bool {
			return speaker.IsEstablished(t.Context())
		},
	)

	peer.announce(t, ipv4Default, ipv4NextHop)
	peer.announce(t, ipv6Default, ipv6NextHop)
	peer.announce(t, ipv4Transit, ipv4NextHop)
	peer.announce(t, ipv6Transit, ipv6NextHop)
	peer.announce(t, ipv4Learned, ipv4NextHop)
	peer.announce(t, ipv6Learned, ipv6NextHop)
	peer.announce(t, ipv4Retained, ipv4NextHop)
	peer.announce(t, ipv6Retained, ipv6NextHop)
	eventually(
		t,
		"announced routes installed in kernel",
		func() bool {
			return hasKernelRoute(t, ipv4Retained, internalLink) &&
				hasKernelRoute(t, ipv6Retained, internalLink)
		},
	)
	assertKernelRoute(
		t,
		ipv4Learned,
		internalLink,
		ipv4NextHop,
		kernelDefaultIPv4Metric,
		netstate.IBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		ipv6Learned,
		internalLink,
		ipv6NextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		ipv4Retained,
		internalLink,
		ipv4NextHop,
		kernelDefaultIPv4Metric,
		netstate.IBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		ipv6Retained,
		internalLink,
		ipv6NextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)
	assertNoKernelRoute(t, ipv4Transit, internalLink)
	assertNoKernelRoute(t, ipv6Transit, internalLink)

	if err := speaker.SweepStale(t.Context()); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	guarded := []netip.Prefix{
		ipv4Default,
		ipv6Default,
		ipv4Transit,
		ipv6Transit,
		ipv4Leftover,
		ipv6Leftover,
	}
	for _, prefix := range guarded {
		assertNoKernelRoute(t, prefix, internalLink)
	}
	assertKernelRoute(
		t,
		ipv4Learned,
		internalLink,
		ipv4NextHop,
		kernelDefaultIPv4Metric,
		netstate.IBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		ipv6Learned,
		internalLink,
		ipv6NextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)

	peer.withdraw(t, ipv4Default)
	peer.withdraw(t, ipv6Default)
	peer.withdraw(t, ipv4Learned)
	peer.withdraw(t, ipv6Learned)
	eventually(
		t,
		"the kernel route to disappear after the peer withdrawal",
		func() bool {
			return !hasKernelRoute(t, ipv4Learned, internalLink) &&
				!hasKernelRoute(t, ipv6Learned, internalLink)
		},
	)
	assertKernelRoute(
		t,
		ipv4Retained,
		internalLink,
		ipv4NextHop,
		kernelDefaultIPv4Metric,
		netstate.IBGPRouteProtocol,
	)
	assertKernelRoute(
		t,
		ipv6Retained,
		internalLink,
		ipv6NextHop,
		kernelDefaultIPv6Metric,
		netstate.IBGPRouteProtocol,
	)

	peer.server.Stop()
	eventually(
		t,
		"the kernel route to disappear after peer loss",
		func() bool {
			return !hasKernelRoute(t, ipv4Retained, internalLink) &&
				!hasKernelRoute(t, ipv6Retained, internalLink)
		},
	)
}

const (
	bfdRole         = "MWAN_BGP_BFD_CHILD"
	bfdPrefix       = "2001:db8:2::/64"
	bfdPeerPort     = 179
	bfdChildTimeout = 30 * time.Second
)

func TestSessionWithdrawsRouteOnBFDLoss(t *testing.T) {
	runBFDWithdrawal(t, "2001:db8:1::1", "2001:db8:1::2")
}

func TestLinkLocalSessionWithdrawsRouteOnBFDLoss(t *testing.T) {
	runBFDWithdrawal(t, "fe80::1", "fe80::2")
}

func runBFDWithdrawal(t *testing.T, router, neighbor string) {
	t.Helper()
	switch os.Getenv(bfdRole) {
	case "router":
		testBFDWithdrawal(t, router, neighbor)
	case "neighbor":
		runBFDNeighbor(t, router, neighbor)
	default:
		if os.Geteuid() != 0 {
			t.Skip("network namespaces require root")
		}
		if out, err := bfdChild(t, "router").CombinedOutput(); err != nil {
			t.Fatalf("isolated BFD test: %v: %s", err, out)
		}
	}
}

func bfdChild(t *testing.T, role string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), bfdChildTimeout)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	cmd.Env = append(os.Environ(), bfdRole+"="+role)

	return cmd
}

func bfdLink(t *testing.T, name, address string) netlink.Link {
	t.Helper()
	var link netlink.Link
	eventually(
		t,
		"the veth pair",
		func() bool {
			var err error
			link, err = netlink.LinkByName(name)
			return err == nil
		},
	)
	addr, err := netlink.ParseAddr(address + "/64")
	if err != nil {
		t.Fatal(err)
	}
	addr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	return link
}

func testBFDWithdrawal(t *testing.T, routerAddress, peerAddress string) {
	neighbor := bfdChild(t, "neighbor")
	neighbor.Stdout, neighbor.Stderr = os.Stderr, os.Stderr
	if err := neighbor.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = neighbor.Process.Kill()
		_ = neighbor.Wait()
	})
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: "wan"},
		PeerName:      "isp",
		PeerNamespace: netlink.NsPid(neighbor.Process.Pid),
	}); err != nil {
		t.Fatal(err)
	}
	link := bfdLink(t, "wan", routerAddress)
	peer := netip.MustParseAddr(peerAddress)
	route := netip.MustParsePrefix(bfdPrefix)
	cfg := baseSessionConfig("bfd", externalPeerASN, &testPeer{neighbor: peer, port: bfdPeerPort})
	cfg.Interface = "wan"
	cfg.LocalAddress = netip.MustParseAddr(routerAddress)
	cfg.ConnectRetrySeconds = bgpsession.MinConnectRetrySeconds
	cfg.BFD = &bgpsession.BFD{MinTxMillis: 100, MinRxMillis: 100, Multiplier: 3}
	cfg.Tables = []int{sessionRouteTable}
	cfg.RouteMetric = sessionRouteMetric
	cfg.Import = []bgp.ImportRule{{Prefix: route, MinLength: 64, MaxLength: 64}}
	session := startSession(t, cfg)
	eventually(
		t,
		"the route after BFD comes up",
		func() bool {
			return session.State().Established && hasKernelRoute(t, route, link)
		},
	)
	down := make(chan struct{}, 1)
	session.OnChange(func(s bgp.SessionState) {
		if !s.Established {
			select {
			case down <- struct{}{}:
			default:
			}
		}
	})
	dropBFD(t)
	select {
	case <-down:
	case <-time.After(time.Duration(holdSeconds) * time.Second):
		t.Fatal("BFD did not end the BGP session before the hold timer")
	}
	assertNoKernelRoute(t, route, link)
	current, err := netlink.LinkByName("wan")
	if err != nil {
		t.Fatal(err)
	}
	if current.Attrs().Flags&net.FlagUp == 0 || current.Attrs().RawFlags&unix.IFF_LOWER_UP == 0 {
		t.Fatal("the test link lost carrier")
	}
}

// Drop only incoming BFD control packets. BGP keepalives still use TCP.
func dropBFD(t *testing.T) {
	t.Helper()
	conn := new(nftables.Conn)
	table := conn.AddTable(&nftables.Table{
		Name:   "bfd",
		Family: nftables.TableFamilyIPv6,
	})
	chain := conn.AddChain(&nftables.Chain{
		Name:     "input",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookInput,
		Priority: nftables.ChainPriorityFilter,
	})
	conn.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{
				DestRegister: 1,
				Base:         expr.PayloadBaseTransportHeader,
				Offset:       2,
				Len:          2,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     binary.BigEndian.AppendUint16(nil, 3784),
			},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
}

func runBFDNeighbor(t *testing.T, routerAddress, peerAddress string) {
	bfdLink(t, "isp", peerAddress)
	router := netip.MustParseAddr(routerAddress)
	neighbor := netip.MustParseAddr(peerAddress)
	if neighbor.IsLinkLocalUnicast() {
		router = router.WithZone("isp")
		neighbor = neighbor.WithZone("isp")
	}
	s := server.NewBgpServer()
	go s.Serve()
	defer s.Stop()
	if err := s.StartBgp(
		t.Context(),
		&apipb.StartBgpRequest{
			Global: &apipb.Global{
				Asn:             externalPeerASN,
				RouterId:        "192.0.2.2",
				ListenPort:      bfdPeerPort,
				ListenAddresses: []string{"::"},
				BindToDevice:    "isp",
			},
		},
	); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPeer(
		t.Context(),
		&apipb.AddPeerRequest{
			Peer: &apipb.Peer{
				Conf: &apipb.PeerConf{NeighborAddress: router.String(), PeerAsn: sessionASN},
				Transport: &apipb.Transport{
					LocalAddress:  neighbor.String(),
					BindInterface: "isp",
					PassiveMode:   true,
				},
				Bfd: &apipb.BfdPeerConfig{
					Enabled:                  true,
					DesiredMinimumTxInterval: 100_000,
					RequiredMinimumReceive:   100_000,
					DetectionMultiplier:      3,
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
			},
		},
	); err != nil {
		t.Fatal(err)
	}
	eventually(
		t,
		"the BFD session",
		func() bool {
			up := false
			s.ListBfdPeer(
				t.Context(),
				func(_ string, state *apipb.BfdPeerState) {
					up = state.SessionState == apipb.BfdSessionState_BFD_SESSION_STATE_UP
				},
			)
			return up
		},
	)
	peer := &testPeer{server: s}
	peer.announce(t, netip.MustParsePrefix(bfdPrefix), netip.MustParseAddr(peerAddress))
	<-t.Context().Done()
}

func (p *testPeer) announceWithCommunities(
	t *testing.T,
	prefix netip.Prefix,
	nextHop netip.Addr,
	communities []uint32,
	large []*bgppkt.LargeCommunity,
) {
	t.Helper()

	nlri, err := bgppkt.NewIPAddrPrefix(prefix)
	if err != nil {
		t.Fatalf("build NLRI for %s: %v", prefix, err)
	}

	attrs := []bgppkt.PathAttributeInterface{
		bgppkt.NewPathAttributeOrigin(bgppkt.BGP_ORIGIN_ATTR_TYPE_IGP),
		nextHopAttribute(t, nlri, prefix, nextHop),
	}
	if len(communities) > 0 {
		attrs = append(attrs, bgppkt.NewPathAttributeCommunities(communities))
	}
	if len(large) > 0 {
		attrs = append(attrs, bgppkt.NewPathAttributeLargeCommunities(large))
	}

	path := &apiutil.Path{
		Family: prefixRouteFamily(prefix),
		Nlri:   nlri,
		Attrs:  attrs,
	}
	if _, err := p.server.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{path},
	}); err != nil {
		t.Fatalf("test peer announce %s with communities: %v", prefix, err)
	}
}

func waitForLearnedRoutes(
	t *testing.T,
	ctx context.Context,
	updates <-chan struct{},
	store *wanstate.Store,
	description string,
	match func([]bgp.LearnedRoute) bool,
) []bgp.LearnedRoute {
	t.Helper()

	for {
		routes := store.LearnedRoutes()
		if match(routes) {
			return routes
		}

		select {
		case <-updates:
		case <-ctx.Done():
			t.Fatalf(
				"timed out waiting for %s; last learned routes = %+v",
				description,
				store.LearnedRoutes(),
			)
		}
	}
}

func TestDynamicPeerPublishesLearnedRoutesAndCommunitiesToStore(t *testing.T) {
	const childEnv = "MWAN_BGP_DYNAMIC_PEER_STORE_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated dynamic peer store test failed: %v: %s", err, output)
		}
		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("find loopback link: %v", err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("bring up loopback link: %v", err)
	}
	addDummyLink(t, "bgpint0", "192.0.2.1/29", "2001:db8:ffff::1/64")

	transport := netip.MustParseAddr("2001:db8:ffff::1")
	ipv6Transit := netip.MustParsePrefix("2001:db8:ffff::/64")
	ipv4NextHop := netip.MustParseAddr("192.0.2.2")
	ipv6NextHop := netip.MustParseAddr("2001:db8:ffff::2")
	ipv4Learned := netip.MustParsePrefix("198.51.100.0/24")
	ipv6Learned := netip.MustParsePrefix("2001:db8:5::/48")

	wantCommunities := []bgp.Community{{ASN: 65000, Value: 1}}
	wantLargeCommunities := []bgp.LargeCommunity{
		{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 10},
	}

	store := wanstate.New()
	updates := make(chan struct{}, 16)
	store.SetLearnedRoutesListener(func() {
		select {
		case updates <- struct{}{}:
		default:
		}
	})

	listenPort := unusedPort(t, transport)
	speaker := ibgp.New(
		bgp.Config{
			Enabled:                 true,
			ASN:                     sessionASN,
			RouterID:                sessionRouterID,
			KeepaliveSeconds:        keepaliveSeconds,
			HoldSeconds:             holdSeconds,
			ListenPort:              int32(listenPort),
			DynamicNeighborPrefixes: []netip.Prefix{ipv6Transit},
		},
		sessionLogger(),
	)
	speaker.SetRouteSink(store)
	if err := speaker.Start(ctx); err != nil {
		t.Fatalf("start speaker: %v", err)
	}
	t.Cleanup(func() {
		if err := speaker.Stop(context.WithoutCancel(t.Context())); err != nil {
			t.Errorf("stop speaker: %v", err)
		}
	})

	peer := startTestPeerWithOptions(
		t,
		testPeerOptions{
			asn:          sessionASN,
			routerID:     "192.0.2.2",
			listen:       transport,
			neighbor:     transport,
			neighborASN:  sessionASN,
			neighborPort: listenPort,
			families:     []apipb.Family_Afi{apipb.Family_AFI_IP, apipb.Family_AFI_IP6},
			restartTime:  0,
		},
	)
	eventually(
		t,
		"dynamic peer session established",
		func() bool {
			return speaker.IsEstablished(ctx)
		},
	)

	stdComm := []uint32{65000<<16 | 1}
	largeComm := []*bgppkt.LargeCommunity{bgppkt.NewLargeCommunity(65000, 1, 10)}
	peer.announceWithCommunities(t, ipv4Learned, ipv4NextHop, stdComm, largeComm)
	peer.announceWithCommunities(t, ipv6Learned, ipv6NextHop, stdComm, largeComm)

	routes := waitForLearnedRoutes(
		t,
		ctx,
		updates,
		store,
		"IPv4 and IPv6 routes with standard and large communities",
		func(got []bgp.LearnedRoute) bool {
			return len(got) == 2
		},
	)

	wantRoutes := []bgp.LearnedRoute{
		{
			Family:           bgp.LearnedRouteFamilyIPv4,
			Prefix:           ipv4Learned,
			NextHop:          ipv4NextHop,
			Peer:             transport,
			Communities:      wantCommunities,
			LargeCommunities: wantLargeCommunities,
		},
		{
			Family:           bgp.LearnedRouteFamilyIPv6,
			Prefix:           ipv6Learned,
			NextHop:          ipv6NextHop,
			Peer:             transport,
			Communities:      wantCommunities,
			LargeCommunities: wantLargeCommunities,
		},
	}
	for idx, want := range wantRoutes {
		got := routes[idx]
		if got.Family != want.Family || got.Prefix != want.Prefix ||
			got.NextHop != want.NextHop || got.Peer != want.Peer ||
			!slices.Equal(got.Communities, want.Communities) ||
			!slices.Equal(got.LargeCommunities, want.LargeCommunities) {
			t.Fatalf("learned route[%d] = %+v, want %+v", idx, got, want)
		}
	}

	peer.withdraw(t, ipv4Learned)
	remaining := waitForLearnedRoutes(
		t,
		ctx,
		updates,
		store,
		"IPv4 route removal after withdrawal",
		func(got []bgp.LearnedRoute) bool {
			return len(got) == 1 && got[0].Prefix == ipv6Learned
		},
	)
	if !slices.Equal(remaining[0].Communities, wantCommunities) ||
		!slices.Equal(remaining[0].LargeCommunities, wantLargeCommunities) {
		t.Fatalf("remaining IPv6 route communities changed: %+v", remaining[0])
	}

	peer.withdraw(t, ipv6Learned)
	waitForLearnedRoutes(
		t,
		ctx,
		updates,
		store,
		"empty learned route store after IPv6 withdrawal",
		func(got []bgp.LearnedRoute) bool {
			return len(got) == 0
		},
	)
}
