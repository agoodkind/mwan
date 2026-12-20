//go:build linux && netns

package bgp_test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	apipb "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/internal/bgp"
	"goodkind.io/mwan/gateway/internal/bgpsession"
)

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
