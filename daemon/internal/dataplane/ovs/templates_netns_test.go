//go:build cgo && netns

package ovs

// Integration tests in this file run real ovsdb-server and ovs-vswitchd
// daemons inside ovstest.Run to verify OpenFlow 1.5 for-each-route expansion,
// packet forwarding, DSCP/VLAN steering, and duplicate-claim conflict alerts.
//
// Example: populating wanstate.Store with learned IPv4 route 10.20.0.0/24 via
// 10.0.0.2 (neighbor MAC 02:00:00:00:aa:04) expands a return template that
// rewrites eth_dst to 02:00:00:00:aa:04 and forwards packets to the transit
// veth, then removes the flow atomically when the route is withdrawn.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

const (
	rtTestSrcPort  = 34567
	rtTestDstPort  = 443
	rtTestDSCP     = uint8(10)
	rtTestVLAN     = uint16(100)
	rtTestTimeout  = 5 * time.Second
	rtTestFrameMax = 2048
)

func buildOVSTestFrame(
	t *testing.T,
	srcMAC net.HardwareAddr,
	dstMAC net.HardwareAddr,
	srcIP netip.Addr,
	dstIP netip.Addr,
	dscp uint8,
	vlanID uint16,
) []byte {
	t.Helper()

	etherType := layers.EthernetTypeIPv4
	var network gopacket.NetworkLayer
	var serialized gopacket.SerializableLayer
	if srcIP.Is4() {
		ipv4 := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TOS:      dscp << 2,
			TTL:      64,
			SrcIP:    srcIP.AsSlice(),
			DstIP:    dstIP.AsSlice(),
			Protocol: layers.IPProtocolUDP,
		}
		network, serialized = ipv4, ipv4
	} else {
		etherType = layers.EthernetTypeIPv6
		ipv6 := &layers.IPv6{
			Version:      6,
			TrafficClass: dscp << 2,
			HopLimit:     64,
			SrcIP:        srcIP.AsSlice(),
			DstIP:        dstIP.AsSlice(),
			NextHeader:   layers.IPProtocolUDP,
		}
		network, serialized = ipv6, ipv6
	}

	udp := &layers.UDP{SrcPort: rtTestSrcPort, DstPort: rtTestDstPort}
	if err := udp.SetNetworkLayerForChecksum(network); err != nil {
		t.Fatal(err)
	}

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: etherType,
	}

	packetLayers := make([]gopacket.SerializableLayer, 0, 5)
	if vlanID > 0 {
		eth.EthernetType = layers.EthernetTypeDot1Q
		packetLayers = append(
			packetLayers,
			eth,
			&layers.Dot1Q{
				VLANIdentifier: vlanID,
				Type:           etherType,
			},
			serialized,
			udp,
			gopacket.Payload("ovs-route-template"),
		)
	} else {
		packetLayers = append(
			packetLayers,
			eth,
			serialized,
			udp,
			gopacket.Payload("ovs-route-template"),
		)
	}

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(
		buf,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		packetLayers...,
	); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func openOVSReceiveSockets(t *testing.T, ifIndices []int) []unix.PollFd {
	t.Helper()

	poll := make([]unix.PollFd, len(ifIndices))
	proto := bits.ReverseBytes16(unix.ETH_P_ALL)
	for index, ifIndex := range ifIndices {
		fd, err := unix.Socket(
			unix.AF_PACKET,
			unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC,
			int(proto),
		)
		if err != nil {
			t.Fatalf("open receive socket for ifindex %d: %v", ifIndex, err)
		}
		if fd > math.MaxInt32 {
			_ = unix.Close(fd)
			t.Fatal("packet socket descriptor exceeds poll width")
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err := unix.Bind(
			fd,
			&unix.SockaddrLinklayer{
				Ifindex:  ifIndex,
				Protocol: proto,
			},
		); err != nil {
			t.Fatalf("bind receive socket for ifindex %d: %v", ifIndex, err)
		}
		poll[index] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	}

	return poll
}

func sendOVSFrame(t *testing.T, ifIndex int, frame []byte, etherType uint16) {
	t.Helper()

	proto := bits.ReverseBytes16(etherType)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		t.Fatalf("open send socket: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()

	if err := unix.Sendto(
		fd,
		frame,
		0,
		&unix.SockaddrLinklayer{
			Ifindex:  ifIndex,
			Protocol: proto,
		},
	); err != nil {
		t.Fatalf("send frame on ifindex %d: %v", ifIndex, err)
	}
}

func receiveOVSFrame(
	t *testing.T,
	ctx context.Context,
	poll []unix.PollFd,
	srcIP netip.Addr,
	dstIP netip.Addr,
) (int, net.HardwareAddr) {
	t.Helper()

	waitCtx, cancel := context.WithTimeout(ctx, rtTestTimeout)
	defer cancel()

	deadline, _ := waitCtx.Deadline()
	buf := make([]byte, rtTestFrameMax)

	for waitCtx.Err() == nil {
		remaining := time.Until(deadline)
		timeout := min((remaining+time.Millisecond-1)/time.Millisecond, math.MaxInt32)
		if timeout <= 0 {
			break
		}

		_, err := unix.Poll(poll, int(timeout))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("poll receive sockets: %v", err)
		}

		for index, item := range poll {
			if item.Revents&unix.POLLIN == 0 {
				continue
			}

			count, from, err := unix.Recvfrom(int(item.Fd), buf, 0)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) {
					continue
				}
				t.Fatalf("recvfrom socket %d: %v", index, err)
			}
			if link, ok := from.(*unix.SockaddrLinklayer); ok &&
				link.Pkttype == unix.PACKET_OUTGOING {
				continue
			}

			packet := gopacket.NewPacket(buf[:count], layers.LayerTypeEthernet, gopacket.Default)
			if !matchesOVSTestPacket(packet, srcIP, dstIP) {
				continue
			}

			eth, ok := packet.LinkLayer().(*layers.Ethernet)
			if !ok {
				continue
			}

			dstMAC := make(net.HardwareAddr, len(eth.DstMAC))
			copy(dstMAC, eth.DstMAC)

			return index, dstMAC
		}
	}

	t.Fatalf(
		"did not receive forwarded packet src=%s dst=%s before timeout: %v",
		srcIP,
		dstIP,
		waitCtx.Err(),
	)

	return -1, nil
}

func matchesOVSTestPacket(packet gopacket.Packet, srcIP, dstIP netip.Addr) bool {
	udp, ok := packet.TransportLayer().(*layers.UDP)
	if !ok || udp.SrcPort != rtTestSrcPort || udp.DstPort != rtTestDstPort {
		return false
	}

	switch network := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		return network.SrcIP.Equal(srcIP.AsSlice()) && network.DstIP.Equal(dstIP.AsSlice())
	case *layers.IPv6:
		return network.SrcIP.Equal(srcIP.AsSlice()) && network.DstIP.Equal(dstIP.AsSlice())
	default:
		return false
	}
}

func startRouteTemplateModule(
	t *testing.T,
	ctx context.Context,
	settings ovsconfig.Config,
	store *wanstate.Store,
	recorder *ovsAlertRecorder,
) (*module, *slog.Logger, chan string) {
	t.Helper()

	loader := Loader(func() (ovsconfig.Config, error) {
		return cloneOVSConfig(settings), nil
	})
	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	requests := make(chan string, 16)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	env := testOVSEnv(logger, store, time.Minute)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }
	if recorder != nil {
		env.Alerts = recorder
	}

	if err := mod.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if shutdownErr := mod.Shutdown(context.Background(), logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	return mod, logger, requests
}

func TestRouteTemplateAutomaticReturnRouting(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			wanPeerIdx := addRefreshTestVeth(t, "rt-wan", "rt-wan-p")
			lanPeerIdx := addRefreshTestVeth(t, "rt-lan", "rt-lan-p")

			settings := reconciliationBridge(t, sw, "br-rt-return")
			settings.DatapathType = "netdev"
			settings.Ports = []ovsconfig.Port{
				{Name: "rt-wan", Type: "system"},
				{Name: "rt-lan", Type: "system"},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{
				{
					Name:     "return-v4",
					Table:    0,
					Priority: 200,
					ForEachRoute: &ovsconfig.ForEachRoute{
						Family: ovsconfig.RouteFamilyIPv4,
					},
					Match: &ovsconfig.Match{
						InPort:   "rt-wan",
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  ovsconfig.PlaceholderRoutePrefix,
					},
					Actions: []ovsconfig.Action{
						{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
						{ID: 2, Output: "rt-lan"},
					},
				},
				{
					Name:     "return-v6",
					Table:    0,
					Priority: 200,
					ForEachRoute: &ovsconfig.ForEachRoute{
						Family: ovsconfig.RouteFamilyIPv6,
					},
					Match: &ovsconfig.Match{
						InPort:   "rt-wan",
						Protocol: ovsconfig.ProtocolIPv6,
						IPv6Dst:  ovsconfig.PlaceholderRoutePrefix,
					},
					Actions: []ovsconfig.Action{
						{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
						{ID: 2, Output: "rt-lan"},
					},
				},
			}

			const (
				wantMACV4 = "02:00:00:00:aa:04"
				wantMACV6 = "02:00:00:00:aa:06"
			)

			store := wanstate.New()
			store.SetConnections([]interfaceintent.Connection{
				{ID: "ibgp0", Name: "rt-lan", Owner: interfaceintent.OwnerMWAN},
			})
			store.RecordObservation(netstate.Event{
				ConnectionID: "ibgp0",
				Kind:         netstate.EvResync,
				Snapshot: &netstate.Snapshot{
					ConnectionID: "ibgp0",
					Iface:        "rt-lan",
					ActualIface:  "rt-lan",
					IfIndex:      lanPeerIdx,
					LinkUp:       true,
					Neighbors: []netstate.CurrentNeighbor{
						{
							Family:       "inet",
							IP:           "10.0.0.2",
							HardwareAddr: wantMACV4,
							State:        netlink.NUD_REACHABLE,
						},
						{
							Family:       "inet6",
							IP:           "fd00:1::2",
							HardwareAddr: wantMACV6,
							State:        netlink.NUD_REACHABLE,
						},
					},
				},
			})

			routeV4 := bgpsession.LearnedRoute{
				Family:  bgpsession.LearnedRouteFamilyIPv4,
				Prefix:  netip.MustParsePrefix("10.20.0.0/24"),
				NextHop: netip.MustParseAddr("10.0.0.2"),
			}
			routeV6 := bgpsession.LearnedRoute{
				Family:  bgpsession.LearnedRouteFamilyIPv6,
				Prefix:  netip.MustParsePrefix("2001:db8:20::/48"),
				NextHop: netip.MustParseAddr("fd00:1::2"),
			}
			store.SetLearnedRoutes([]bgpsession.LearnedRoute{routeV4, routeV6})

			mod, logger, requests := startRouteTemplateModule(t, ctx, settings, store, nil)
			waitForModuleApplied(t, ctx, mod, logger, requests, "initial return routes")

			flows := runReconciliationOFCTL(t, settings, "dump-flows")
			for _, snippet := range []string{
				"nw_dst=10.20.0.0/24",
				"set_field:" + wantMACV4 + "->eth_dst",
				"ipv6_dst=2001:db8:20::/48",
				"set_field:" + wantMACV6 + "->eth_dst",
			} {
				if !strings.Contains(flows, snippet) {
					t.Fatalf("dump-flows missing %q:\n%s", snippet, flows)
				}
			}

			poll := openOVSReceiveSockets(t, []int{lanPeerIdx})
			srcMAC := mustParseTestMAC(t, "02:00:00:00:00:11")
			origDstMAC := mustParseTestMAC(t, "02:00:00:00:00:22")

			srcV4 := netip.MustParseAddr("198.51.100.5")
			dstV4 := netip.MustParseAddr("10.20.0.55")
			frameV4 := buildOVSTestFrame(t, srcMAC, origDstMAC, srcV4, dstV4, 0, 0)
			sendOVSFrame(t, wanPeerIdx, frameV4, unix.ETH_P_IP)
			_, gotMACV4 := receiveOVSFrame(t, ctx, poll, srcV4, dstV4)
			if gotMACV4.String() != wantMACV4 {
				t.Fatalf("IPv4 forwarded eth_dst = %s, want %s", gotMACV4, wantMACV4)
			}

			srcV6 := netip.MustParseAddr("2001:db8:99::5")
			dstV6 := netip.MustParseAddr("2001:db8:20::55")
			frameV6 := buildOVSTestFrame(t, srcMAC, origDstMAC, srcV6, dstV6, 0, 0)
			sendOVSFrame(t, wanPeerIdx, frameV6, unix.ETH_P_IPV6)
			_, gotMACV6 := receiveOVSFrame(t, ctx, poll, srcV6, dstV6)
			if gotMACV6.String() != wantMACV6 {
				t.Fatalf("IPv6 forwarded eth_dst = %s, want %s", gotMACV6, wantMACV6)
			}

			// Withdraw IPv4 route and verify its expanded flow disappears atomically.
			store.SetLearnedRoutes([]bgpsession.LearnedRoute{routeV6})
			if err := waitForModuleResult(
				t,
				ctx,
				mod,
				logger,
				requests,
				"withdraw IPv4 return route",
			); err != nil {
				t.Fatalf("reconcile after IPv4 withdrawal: %v", err)
			}

			afterWithdraw := runReconciliationOFCTL(t, settings, "dump-flows")
			if strings.Contains(afterWithdraw, "nw_dst=10.20.0.0/24") {
				t.Fatalf("withdrawn IPv4 flow remained installed:\n%s", afterWithdraw)
			}
			if !strings.Contains(afterWithdraw, "ipv6_dst=2001:db8:20::/48") {
				t.Fatalf("IPv6 flow disappeared after IPv4 withdrawal:\n%s", afterWithdraw)
			}
		},
	)
}

func TestRouteTemplateSteeringCommunityDSCPAndVLAN(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			lanPeerIdx := addRefreshTestVeth(t, "st-lan", "st-lan-p")
			wanAPeerIdx := addRefreshTestVeth(t, "st-wana", "st-wana-p")
			wanBPeerIdx := addRefreshTestVeth(t, "st-wanb", "st-wanb-p")

			settings := reconciliationBridge(t, sw, "br-rt-steer")
			settings.DatapathType = "netdev"
			settings.Ports = []ovsconfig.Port{
				{Name: "st-lan", Type: "system"},
				{Name: "st-wana", Type: "system"},
				{Name: "st-wanb", Type: "system"},
			}
			settings.OpenFlow.Groups = []ovsconfig.Group{
				{
					ID:   1,
					Type: ovsconfig.GroupSelect,
					Buckets: []ovsconfig.Bucket{
						{
							ID:      1,
							Actions: []ovsconfig.Action{{ID: 1, Output: "st-wanb"}},
						},
					},
				},
			}
			settings.OpenFlow.Flows = []ovsconfig.Flow{
				{
					Name:     "community-pin",
					Table:    0,
					Priority: 300,
					ForEachRoute: &ovsconfig.ForEachRoute{
						Family:    ovsconfig.RouteFamilyIPv4,
						Community: "65000:1",
					},
					Match: &ovsconfig.Match{
						InPort:   "st-lan",
						Protocol: ovsconfig.ProtocolIP,
						IPv4Src:  ovsconfig.PlaceholderRoutePrefix,
					},
					Actions: []ovsconfig.Action{{ID: 1, Output: "st-wana"}},
				},
				{
					Name:     "dscp-pin",
					Table:    0,
					Priority: 250,
					Match: &ovsconfig.Match{
						InPort:   "st-lan",
						Protocol: ovsconfig.ProtocolIP,
						IPDSCP:   new(rtTestDSCP),
					},
					Actions: []ovsconfig.Action{{ID: 1, Output: "st-wana"}},
				},
				{
					Name:     "vlan-pin",
					Table:    0,
					Priority: 200,
					Match: &ovsconfig.Match{
						InPort:   "st-lan",
						Protocol: ovsconfig.ProtocolIP,
						VLANID:   new(rtTestVLAN),
					},
					Actions: []ovsconfig.Action{{ID: 1, Output: "st-wana"}},
				},
				{
					Name:     "default-balance",
					Table:    0,
					Priority: 100,
					Match: &ovsconfig.Match{
						InPort:   "st-lan",
						Protocol: ovsconfig.ProtocolIP,
					},
					Actions: []ovsconfig.Action{{ID: 1, Group: new(uint32(1))}},
				},
			}

			store := wanstate.New()
			pinnedRoute := bgpsession.LearnedRoute{
				Family:      bgpsession.LearnedRouteFamilyIPv4,
				Prefix:      netip.MustParsePrefix("10.30.0.0/24"),
				NextHop:     netip.MustParseAddr("10.0.0.2"),
				Communities: []bgpsession.Community{{ASN: 65000, Value: 1}},
			}
			store.SetLearnedRoutes([]bgpsession.LearnedRoute{pinnedRoute})

			mod, logger, requests := startRouteTemplateModule(t, ctx, settings, store, nil)
			waitForModuleApplied(t, ctx, mod, logger, requests, "initial steering rules")

			poll := openOVSReceiveSockets(t, []int{wanAPeerIdx, wanBPeerIdx})
			srcMAC := mustParseTestMAC(t, "02:00:00:00:00:31")
			dstMAC := mustParseTestMAC(t, "02:00:00:00:00:32")
			dstIP := netip.MustParseAddr("198.51.100.88")

			assertOutput := func(label string, srcIP netip.Addr, dscp uint8, vlan uint16, want int) {
				t.Helper()
				frame := buildOVSTestFrame(t, srcMAC, dstMAC, srcIP, dstIP, dscp, vlan)
				etherType := uint16(unix.ETH_P_IP)
				if vlan > 0 {
					etherType = unix.ETH_P_8021Q
				}
				sendOVSFrame(t, lanPeerIdx, frame, etherType)
				got, _ := receiveOVSFrame(t, ctx, poll, srcIP, dstIP)
				if got != want {
					t.Fatalf("%s: received on port index %d, want %d", label, got, want)
				}
			}

			assertOutput("community pin", netip.MustParseAddr("10.30.0.5"), 0, 0, 0)
			assertOutput("DSCP 10 steering", netip.MustParseAddr("10.40.0.5"), rtTestDSCP, 0, 0)
			assertOutput("VLAN 100 steering", netip.MustParseAddr("10.40.0.6"), 0, rtTestVLAN, 0)
			assertOutput("default balancer", netip.MustParseAddr("10.40.0.7"), 0, 0, 1)

			// Remove community 65000:1 -> 10.30.0.0/24 falls back to default balancer (st-wanb).
			pinnedRoute.Communities = nil
			store.SetLearnedRoutes([]bgpsession.LearnedRoute{pinnedRoute})
			if err := waitForModuleResult(
				t,
				ctx,
				mod,
				logger,
				requests,
				"remove community pin",
			); err != nil {
				t.Fatalf("reconcile after community removal: %v", err)
			}

			runCommandWithTimeout(t, ctx, "ovs-appctl", "-t", "ovs-vswitchd", "revalidator/wait")

			assertOutput("community fallback", netip.MustParseAddr("10.30.0.8"), 0, 0, 1)
		},
	)
}

func TestRouteTemplateDuplicateClaimConflictAlert(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx := t.Context()
			settings := reconciliationBridge(t, sw, "br-rt-conflict")
			settings.DatapathType = "netdev"
			settings.OpenFlow.Flows = []ovsconfig.Flow{
				{
					Name:     "static-keep",
					Table:    0,
					Priority: 50,
					Match:    &ovsconfig.Match{InPort: "LOCAL"},
					Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
				},
				{
					Name:     "inbound-dnat",
					Table:    0,
					Priority: 200,
					ForEachRoute: &ovsconfig.ForEachRoute{
						Family:    ovsconfig.RouteFamilyIPv4,
						Community: "65000:211",
					},
					Match: &ovsconfig.Match{
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  "203.0.113.10",
					},
					Actions: []ovsconfig.Action{
						{
							ID: 1,
							CT: &ovsconfig.CTAction{
								Commit: true,
								NAT: &ovsconfig.CTNAT{
									Direction: "dst",
									Address:   ovsconfig.PlaceholderRouteAddr,
								},
							},
						},
						{ID: 2, Output: "LOCAL"},
					},
				},
			}

			routeA := bgpsession.LearnedRoute{
				Family:      bgpsession.LearnedRouteFamilyIPv4,
				Prefix:      netip.MustParsePrefix("10.1.0.10/32"),
				NextHop:     netip.MustParseAddr("10.0.0.2"),
				Communities: []bgpsession.Community{{ASN: 65000, Value: 211}},
			}
			routeB := bgpsession.LearnedRoute{
				Family:      bgpsession.LearnedRouteFamilyIPv4,
				Prefix:      netip.MustParsePrefix("10.2.0.20/32"),
				NextHop:     netip.MustParseAddr("10.0.0.3"),
				Communities: []bgpsession.Community{{ASN: 65000, Value: 211}},
			}

			store := wanstate.New()
			store.SetLearnedRoutes([]bgpsession.LearnedRoute{routeA, routeB})

			recorder := new(ovsAlertRecorder)
			mod, logger, requests := startRouteTemplateModule(t, ctx, settings, store, recorder)
			waitForModuleApplied(t, ctx, mod, logger, requests, "duplicate-claim conflict")

			flows := runReconciliationOFCTL(t, settings, "dump-flows")
			if !strings.Contains(flows, "priority=50,") {
				t.Fatalf("static-keep flow missing during conflict:\n%s", flows)
			}
			if strings.Contains(flows, "priority=200,") {
				t.Fatalf("colliding DNAT flows were installed during conflict:\n%s", flows)
			}

			mod.EvaluateAlerts(ctx, logger, time.Now())
			if !recorder.Active(ovsRouteConflictAlertKind, settings.Bridge) {
				t.Fatalf(
					"expected %s alert active for %s during duplicate-claim conflict",
					ovsRouteConflictAlertKind,
					settings.Bridge,
				)
			}

			// Withdraw second claim -> single DNAT flow installs and alert clears.
			store.SetLearnedRoutes([]bgpsession.LearnedRoute{routeA})
			if err := waitForModuleResult(
				t,
				ctx,
				mod,
				logger,
				requests,
				"resolve duplicate-claim conflict",
			); err != nil {
				t.Fatalf("reconcile after conflict cleared: %v", err)
			}

			resolvedFlows := runReconciliationOFCTL(t, settings, "dump-flows")
			if !strings.Contains(resolvedFlows, "priority=200,") ||
				!strings.Contains(resolvedFlows, "nat(dst=10.1.0.10)") {
				t.Fatalf("expected resolved DNAT flow after conflict cleared:\n%s", resolvedFlows)
			}

			mod.EvaluateAlerts(ctx, logger, time.Now())
			if recorder.Active(ovsRouteConflictAlertKind, settings.Bridge) {
				t.Fatalf(
					"expected %s alert cleared for %s after conflict resolved",
					ovsRouteConflictAlertKind,
					settings.Bridge,
				)
			}
		},
	)
}
