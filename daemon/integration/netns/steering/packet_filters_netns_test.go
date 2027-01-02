//go:build netns

package steering

// Packet tests in this file verify kernel inet mwan_steer filter rules inside
// an isolated Linux network namespace with real veth pairs, policy routing
// tables, and 802.1Q VLAN subinterfaces.
//
// Example: announcing 10.21.0.0/24 with community 65000:1 in wanstate.Store
// installs a source-prefix mark rule that forwards packets out wan-a; dropping
// 65000:1 removes that rule and forwards new flows out default balancer wan-b.

import (
	"context"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/bgpsession"
	"goodkind.io/mwan/core/controller"
	kernelsteering "goodkind.io/mwan/core/kernel/steering"
	"goodkind.io/mwan/core/wanstate"
)

const (
	filterVLANID   uint16 = 100
	filterDSCPPin  uint8  = 10
	filterDSCPZero uint8  = 0
)

type filterTestEnv struct {
	ctx         context.Context
	lan         netlink.Link
	client      netlink.Link
	wanA        netlink.Link
	peerA       netlink.Link
	wanB        netlink.Link
	peerB       netlink.Link
	destination netip.Addr
	store       *wanstate.Store
	poll        []unix.PollFd
	protocol    uint16
}

func setupFilterTestEnv(t *testing.T, family int) *filterTestEnv {
	t.Helper()

	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)

	previous, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = previous.Close() })

	current, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if setErr := netns.Set(previous); setErr != nil {
			t.Error(setErr)
		}
		_ = current.Close()
	})

	deadline, present := t.Deadline()
	if !present {
		t.Fatal("filter packet proof requires a test deadline")
	}
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	t.Cleanup(cancel)

	for path, value := range map[string]string{
		"/proc/sys/net/ipv4/conf/all/rp_filter":     "0",
		"/proc/sys/net/ipv4/conf/default/rp_filter": "0",
		"/proc/sys/net/ipv4/ip_forward":             "1",
		"/proc/sys/net/ipv6/conf/all/forwarding":    "1",
	} {
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	lan, client := hairpinVeth(t, "lan0", "client0")
	wanA, peerA := hairpinVeth(t, "wan-a", "peer-a")
	wanB, peerB := hairpinVeth(t, "wan-b", "peer-b")

	destination := netip.MustParseAddr("198.51.100.8")
	protocol := uint16(unix.ETH_P_IP)
	if family == unix.AF_INET6 {
		destination = netip.MustParseAddr("2001:db8:2::8")
		protocol = unix.ETH_P_IPV6
		addInternalIPv6Route(t, lan, netip.MustParsePrefix("fd00:21::/48"))
	}

	markProofRoutes(
		t,
		family,
		destination,
		[]netlink.Link{wanA, wanB},
		[]netlink.Link{peerA, peerB},
	)
	markProofSaveMark(t)

	store := wanstate.New()
	store.SetRouting(
		1,
		map[string]wanstate.MemberRouting{
			"wan-a": {Carrying: true, SelectionEnabled: true, V4Ready: true, V6Ready: true},
			"wan-b": {Carrying: true, SelectionEnabled: true, V4Ready: true, V6Ready: true},
		},
	)
	translation := wanstate.MemberTranslation{
		V4: wanstate.FamilyTranslation{Mode: "native", Ready: true},
		V6: wanstate.FamilyTranslation{Mode: "native", Ready: true},
	}
	store.SetTranslation(map[string]wanstate.MemberTranslation{
		"wan-a": translation,
		"wan-b": translation,
	})

	poll := openFilterPollSockets(t, []netlink.Link{peerA, peerB}, protocol)

	return &filterTestEnv{
		ctx:         ctx,
		lan:         lan,
		client:      client,
		wanA:        wanA,
		peerA:       peerA,
		wanB:        wanB,
		peerB:       peerB,
		destination: destination,
		store:       store,
		poll:        poll,
		protocol:    protocol,
	}
}

func addInternalIPv6Route(t *testing.T, link netlink.Link, prefix netip.Prefix) {
	t.Helper()

	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst: &net.IPNet{
			IP:   prefix.Addr().AsSlice(),
			Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()),
		},
	}); err != nil {
		t.Fatalf("add internal IPv6 route %s on %s: %v", prefix, link.Attrs().Name, err)
	}
}

func openFilterPollSockets(t *testing.T, peers []netlink.Link, protocol uint16) []unix.PollFd {
	t.Helper()

	poll := make([]unix.PollFd, len(peers))
	for index, peer := range peers {
		socket, err := unix.Socket(
			unix.AF_PACKET,
			unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC,
			int(hairpinNetworkShort(protocol)),
		)
		if err != nil {
			t.Fatal(err)
		}
		if socket > math.MaxInt32 {
			_ = unix.Close(socket)
			t.Fatal("packet socket descriptor exceeds poll width")
		}
		t.Cleanup(func() { _ = unix.Close(socket) })
		if err := unix.Bind(
			socket,
			&unix.SockaddrLinklayer{
				Ifindex:  peer.Attrs().Index,
				Protocol: hairpinNetworkShort(protocol),
			},
		); err != nil {
			t.Fatal(err)
		}
		poll[index] = unix.PollFd{Fd: int32(socket), Events: unix.POLLIN}
	}

	return poll
}

func (e *filterTestEnv) newModule(
	t *testing.T,
	internalIfaces []string,
	policies []kernelsteering.FilterPolicy,
) *kernelsteering.Module {
	t.Helper()

	e.store.SetHealth(map[string]wanstate.MemberHealth{
		"wan-a": {Verdict: wanstate.HealthHealthy},
		"wan-b": {Verdict: wanstate.HealthHealthy},
	})

	cfg := kernelsteering.Config{
		InternalInterfaces: internalIfaces,
		InternalNetworksV4: []string{"10.21.0.0/16"},
		HashMode:           string(kernelsteering.HashModeSource),
		Members: []kernelsteering.Member{
			{
				WANRef: controller.WANRef{Name: "wan-a", Iface: e.wanA.Attrs().Name},
				Mark:   markProofFirstMark,
				Tier:   2,
				Weight: 1,
			},
			{
				WANRef: controller.WANRef{Name: "wan-b", Iface: e.wanB.Attrs().Name},
				Mark:   markProofSecondMark,
				Tier:   1,
				Weight: 1,
			},
		},
		FilterPolicies: policies,
	}

	mod, err := kernelsteering.New(cfg, newTestSteeringBackend())
	if err != nil {
		t.Fatal(err)
	}

	monitorCtx, stop := context.WithCancel(e.ctx)
	err = mod.Init(monitorCtx, &controller.Env{Log: slog.Default(), LiveState: e.store})
	stop()
	if err != nil {
		t.Fatal(err)
	}

	return mod
}

func (e *filterTestEnv) sendAndReceiveProvider(
	t *testing.T,
	source netip.Addr,
	dscp uint8,
	vlanID uint16,
) int {
	t.Helper()

	senderSocket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(senderSocket) }()

	frame := filterProofFrame(
		t,
		e.lan.Attrs().HardwareAddr,
		e.client.Attrs().HardwareAddr,
		source,
		e.destination,
		dscp,
		vlanID,
	)

	sendProto := e.protocol
	if vlanID > 0 {
		sendProto = unix.ETH_P_8021Q
	}
	if err := unix.Sendto(
		senderSocket,
		frame,
		0,
		&unix.SockaddrLinklayer{
			Ifindex:  e.client.Attrs().Index,
			Protocol: hairpinNetworkShort(sendProto),
		},
	); err != nil {
		t.Fatal(err)
	}

	receiveCtx, cancel := context.WithTimeout(e.ctx, 3*time.Second)
	defer cancel()

	return markProofReceive(t, receiveCtx, e.poll, source, e.destination)
}

func filterProofFrame(
	t *testing.T,
	dstMAC net.HardwareAddr,
	srcMAC net.HardwareAddr,
	source netip.Addr,
	destination netip.Addr,
	dscp uint8,
	vlanID uint16,
) []byte {
	t.Helper()

	etherType := layers.EthernetTypeIPv4
	var network gopacket.NetworkLayer
	var serialized gopacket.SerializableLayer
	if source.Is4() {
		ipv4 := &layers.IPv4{
			Version:  4,
			IHL:      5,
			TOS:      dscp << 2,
			TTL:      64,
			SrcIP:    source.AsSlice(),
			DstIP:    destination.AsSlice(),
			Protocol: layers.IPProtocolUDP,
		}
		network, serialized = ipv4, ipv4
	} else {
		etherType = layers.EthernetTypeIPv6
		ipv6 := &layers.IPv6{
			Version:      6,
			TrafficClass: dscp << 2,
			HopLimit:     64,
			SrcIP:        source.AsSlice(),
			DstIP:        destination.AsSlice(),
			NextHeader:   layers.IPProtocolUDP,
		}
		network, serialized = ipv6, ipv6
	}

	udp := &layers.UDP{SrcPort: markProofSourcePort, DstPort: markProofDestPort}
	if err := udp.SetNetworkLayerForChecksum(network); err != nil {
		t.Fatal(err)
	}

	ethernet := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: etherType,
	}

	packetLayers := make([]gopacket.SerializableLayer, 0, 5)
	if vlanID > 0 {
		ethernet.EthernetType = layers.EthernetTypeDot1Q
		packetLayers = append(
			packetLayers,
			ethernet,
			&layers.Dot1Q{
				VLANIdentifier: vlanID,
				Type:           etherType,
			},
			serialized,
			udp,
			gopacket.Payload("steering filter"),
		)
	} else {
		packetLayers = append(
			packetLayers,
			ethernet,
			serialized,
			udp,
			gopacket.Payload("steering filter"),
		)
	}

	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(
		buffer,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		packetLayers...,
	); err != nil {
		t.Fatal(err)
	}

	return buffer.Bytes()
}

func TestFilterCommunityPinningAndFallback(t *testing.T) {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		t.Run(
			strconv.Itoa(family),
			func(t *testing.T) {
				env := setupFilterTestEnv(t, family)
				mod := env.newModule(
					t,
					[]string{env.lan.Attrs().Name},
					[]kernelsteering.FilterPolicy{
						{
							Name:         "pin-community",
							ConnectionID: "wan-a",
							Community:    "65000:1",
						},
					},
				)

				// Baseline without matching learned route installs only default balancer rules.
				if err := mod.Reconcile(env.ctx, slog.Default()); err != nil {
					t.Fatalf("baseline Reconcile: %v", err)
				}
				baselineRules := listedSteeringRules(t)

				route := bgpsession.LearnedRoute{
					Family:      bgpsession.LearnedRouteFamilyIPv4,
					Prefix:      netip.MustParsePrefix("10.21.1.0/24"),
					Communities: []bgpsession.Community{{ASN: 65000, Value: 1}},
				}
				pinnedSrc := netip.MustParseAddr("10.21.1.10")
				fallbackSrc := netip.MustParseAddr("10.21.1.11")
				if family == unix.AF_INET6 {
					route.Family = bgpsession.LearnedRouteFamilyIPv6
					route.Prefix = netip.MustParsePrefix("fd00:21:0:1::/64")
					pinnedSrc = netip.MustParseAddr("fd00:21:0:1::10")
					fallbackSrc = netip.MustParseAddr("fd00:21:0:1::11")
				}

				env.store.SetLearnedRoutes([]bgpsession.LearnedRoute{route})
				if err := mod.Reconcile(env.ctx, slog.Default()); err != nil {
					t.Fatalf("pinned Reconcile: %v", err)
				}
				if got := listedSteeringRules(t); got != baselineRules+1 {
					t.Fatalf("nft rules with community pin = %d, want %d", got, baselineRules+1)
				}

				if provider := env.sendAndReceiveProvider(
					t,
					pinnedSrc,
					filterDSCPZero,
					0,
				); provider != 0 {
					t.Fatalf("community-pinned packet exited provider %d, want 0 (wan-a)", provider)
				}

				// Drop community 65000:1 -> filter rule disappears and new flow uses default wan-b.
				route.Communities = nil
				env.store.SetLearnedRoutes([]bgpsession.LearnedRoute{route})
				if err := mod.Reconcile(env.ctx, slog.Default()); err != nil {
					t.Fatalf("fallback Reconcile: %v", err)
				}
				if got := listedSteeringRules(t); got != baselineRules {
					t.Fatalf("nft rules after community removal = %d, want %d", got, baselineRules)
				}

				if provider := env.sendAndReceiveProvider(
					t,
					fallbackSrc,
					filterDSCPZero,
					0,
				); provider != 1 {
					t.Fatalf("fallback packet exited provider %d, want 1 (wan-b)", provider)
				}
			},
		)
	}
}

func TestFilterDSCPPerFlowSteering(t *testing.T) {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		t.Run(
			strconv.Itoa(family),
			func(t *testing.T) {
				env := setupFilterTestEnv(t, family)
				dscp := filterDSCPPin
				mod := env.newModule(
					t,
					[]string{env.lan.Attrs().Name},
					[]kernelsteering.FilterPolicy{
						{
							Name:         "pin-dscp-10",
							ConnectionID: "wan-a",
							DSCP:         &dscp,
						},
					},
				)
				if err := mod.Reconcile(env.ctx, slog.Default()); err != nil {
					t.Fatalf("Reconcile: %v", err)
				}

				dscpSrc := netip.MustParseAddr("10.21.2.10")
				defaultSrc := netip.MustParseAddr("10.21.2.11")
				if family == unix.AF_INET6 {
					dscpSrc = netip.MustParseAddr("fd00:21:0:2::10")
					defaultSrc = netip.MustParseAddr("fd00:21:0:2::11")
				}

				if provider := env.sendAndReceiveProvider(
					t,
					dscpSrc,
					filterDSCPPin,
					0,
				); provider != 0 {
					t.Fatalf(
						"DSCP %d packet exited provider %d, want 0 (wan-a)",
						filterDSCPPin,
						provider,
					)
				}

				if provider := env.sendAndReceiveProvider(
					t,
					defaultSrc,
					filterDSCPZero,
					0,
				); provider != 1 {
					t.Fatalf("DSCP 0 packet exited provider %d, want 1 (wan-b)", provider)
				}
			},
		)
	}
}

func TestFilterVLANInInterfaceSteering(t *testing.T) {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		t.Run(
			strconv.Itoa(family),
			func(t *testing.T) {
				env := setupFilterTestEnv(t, family)

				vlanLink := &netlink.Vlan{
					LinkAttrs: netlink.LinkAttrs{
						Name:        "lan0.100",
						ParentIndex: env.lan.Attrs().Index,
					},
					VlanId: int(filterVLANID),
				}
				if err := netlink.LinkAdd(vlanLink); err != nil {
					t.Fatalf("add VLAN subinterface lan0.100: %v", err)
				}
				vlan, err := netlink.LinkByName("lan0.100")
				if err != nil {
					t.Fatalf("lookup lan0.100: %v", err)
				}
				if err := netlink.LinkSetUp(vlan); err != nil {
					t.Fatalf("bring up lan0.100: %v", err)
				}

				if family == unix.AF_INET6 {
					addInternalIPv6Route(t, vlan, netip.MustParsePrefix("fd00:22::/48"))
				}

				mod := env.newModule(
					t,
					[]string{env.lan.Attrs().Name, vlan.Attrs().Name},
					[]kernelsteering.FilterPolicy{
						{
							Name:         "pin-vlan-100",
							ConnectionID: "wan-a",
							InInterface:  vlan.Attrs().Name,
						},
					},
				)
				if err := mod.Reconcile(env.ctx, slog.Default()); err != nil {
					t.Fatalf("Reconcile: %v", err)
				}

				vlanSrc := netip.MustParseAddr("10.21.3.10")
				untaggedSrc := netip.MustParseAddr("10.21.3.11")
				if family == unix.AF_INET6 {
					vlanSrc = netip.MustParseAddr("fd00:22::10")
					untaggedSrc = netip.MustParseAddr("fd00:21::11")
				}

				if provider := env.sendAndReceiveProvider(
					t,
					vlanSrc,
					filterDSCPZero,
					filterVLANID,
				); provider != 0 {
					t.Fatalf(
						"VLAN %d packet exited provider %d, want 0 (wan-a)",
						filterVLANID,
						provider,
					)
				}

				if provider := env.sendAndReceiveProvider(
					t,
					untaggedSrc,
					filterDSCPZero,
					0,
				); provider != 1 {
					t.Fatalf("untagged packet exited provider %d, want 1 (wan-b)", provider)
				}
			},
		)
	}
}
