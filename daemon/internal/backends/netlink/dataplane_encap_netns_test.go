//go:build netns

package netlink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/core/netstate"

	"github.com/mdlayher/packet"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/interfaceintent"
)

func TestOwnedTunnelsExchangeRemoteEndpoints(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	addTunnelUnderlay(t, tunnelUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	underlay := externalConnection(tunnelUnderlayName)
	const secondName, secondRemote = "mwan6in4b", "198.51.100.7"
	reconcileBoth := func(firstRemote string, otherRemote string) map[string]netstate.OwnedLinkResult {
		results, err := reconciler.Reconcile(
			t.Context(),
			tunnelTestLog(),
			[]interfaceintent.Connection{
				underlay,
				tunnelConnection(tunnelUnderlayName, firstRemote, nil, nil),
				namedTunnelConnection(secondName, tunnelUnderlayName, otherRemote, nil, nil),
			},
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		byName := make(map[string]netstate.OwnedLinkResult, len(results))
		for _, result := range results {
			byName[result.Name] = result
		}
		return byName
	}
	created := reconcileBoth(tunnelRemoteOuter, secondRemote)
	requireTunnelReady(t, created[tunnelName])
	requireTunnelReady(t, created[secondName])
	secondIndex := tunnelDevice(t, secondName).Attrs().Index

	firstPass := reconcileBoth(secondRemote, tunnelRemoteOuter)

	if result := firstPass[tunnelName]; result.Status != netstate.OwnedLinkWaiting ||
		result.Operation != "wait-for-tunnel" ||
		result.Err == nil ||
		!strings.Contains(result.Err.Error(), secondName) {
		t.Fatalf("first exchange pass result for %s = %+v", tunnelName, result)
	}
	requireTunnelReady(t, firstPass[secondName])
	second := tunnelDevice(t, secondName)
	if !second.Remote.Equal(net.ParseIP(tunnelRemoteOuter)) || second.Attrs().Index != secondIndex {
		t.Fatalf(
			"%s after the first pass: remote=%s index=%d, want remote=%s index=%d",
			secondName,
			second.Remote,
			second.Attrs().Index,
			tunnelRemoteOuter,
			secondIndex,
		)
	}

	secondPass := reconcileBoth(secondRemote, tunnelRemoteOuter)

	requireTunnelReady(t, secondPass[tunnelName])
	requireTunnelReady(t, secondPass[secondName])
	if first := tunnelDevice(t, tunnelName); !first.Remote.Equal(net.ParseIP(secondRemote)) {
		t.Fatalf(
			"%s remote after the exchange = %s, want %s",
			tunnelName,
			first.Remote,
			secondRemote,
		)
	}
	if second := tunnelDevice(t, secondName); second.Attrs().Index != secondIndex {
		t.Fatalf(
			"%s index after the exchange = %d, want %d",
			secondName,
			second.Attrs().Index,
			secondIndex,
		)
	}
}

func TestOwnedTunnelKeepsDeviceWhenUnrecordedTunnelHasEndpoints(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlayLink := addTunnelUnderlay(t, tunnelUnderlayName)
	statePath := filepath.Join(t.TempDir(), "links.json")
	reconciler := newTunnelReconciler(t, statePath)
	underlay := externalConnection(tunnelUnderlayName)
	original := tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, nil)
	requireTunnelReady(t, reconcileTunnel(t, reconciler, underlay, original))
	created := tunnelDevice(t, tunnelName)
	foreign := netlink.NewLinkAttrs()
	foreign.Name = "foreign-sit"
	if err := netlink.LinkAdd(&netlink.Sittun{
		LinkAttrs: foreign,
		Link:      uint32(underlayLink.Attrs().Index),
		Proto:     unix.IPPROTO_IPV6,
		Local:     net.ParseIP(tunnelLocalOuter),
		Remote:    net.ParseIP("198.51.100.9"),
	}); err != nil {
		t.Fatalf("create unrecorded sit device: %v", err)
	}

	result := reconcileTunnel(
		t,
		reconciler,
		underlay,
		tunnelConnection(tunnelUnderlayName, "198.51.100.9", nil, nil),
	)

	if result.Status != netstate.OwnedLinkFailed || !errors.Is(result.Err, unix.EEXIST) {
		t.Fatalf("result with the endpoints on an unrecorded device = %+v", result)
	}
	kept := tunnelDevice(t, tunnelName)
	if kept.Attrs().Index != created.Attrs().Index ||
		!kept.Remote.Equal(net.ParseIP(tunnelRemoteOuter)) {
		t.Fatalf(
			"failed update changed the device: index %d became %d, remote %s",
			created.Attrs().Index,
			kept.Attrs().Index,
			kept.Remote,
		)
	}
	// A restarted link manager adopts the device only with the journal record of the device.
	restarted := reconcileTunnel(t, newTunnelReconciler(t, statePath), underlay, original)
	requireTunnelReady(t, restarted)
	if restarted.Operation != "reconcile" || restarted.IfIndex != created.Attrs().Index {
		t.Fatalf(
			"restart after the failed update = %+v, want adoption of index %d",
			restarted,
			created.Attrs().Index,
		)
	}
}

func TestOwnedTunnelRejectsForeignDeviceWithTemporaryName(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlayLink := addTunnelUnderlay(t, tunnelUnderlayName)
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	// An interrupted creation writes the configured tunnel's reservation to the journal file.
	const temporaryName = "mw-foreign"
	reservation := fmt.Sprintf(
		`{"virtuals":{%q:{"boot_id":%q,"connection_id":%q,`+
			`"alias":"mwan-link:%s:reserved-token","temp_name":%q,"name":%q,"kind":"tunnel",`+
			`"parent_index":%d,"complete":false,"tunnel_protocol":"6in4","tunnel_remote":%q,"tunnel_local":%q}},`+
			`"memberships":{}}`,
		tunnelName,
		strings.TrimSpace(string(bootID)),
		tunnelName,
		tunnelName,
		temporaryName,
		tunnelName,
		underlayLink.Attrs().Index,
		tunnelRemoteOuter,
		tunnelLocalOuter,
	)
	statePath := filepath.Join(t.TempDir(), "links.json")
	if err := os.WriteFile(statePath, []byte(reservation), 0o600); err != nil {
		t.Fatal(err)
	}
	reconciler := newTunnelReconciler(t, statePath)
	foreign := netlink.NewLinkAttrs()
	foreign.Name = temporaryName
	if err := netlink.LinkAdd(&netlink.Sittun{
		LinkAttrs: foreign,
		Link:      uint32(underlayLink.Attrs().Index),
		Proto:     unix.IPPROTO_IPV6,
		Local:     net.ParseIP(tunnelLocalOuter),
		Remote:    net.ParseIP("198.51.100.9"),
	}); err != nil {
		t.Fatalf("create the foreign sit device: %v", err)
	}
	created := tunnelDevice(t, temporaryName)

	result := reconcileTunnel(
		t,
		reconciler,
		externalConnection(tunnelUnderlayName),
		tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, nil),
	)

	if result.Status != netstate.OwnedLinkFailed || result.Err == nil ||
		!strings.Contains(result.Err.Error(), "wrong tunnel identity") {
		t.Fatalf("result with a foreign device at the temporary name = %+v", result)
	}
	kept := tunnelDevice(t, temporaryName)
	if kept.Attrs().Index != created.Attrs().Index || kept.Attrs().Alias != "" ||
		!kept.Remote.Equal(net.ParseIP("198.51.100.9")) {
		t.Fatalf(
			"foreign device changed: index %d became %d, alias %q, remote %s",
			created.Attrs().Index,
			kept.Attrs().Index,
			kept.Attrs().Alias,
			kept.Remote,
		)
	}
	if _, err := netlink.LinkByName(tunnelName); !IsLinkNotFound(err) {
		t.Fatalf("a device has the configured tunnel name: %v", err)
	}
}

const dadFailureChildEnv = "MWAN_DAD_FAILURE_TEST_CHILD"

func TestMonitorReportsDADFailedAddress(t *testing.T) {
	if os.Getenv(dadFailureChildEnv) == "1" {
		runMonitorDADFailureChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("network namespace requires root")
	}
	child := exec.Command(os.Args[0], "-test.run=^TestMonitorReportsDADFailedAddress$")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), dadFailureChildEnv+"=1")
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated DAD failure test: %v: %s", err, output)
	}
}

func runMonitorDADFailureChild(t *testing.T) {
	const clientName = "dad-client"
	const routerName = "dad-router"
	const cidr = "2001:db8:523::d/128"
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{
			Name:         clientName,
			HardwareAddr: net.HardwareAddr{0x02, 0, 0x5e, 0, 0x05, 0x24},
		},
		PeerName: routerName,
	}); err != nil {
		t.Fatal(err)
	}
	client, err := netlink.LinkByName(clientName)
	if err != nil {
		t.Fatal(err)
	}
	router, err := netlink.LinkByName(routerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/"+clientName+"/dad_transmits",
		[]byte("1"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(router); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(client); err != nil {
		t.Fatal(err)
	}
	waitRALinkLocal(t, router)
	waitRALinkLocal(t, client)

	routerAddress, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatal(err)
	}
	routerAddress.Flags = netstate.IFAFNoDAD
	if err := netlink.AddrAdd(router, routerAddress); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	monitor := NewMonitor(ctx, logger, MonitorConfig{Iface: clientName})
	waitObservedSnapshot(
		t,
		monitor.Events,
		func(snapshot *netstate.Snapshot) bool {
			return snapshot.IfIndex == client.Attrs().Index
		},
	)
	clientAddress, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(client, clientAddress); err != nil {
		t.Fatal(err)
	}

	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	var kernelFailed, eventFailed bool
	for !kernelFailed || !eventFailed {
		select {
		case event := <-monitor.Events:
			if event.Kind != netstate.EvAddrAdded || event.CIDR != cidr {
				continue
			}
			if event.Family != "inet6" || event.IfIndex != client.Attrs().Index {
				t.Fatalf("DAD address identity = %+v", event)
			}
			if event.Flags&netstate.IFAFDADFailed != 0 {
				if event.Flags&netstate.IFAFTentative == 0 {
					t.Fatalf("failed DAD address appeared usable in event: %+v", event)
				}
				eventFailed = true
			}
		case <-tick.C:
			address, exists := raKernelAddress(t, client, cidr)
			if exists && address.Flags&netstate.IFAFDADFailed != 0 {
				if address.Flags&netstate.IFAFTentative == 0 {
					t.Fatalf("failed DAD address appeared usable in kernel: %+v", address)
				}
				kernelFailed = true
			}
		case <-deadline.C:
			t.Fatalf(
				"DAD failure not observed: kernel=%t monitor_event=%t",
				kernelFailed,
				eventFailed,
			)
		}
	}
	snapshot := raFreshSnapshot(t, logger, clientName)
	address := raSnapshotAddress(t, snapshot, cidr)
	if address.Flags&(netstate.IFAFDADFailed|netstate.IFAFTentative) != netstate.IFAFDADFailed|netstate.IFAFTentative {
		t.Fatalf("failed DAD address appeared usable in snapshot: %+v", address)
	}
}

type outerPacket struct {
	source      string
	destination string
	protocol    int
	innerSource string
	innerTarget string
}

func captureOuterPackets(
	t *testing.T,
	capture *packet.Conn,
	complete func([]outerPacket) bool,
) []outerPacket {
	t.Helper()
	if err := capture.SetReadDeadline(time.Now().Add(tunnelCaptureWindow)); err != nil {
		t.Fatal(err)
	}
	var packets []outerPacket
	buffer := make([]byte, 65536)
	for !complete(packets) {
		length, _, err := capture.ReadFrom(buffer)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return packets
		}
		if err != nil {
			t.Fatalf("read captured packet: %v", err)
		}
		if length == 0 || buffer[0]>>4 != ipv4.Version {
			continue
		}
		outer, err := ipv4.ParseHeader(buffer[:length])
		if err != nil {
			t.Fatalf("parse captured IPv4 header: %v", err)
		}
		captured := outerPacket{
			source:      outer.Src.String(),
			destination: outer.Dst.String(),
			protocol:    outer.Protocol,
		}
		if outer.Protocol == unix.IPPROTO_IPV6 {
			inner, err := ipv6.ParseHeader(buffer[outer.Len:length])
			if err != nil {
				t.Fatalf("parse encapsulated IPv6 header: %v", err)
			}
			captured.innerSource, captured.innerTarget = inner.Src.String(), inner.Dst.String()
		}
		packets = append(packets, captured)
	}
	return packets
}

func exchangeOverTunnel(
	t *testing.T,
	listenerNamespace netns.NsHandle,
	listenAddress string,
	dialerNamespace netns.NsHandle,
	home netns.NsHandle,
) {
	t.Helper()
	if err := netns.Set(listenerNamespace); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp6", net.JoinHostPort(listenAddress, "0"))
	if err != nil {
		t.Fatalf("listen on %s: %v", listenAddress, err)
	}
	defer listener.Close()
	served := make(chan error, 1)
	go func() {
		accepted, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer accepted.Close()
		request := make([]byte, len("request"))
		if _, err := io.ReadFull(accepted, request); err != nil {
			served <- err
			return
		}
		_, err = accepted.Write([]byte("reply"))
		served <- err
	}()
	if err := netns.Set(dialerNamespace); err != nil {
		t.Fatal(err)
	}
	dialed, err := net.DialTimeout("tcp6", listener.Addr().String(), tunnelCaptureWindow)
	if restoreErr := netns.Set(home); restoreErr != nil {
		t.Fatal(restoreErr)
	}
	if err != nil {
		t.Fatalf("dial %s through the tunnel: %v", listener.Addr(), err)
	}
	defer dialed.Close()
	if err := dialed.SetDeadline(time.Now().Add(tunnelCaptureWindow)); err != nil {
		t.Fatal(err)
	}
	if _, err := dialed.Write([]byte("request")); err != nil {
		t.Fatalf("send through the tunnel: %v", err)
	}
	reply := make([]byte, len("reply"))
	if _, err := io.ReadFull(dialed, reply); err != nil || string(reply) != "reply" {
		t.Fatalf("reply through the tunnel = %q, err = %v", reply, err)
	}
	if err := <-served; err != nil {
		t.Fatalf("serve through the tunnel: %v", err)
	}
}

func TestOwnedTunnelCarriesIPv6InsideIPv4(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	// The namespace switches below apply to the calling thread only.
	runtime.LockOSThread()
	home, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	peerNamespace, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := netns.Set(home); err != nil {
		t.Fatal(err)
	}
	veth := &netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: tunnelUnderlayName},
		PeerName:      "tun-peer",
		PeerNamespace: netlink.NsFd(int(peerNamespace)),
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	underlay, err := netlink.LinkByName(tunnelUnderlayName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(underlay, mustTunnelAddress(t, tunnelLocalOuter+"/30")); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(underlay); err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.NewHandleAt(peerNamespace)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peerUnderlay, err := peer.LinkByName("tun-peer")
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.AddrAdd(
		peerUnderlay,
		mustTunnelAddress(t, tunnelRemoteOuter+"/30"),
	); err != nil {
		t.Fatal(err)
	}
	if err := peer.LinkSetUp(peerUnderlay); err != nil {
		t.Fatal(err)
	}
	peerAttrs := netlink.NewLinkAttrs()
	peerAttrs.Name = "peer6in4"
	peerTunnel := &netlink.Sittun{
		LinkAttrs: peerAttrs,
		Link:      uint32(peerUnderlay.Attrs().Index),
		Proto:     unix.IPPROTO_IPV6,
		Local:     net.ParseIP(tunnelRemoteOuter),
		Remote:    net.ParseIP(tunnelLocalOuter),
	}
	if err := peer.LinkAdd(peerTunnel); err != nil {
		t.Fatalf("create the peer sit device: %v", err)
	}
	peerDevice, err := peer.LinkByName("peer6in4")
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.AddrAdd(peerDevice, mustTunnelAddress(t, tunnelRemoteInner+"/64")); err != nil {
		t.Fatal(err)
	}
	if err := peer.LinkSetUp(peerDevice); err != nil {
		t.Fatal(err)
	}

	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	requireTunnelReady(
		t,
		reconcileTunnel(
			t,
			reconciler,
			externalConnection(tunnelUnderlayName),
			tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, new(uint8(64)), nil),
		),
	)
	if err := netlink.AddrAdd(
		tunnelDevice(t, tunnelName),
		mustTunnelAddress(t, tunnelLocalInner+"/64"),
	); err != nil {
		t.Fatal(err)
	}

	underlayInterface, err := net.InterfaceByName(tunnelUnderlayName)
	if err != nil {
		t.Fatal(err)
	}
	// The kernel delivers transmitted packets only to sockets that receive every protocol.
	capture, err := packet.Listen(underlayInterface, packet.Datagram, unix.ETH_P_ALL, nil)
	if err != nil {
		t.Fatalf("open the underlay capture: %v", err)
	}
	defer capture.Close()

	exchangeOverTunnel(t, peerNamespace, tunnelRemoteInner, home, home)
	exchangeOverTunnel(t, home, tunnelLocalInner, peerNamespace, home)

	sawOutbound := func(captured outerPacket) bool {
		return captured.source == tunnelLocalOuter && captured.destination == tunnelRemoteOuter &&
			captured.innerSource == tunnelLocalInner && captured.innerTarget == tunnelRemoteInner
	}
	sawInbound := func(captured outerPacket) bool {
		return captured.source == tunnelRemoteOuter && captured.destination == tunnelLocalOuter &&
			captured.innerSource == tunnelRemoteInner && captured.innerTarget == tunnelLocalInner
	}
	bothDirections := func(packets []outerPacket) bool {
		outbound, inbound := false, false
		for _, captured := range packets {
			outbound = outbound || sawOutbound(captured)
			inbound = inbound || sawInbound(captured)
		}
		return outbound && inbound
	}
	packets := captureOuterPackets(t, capture, bothDirections)
	if !bothDirections(packets) {
		t.Fatalf("underlay capture lacks encapsulated packets in both directions: %+v", packets)
	}
	for _, captured := range packets {
		if captured.protocol != unix.IPPROTO_IPV6 {
			t.Fatalf(
				"underlay packet uses IPv4 protocol %d, want %d: %+v",
				captured.protocol,
				unix.IPPROTO_IPV6,
				captured,
			)
		}
	}
}

func TestOwnedTunnelReplacesDeviceWithWrongInnerProtocol(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	statePath := filepath.Join(t.TempDir(), "links.json")
	connections := []interfaceintent.Connection{
		externalConnection(tunnelUnderlayName),
		tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, nil),
	}
	requireTunnelReady(t, reconcileTunnel(t, newTunnelReconciler(t, statePath), connections...))
	created := tunnelDevice(t, tunnelName)
	// The kernel sets the inner protocol only at creation. The test creates an IPv4-in-IPv4 device with
	// the recorded alias. The test writes the device index to the journal file.
	if err := netlink.LinkDel(created); err != nil {
		t.Fatal(err)
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = tunnelName
	if err := netlink.LinkAdd(&netlink.Sittun{
		LinkAttrs: attrs,
		Link:      uint32(underlay.Attrs().Index),
		Proto:     unix.IPPROTO_IPIP,
		PMtuDisc:  1,
		Ttl:       interfaceintent.DefaultTunnelTTL,
		Local:     created.Local,
		Remote:    created.Remote,
	}); err != nil {
		t.Fatal(err)
	}
	wrong := tunnelDevice(t, tunnelName)
	if err := netlink.LinkSetAlias(wrong, created.Attrs().Alias); err != nil {
		t.Fatal(err)
	}
	journal, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	recordedIndex := fmt.Sprintf(`"link_index":%d,`, created.Attrs().Index)
	if strings.Count(string(journal), recordedIndex) != 1 {
		t.Fatalf("journal %s lacks one occurrence of %s", journal, recordedIndex)
	}
	replacedIndex := fmt.Sprintf(`"link_index":%d,`, wrong.Attrs().Index)
	journal = []byte(strings.Replace(string(journal), recordedIndex, replacedIndex, 1))
	if err := os.WriteFile(statePath, journal, 0o600); err != nil {
		t.Fatal(err)
	}

	result := reconcileTunnel(t, newTunnelReconciler(t, statePath), connections...)

	requireTunnelReady(t, result)
	replaced := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(
		t,
		replaced,
		underlay,
		tunnelRemoteOuter,
		interfaceintent.DefaultTunnelTTL,
		1480,
	)
	if replaced.Attrs().Index == wrong.Attrs().Index {
		t.Fatal("the device with the wrong inner protocol was not replaced")
	}
}

func TestOwnedVXLANReconcilesAndRestarts(t *testing.T) {
	if !enterVXLANNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, vxlanUnderlayName)
	statePath := filepath.Join(t.TempDir(), "links.json")
	connection := vxlanConnection()
	external := externalConnection(vxlanUnderlayName)
	reconciler := newTunnelReconciler(t, statePath)
	requireTunnelReady(t, reconcileVXLAN(t, reconciler, connection, external))
	created := vxlanDevice(t, vxlanName)
	requireVXLANAttributes(t, created, connection, underlay)
	requireTunnelReady(
		t,
		reconcileVXLAN(t, newTunnelReconciler(t, statePath), connection, external),
	)
	repeated := vxlanDevice(t, vxlanName)
	if repeated.Index != created.Index || repeated.Alias != created.Alias {
		t.Fatal("repeat reconciliation or restart replaced the owned VXLAN")
	}
	connection.Link.Tunnel.VXLAN.VNI = 16777215
	connection.Link.Tunnel.VXLAN.SourcePortMin = 49154
	connection.Link.Tunnel.VXLAN.SourcePortMax = 49155
	connection.Link.Tunnel.VXLAN.DestinationPort = 4790
	connection.Link.Tunnel.VXLAN.TOS = 64
	connection.Link.Tunnel.TTL = new(uint8(32))
	connection.Link.Tunnel.Remote = netip.MustParseAddr("198.51.100.9")
	connection.Link.MTU = new(uint32(1400))
	requireTunnelReady(t, reconcileVXLAN(t, reconciler, connection, external))
	changed := vxlanDevice(t, vxlanName)
	requireVXLANAttributes(t, changed, connection, underlay)
	if changed.Index == created.Index {
		t.Fatal("VXLAN envelope update did not replace the immutable device")
	}
	requireTunnelReady(
		t,
		reconcileVXLAN(t, newTunnelReconciler(t, statePath), connection, external),
	)
	if restarted := vxlanDevice(t, vxlanName); restarted.Index != changed.Index ||
		restarted.Alias != changed.Alias {
		t.Fatal("restart did not retain the updated VXLAN identity")
	}
}

func TestOwnedVXLANRejectsForeignReceiverAndInvalidMTU(t *testing.T) {
	if !enterVXLANNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, vxlanUnderlayName)
	connection := vxlanConnection()
	external := externalConnection(vxlanUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	requireTunnelReady(t, reconcileVXLAN(t, reconciler, connection, external))
	created := vxlanDevice(t, vxlanName)
	attributes := netlink.NewLinkAttrs()
	attributes.Name = "foreign-vx"
	if err := netlink.LinkAdd(&netlink.Vxlan{
		LinkAttrs:    attributes,
		VxlanId:      1,
		VtepDevIndex: underlay.Attrs().Index,
		Group:        net.ParseIP("198.51.100.9"),
		SrcAddr:      net.ParseIP(tunnelLocalOuter),
		Port:         4790,
		Learning:     false,
	}); err != nil {
		t.Fatal(err)
	}
	foreign := vxlanDevice(t, "foreign-vx")
	connection.Link.Tunnel.VXLAN.VNI = 1
	connection.Link.Tunnel.VXLAN.DestinationPort = 4790
	result := reconcileVXLAN(t, reconciler, connection, external)
	if result.Status != netstate.OwnedLinkFailed || !errors.Is(result.Err, unix.EEXIST) {
		t.Fatalf("foreign receiver conflict=%+v", result)
	}
	if kept := vxlanDevice(t, vxlanName); kept.Index != created.Index || kept.VxlanId != 0 ||
		kept.Alias != created.Alias {
		t.Fatal("foreign conflict changed the owned VXLAN")
	}
	if kept := vxlanDevice(t, "foreign-vx"); kept.Index != foreign.Index || kept.Alias != "" {
		t.Fatal("foreign VXLAN changed")
	}
	connection = vxlanConnection()
	connection.Link.MTU = new(uint32(1451))
	result = reconcileVXLAN(t, reconciler, connection, external)
	if result.Status != netstate.OwnedLinkFailed || result.Err == nil {
		t.Fatalf("oversized VXLAN MTU accepted: %+v", result)
	}
	if kept := vxlanDevice(t, vxlanName); kept.Index != created.Index || kept.MTU != 1450 {
		t.Fatal("invalid MTU changed the owned VXLAN")
	}
}

func TestOwnedVXLANDisablesAndRemovesOnlyOwnedDevice(t *testing.T) {
	if !enterVXLANNamespace(t) {
		return
	}
	addTunnelUnderlay(t, vxlanUnderlayName)
	connection := vxlanConnection()
	external := externalConnection(vxlanUnderlayName)
	statePath := filepath.Join(t.TempDir(), "links.json")
	reconciler := newTunnelReconciler(t, statePath)
	requireTunnelReady(t, reconcileVXLAN(t, reconciler, connection, external))
	connection.Enabled = new(false)
	requireTunnelReady(
		t,
		reconcileVXLAN(t, newTunnelReconciler(t, statePath), connection, external),
	)
	if vxlanDevice(t, vxlanName).Flags&net.FlagUp != 0 {
		t.Fatal("disabled VXLAN remains administratively up")
	}
	results, err := reconciler.Reconcile(t.Context(), tunnelTestLog(), nil, nil)
	if err != nil || len(results) != 1 || results[0].Status != netstate.OwnedLinkRemoved {
		t.Fatalf("VXLAN removal: results=%+v error=%v", results, err)
	}
	if _, err := netlink.LinkByName(vxlanName); !IsLinkNotFound(err) {
		t.Fatalf("owned VXLAN survived removal: %v", err)
	}
	if _, err := netlink.LinkByName(vxlanUnderlayName); err != nil {
		t.Fatalf("external underlay changed: %v", err)
	}
}

func TestOwnedVXLANRejectsInvalidSourcePortRanges(t *testing.T) {
	if !enterVXLANNamespace(t) {
		return
	}
	addTunnelUnderlay(t, vxlanUnderlayName)
	external := externalConnection(vxlanUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	requireTunnelReady(t, reconcileVXLAN(t, reconciler, vxlanConnection(), external))
	created := vxlanDevice(t, vxlanName)
	for _, entry := range []struct {
		name             string
		minimum, maximum uint16
	}{
		{name: "zero-minimum", minimum: 0, maximum: vxlanSourcePortMax},
		{name: "zero-maximum", minimum: vxlanSourcePortMin, maximum: 0},
		{name: "equal", minimum: vxlanSourcePortMin, maximum: vxlanSourcePortMin},
		{name: "reversed", minimum: vxlanSourcePortMax, maximum: vxlanSourcePortMin},
	} {
		t.Run(
			entry.name,
			func(t *testing.T) {
				connection := vxlanConnection()
				connection.Link.Tunnel.VXLAN.SourcePortMin = entry.minimum
				connection.Link.Tunnel.VXLAN.SourcePortMax = entry.maximum
				result := reconcileVXLAN(t, reconciler, connection, external)
				if result.Status != netstate.OwnedLinkFailed || result.Err == nil {
					t.Fatalf(
						"invalid VXLAN source-port range %d..%d accepted: %+v",
						entry.minimum,
						entry.maximum,
						result,
					)
				}
				if kept := vxlanDevice(
					t,
					vxlanName,
				); kept.Index != created.Index || kept.Alias != created.Alias ||
					kept.PortLow != vxlanSourcePortMin ||
					kept.PortHigh != vxlanSourcePortMax {
					t.Fatal("invalid source-port range changed the owned VXLAN")
				}
			},
		)
	}
}
