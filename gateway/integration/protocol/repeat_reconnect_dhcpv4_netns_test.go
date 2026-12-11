//go:build linux && protocol

package protocol_test

// These tests verify how DHCPv4 checks an existing lease after the WAN link
// returns. If discovery obtains a different lease, the tests wait for the
// replacement address to appear and the original address to disappear.
//
//	link returns -> verify 198.51.100.101 -> upstream ignores request
//	DHCP discovery -> acquire 198.51.100.102 -> verify old address is absent

import (
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/integration/internal/testenv"
)

const (
	dhcpReconnectOriginalAddress = "198.51.100.101"
	dhcpReconnectChangedAddress  = "198.51.100.102"
	dhcpReconnectServerAddress   = "198.51.100.2"
	dhcpReconnectVerifyWait      = 25 * time.Second
	dhcpReconnectDiscoverWait    = 90 * time.Second
	dhcpReconnectInFlightT1      = 20 * time.Second
	dhcpReconnectLongT1          = 1800 * time.Second
	dhcpReconnectLongT2          = 3000 * time.Second
	dhcpReconnectNearT1          = 6 * time.Second
	dhcpReconnectNearT2          = 10 * time.Second
	dhcpReconnectT1Tolerance     = 2 * time.Second
)

type dhcpReconnectBehavior int32

const (
	dhcpReconnectAnswerOriginal dhcpReconnectBehavior = iota
	dhcpReconnectNAKOriginal
	dhcpReconnectIgnoreOriginal
	dhcpReconnectSilent
)

type dhcpReconnectPacket struct {
	Type      dhcpv4.MessageType
	Client    net.IP
	Requested net.IP
	Server    net.IP
	At        time.Time
}

type dhcpReconnectCapturedRequest struct {
	At          time.Time
	Destination net.IP
	Client      net.IP
}

type dhcpReconnectRuntime struct {
	behavior       atomic.Int32
	mu             sync.Mutex
	boundAt        time.Time
	packets        []dhcpReconnectPacket
	requests       []dhcpReconnectCapturedRequest
	requestChanged chan struct{}
	daemon         *testenv.RuntimeDaemon
	link           netlink.Link
}

func (r *dhcpReconnectRuntime) leaseBoundAt(t *testing.T) time.Time {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.boundAt.IsZero() {
		t.Fatal("The DHCP server did not record an initial lease ACK timestamp.")
	}
	return r.boundAt
}

func (r *dhcpReconnectRuntime) snapshot() []dhcpReconnectPacket {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]dhcpReconnectPacket(nil), r.packets...)
}

func (r *dhcpReconnectRuntime) answer(
	conn net.PacketConn,
	peer net.Addr,
	packet *dhcpv4.DHCPv4,
	t1 time.Duration,
	t2 time.Duration,
) {
	now := time.Now()
	requested := packet.RequestedIPAddress()
	r.mu.Lock()
	r.packets = append(
		r.packets,
		dhcpReconnectPacket{
			Type:      packet.MessageType(),
			Client:    packet.ClientIPAddr,
			Requested: requested,
			Server:    packet.ServerIdentifier(),
			At:        now,
		},
	)
	r.mu.Unlock()
	if requested == nil {
		requested = packet.ClientIPAddr
	}
	behavior := dhcpReconnectBehavior(r.behavior.Load())
	if behavior == dhcpReconnectSilent {
		return
	}
	assigned := dhcpReconnectOriginalAddress
	if behavior != dhcpReconnectAnswerOriginal {
		assigned = dhcpReconnectChangedAddress
	}
	responseType := dhcpv4.MessageTypeOffer
	if packet.MessageType() == dhcpv4.MessageTypeRequest {
		responseType = dhcpv4.MessageTypeAck
		if !requested.Equal(net.ParseIP(assigned)) {
			if behavior == dhcpReconnectIgnoreOriginal {
				return
			}
			responseType = dhcpv4.MessageTypeNak
		}
	}
	reply, err := dhcpv4.NewReplyFromRequest(
		packet,
		dhcpv4.WithMessageType(responseType),
		dhcpv4.WithYourIP(net.ParseIP(assigned)),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP(dhcpReconnectServerAddress))),
		dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
		dhcpv4.WithOption(dhcpv4.OptRouter(net.ParseIP(dhcpReconnectServerAddress))),
		dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(time.Hour)),
		dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(t1)),
		dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(t2)),
	)
	if err == nil {
		if responseType == dhcpv4.MessageTypeAck {
			r.mu.Lock()
			r.boundAt = now
			r.mu.Unlock()
		}
		_, _ = conn.WriteTo(reply.ToBytes(), peer)
	}
}

func startDHCPReconnectRuntime(
	t *testing.T,
	gateway netns.NsHandle,
	t1 time.Duration,
) *dhcpReconnectRuntime {
	t.Helper()
	return startDHCPReconnectRuntimeWithT2(t, gateway, t1, dhcpReconnectLongT2)
}

func startDHCPReconnectRuntimeWithT2(
	t *testing.T,
	gateway netns.NsHandle,
	t1 time.Duration,
	t2 time.Duration,
) *dhcpReconnectRuntime {
	t.Helper()
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	testenv.SetRuntimeLoopback(t)
	downstream := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"lan-host",
		[]string{"192.0.2.1/29"},
		[]string{"192.0.2.2/29"},
		"",
	)
	t.Cleanup(func() { _ = downstream.Namespace.Close() })
	provider := newDHCPv4WANProvider(t, gateway, dhcpReconnectServerAddress+"/24")
	t.Cleanup(func() { _ = provider.Namespace.Close() })
	reconnect := &dhcpReconnectRuntime{}
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	reconnect.captureLeaseRequests(t, "wan-vlan")
	server, err := server4.NewServer(
		"wan-vlan",
		&net.UDPAddr{IP: net.IPv4zero, Port: 67},
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			reconnect.answer(conn, peer, packet, t1, t2)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve() }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-serveResult; !errors.Is(err, net.ErrClosed) {
			t.Errorf("server4.Server.Serve: %v", err)
		}
	})
	testenv.SetRuntimeNamespace(t, gateway)
	configPath := prepareDHCPv4WAN(t, root, true, false)
	reconnect.daemon = startDHCPRecoveryDaemon(t, root, configPath)
	t.Cleanup(func() { testenv.StopRuntimeDaemon(t, reconnect.daemon) })
	testenv.WaitStaticRuntimeAddress(
		t,
		reconnect.daemon,
		"enatt0",
		dhcpReconnectOriginalAddress+"/24",
		true,
	)
	reconnect.link, err = netlink.LinkByName("enatt0")
	if err != nil {
		t.Fatal(err)
	}
	return reconnect
}

func (r *dhcpReconnectRuntime) flap(t *testing.T) time.Time {
	t.Helper()
	flappedAt := time.Now()
	if err := netlink.LinkSetDown(r.link); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(r.link); err != nil {
		t.Fatal(err)
	}
	return flappedAt
}

func (r *dhcpReconnectRuntime) requireVerification(t *testing.T, flappedAt time.Time) {
	t.Helper()
	deadline := flappedAt.Add(dhcpReconnectVerifyWait)
	for time.Now().Before(deadline) {
		for _, packet := range r.snapshot() {
			if packet.At.Before(flappedAt) || packet.Type != dhcpv4.MessageTypeRequest {
				continue
			}
			if !packet.Client.IsUnspecified() ||
				!packet.Requested.Equal(net.ParseIP(dhcpReconnectOriginalAddress)) ||
				packet.Server != nil {
				t.Fatalf("The verification request does not have the INIT-REBOOT form: %+v", packet)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf(
		"The server did not receive a verification request after the interface returned. Daemon log: %s",
		testenv.RuntimeLogTail(t, r.daemon, 30),
	)
}

func (r *dhcpReconnectRuntime) hasAddress(t *testing.T, cidr string) bool {
	t.Helper()
	addresses, err := netlink.AddrList(r.link, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if address.IPNet.String() == cidr {
			return true
		}
	}
	return false
}

func (r *dhcpReconnectRuntime) requireReplacement(t *testing.T, wait time.Duration) {
	t.Helper()
	changedCIDR := dhcpReconnectChangedAddress + "/24"
	originalCIDR := dhcpReconnectOriginalAddress + "/24"
	deadline := time.Now().Add(wait)
	for {
		addresses, err := netlink.AddrList(r.link, netlink.FAMILY_V4)
		if err != nil {
			t.Fatal(err)
		}
		var hasChanged, hasOriginal bool
		for _, address := range addresses {
			switch address.IPNet.String() {
			case changedCIDR:
				hasChanged = true
			case originalCIDR:
				hasOriginal = true
			}
		}
		if hasChanged && !hasOriginal {
			return
		}
		if !time.Now().Before(deadline) {
			t.Fatalf(
				"The interface did not replace %s with %s within %s. Last observed addresses: %v. Daemon log: %s",
				originalCIDR,
				changedCIDR,
				wait,
				addresses,
				testenv.RuntimeLogTail(t, r.daemon, 30),
			)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func dhcpReconnectGateway(t *testing.T) netns.NsHandle {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close() })
	return gateway
}

func TestOwnedDHCPv4ReconnectDiscoversUpstreamThatIgnoresRequest(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
	reconnect := startDHCPReconnectRuntime(t, dhcpReconnectGateway(t), dhcpReconnectLongT1)
	reconnect.behavior.Store(int32(dhcpReconnectIgnoreOriginal))
	reconnect.requireVerification(t, reconnect.flap(t))
	reconnect.requireReplacement(t, dhcpReconnectDiscoverWait)
}

func (r *dhcpReconnectRuntime) requireUnrelatedChangesIgnored(t *testing.T, mtu int) {
	t.Helper()
	if _, err := netlink.LinkByName("unrelated0"); err != nil {
		if err := netlink.LinkAdd(&netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{Name: "unrelated0"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	before := len(r.snapshot())
	for _, name := range []string{"unrelated0", "enmwanbr0"} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetDown(link); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.LinkSetMTU(r.link, mtu); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	if count := len(r.snapshot()) - before; count != 0 {
		t.Fatalf(
			"Changes to unrelated interfaces and the interface MTU caused the client to send %d DHCP packets. Daemon log: %s",
			count,
			testenv.RuntimeLogTail(t, r.daemon, 30),
		)
	}
}

func TestOwnedDHCPv4ReconnectDuringRenewalVerifiesWithoutStaleRepeat(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
	reconnect := startDHCPReconnectRuntime(t, dhcpReconnectGateway(t), dhcpReconnectInFlightT1)
	reconnect.behavior.Store(int32(dhcpReconnectSilent))
	renewalDeadline := time.Now().Add(dhcpReconnectInFlightT1 + dhcpReconnectT1Tolerance)
	for {
		renewing := false
		for _, packet := range reconnect.snapshot() {
			renewing = renewing ||
				(packet.Type == dhcpv4.MessageTypeRequest && !packet.Client.IsUnspecified())
		}
		if renewing {
			break
		}
		if !time.Now().Before(renewalDeadline) {
			t.Fatalf(
				"The T1 renewal request did not arrive within %s. Daemon log: %s",
				dhcpReconnectInFlightT1+dhcpReconnectT1Tolerance,
				testenv.RuntimeLogTail(t, reconnect.daemon, 30),
			)
		}
		time.Sleep(10 * time.Millisecond)
	}
	reconnect.behavior.Store(int32(dhcpReconnectAnswerOriginal))
	reconnect.requireVerification(t, reconnect.flap(t))
	reconnect.requireUnrelatedChangesIgnored(t, 1400)
}

func TestOwnedDHCPv4ReconnectBeforeT1SilentServerKeepsLeaseT1AndT2(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
	reconnect := startDHCPReconnectRuntimeWithT2(
		t,
		dhcpReconnectGateway(t),
		dhcpReconnectNearT1,
		dhcpReconnectNearT2,
	)
	updates := make(chan netlink.AddrUpdate, 16)
	done := make(chan struct{})
	if err := netlink.AddrSubscribe(updates, done); err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(done)
		for range updates {
		}
	}()

	boundAt := reconnect.leaseBoundAt(t)
	reconnect.behavior.Store(int32(dhcpReconnectSilent))
	reconnect.requireVerification(t, reconnect.flap(t))
	deadline := time.After(time.Until(boundAt.Add(dhcpReconnectNearT2 + dhcpReconnectT1Tolerance)))
	for {
		if !reconnect.hasAddress(t, dhcpReconnectOriginalAddress+"/24") {
			t.Fatalf(
				"DHCP address disappeared before rebinding: %s",
				testenv.RuntimeLogTail(t, reconnect.daemon, 30),
			)
		}
		if _, found := reconnect.firstRequestTo(net.IPv4bcast); found {
			break
		}
		select {
		case update, open := <-updates:
			if !open {
				t.Fatal("address subscription closed before rebinding")
			}
			if !update.NewAddr && update.LinkIndex == reconnect.link.Attrs().Index &&
				update.LinkAddress.IP.Equal(net.ParseIP(dhcpReconnectOriginalAddress)) {
				t.Fatal("DHCP address was removed before rebinding")
			}
		case <-reconnect.requestChanged:
		case <-deadline:
			t.Fatalf(
				"DHCP rebinding packet did not arrive: %s",
				testenv.RuntimeLogTail(t, reconnect.daemon, 30),
			)
		}
	}
	reconnect.requireTimedRenewal(t, boundAt, dhcpReconnectNearT1)
	rebinding, found := reconnect.firstRequestTo(net.IPv4bcast)
	if !found {
		t.Fatalf(
			"T2 rebinding request did not arrive %s after lease binding; daemon log: %s",
			dhcpReconnectNearT2,
			testenv.RuntimeLogTail(t, reconnect.daemon, 30),
		)
	}
	if !rebinding.Client.Equal(net.ParseIP(dhcpReconnectOriginalAddress)) {
		t.Fatalf("rebinding ciaddr = %s, want %s", rebinding.Client, dhcpReconnectOriginalAddress)
	}
	if elapsed := rebinding.At.Sub(
		boundAt,
	); elapsed < dhcpReconnectNearT2-dhcpReconnectT1Tolerance ||
		elapsed > dhcpReconnectNearT2+dhcpReconnectT1Tolerance {
		t.Fatalf(
			"The T2 rebinding request arrived %s after the lease was bound; expected %s.",
			elapsed,
			dhcpReconnectNearT2,
		)
	}
}

func (r *dhcpReconnectRuntime) requireTimedRenewal(
	t *testing.T,
	boundAt time.Time,
	t1 time.Duration,
) {
	t.Helper()
	renewal, found := r.firstRequestTo(net.ParseIP(dhcpReconnectServerAddress))
	if !found {
		t.Fatalf(
			"The T1 renewal request did not arrive within %s. Daemon log: %s",
			t1+dhcpReconnectT1Tolerance,
			testenv.RuntimeLogTail(t, r.daemon, 30),
		)
	}
	if !renewal.Client.Equal(net.ParseIP(dhcpReconnectOriginalAddress)) {
		t.Fatalf("renewal ciaddr = %s, want %s", renewal.Client, dhcpReconnectOriginalAddress)
	}
	if elapsed := renewal.At.Sub(boundAt); elapsed < t1-dhcpReconnectT1Tolerance ||
		elapsed > t1+dhcpReconnectT1Tolerance {
		t.Fatalf(
			"The T1 renewal request arrived %s after the lease was bound; expected %s.",
			elapsed,
			t1,
		)
	}
}

func (r *dhcpReconnectRuntime) firstRequestTo(
	destination net.IP,
) (dhcpReconnectCapturedRequest, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, request := range r.requests {
		if request.Destination.Equal(destination) {
			return request, true
		}
	}
	return dhcpReconnectCapturedRequest{}, false
}

func (r *dhcpReconnectRuntime) captureLeaseRequests(t *testing.T, iface string) {
	t.Helper()
	r.requestChanged = make(chan struct{}, 1)
	protocol := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, unix.ETH_P_IP))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM, int(protocol))
	if err != nil {
		t.Fatal(err)
	}
	device, err := net.InterfaceByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(
		fd,
		&unix.SockaddrLinklayer{Protocol: protocol, Ifindex: device.Index},
	); err != nil {
		t.Fatal(err)
	}
	timeout := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		t.Fatal(err)
	}
	var stopped atomic.Bool
	finished := make(chan error, 1)
	go func() {
		buffer := make([]byte, 2048)
		for !stopped.Load() {
			size, _, err := unix.Recvfrom(fd, buffer, 0)
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				finished <- err
				return
			}
			r.recordLeaseRequest(buffer[:size])
		}
		finished <- nil
	}()
	t.Cleanup(func() {
		stopped.Store(true)
		if err := <-finished; err != nil {
			t.Error(err)
		}
		if err := unix.Close(fd); err != nil {
			t.Error(err)
		}
	})
}

func (r *dhcpReconnectRuntime) recordLeaseRequest(datagram []byte) {
	if len(datagram) < 20 || datagram[9] != unix.IPPROTO_UDP {
		return
	}
	headerLength := int(datagram[0]&0x0f) * 4
	if len(datagram) < headerLength+8 || binary.BigEndian.Uint16(datagram[headerLength+2:]) != 67 {
		return
	}
	packet, err := dhcpv4.FromBytes(datagram[headerLength+8:])
	if err != nil || packet.MessageType() != dhcpv4.MessageTypeRequest ||
		packet.ClientIPAddr.IsUnspecified() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(
		r.requests,
		dhcpReconnectCapturedRequest{
			At:          time.Now(),
			Destination: append(net.IP(nil), datagram[16:20]...),
			Client:      packet.ClientIPAddr,
		},
	)
	select {
	case r.requestChanged <- struct{}{}:
	default:
	}
}
