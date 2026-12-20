//go:build linux && protocol

package protocol_test

// These tests verify how DHCPv4 checks an existing lease after the WAN link
// returns. If discovery obtains a different lease, the tests wait for the
// replacement address to appear and the original address to disappear.
//
//	link returns -> verify 198.51.100.101 -> upstream ignores request
//	DHCP discovery -> acquire 198.51.100.102 -> verify old address is absent

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/integration/internal/testenv"
)

const (
	dhcpReconnectOriginalAddress   = "198.51.100.101"
	dhcpReconnectChangedAddress    = "198.51.100.102"
	dhcpReconnectServerAddress     = "198.51.100.2"
	dhcpReconnectVerifyWait        = 25 * time.Second
	dhcpReconnectDiscoverWait      = 90 * time.Second
	dhcpReconnectLongT1            = 30 * time.Minute
	dhcpReconnectLongT2            = 50 * time.Minute
	dhcpReconnectLongRestartWindow = 2 * time.Hour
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
	packets        []dhcpReconnectPacket
	packetChanged  chan struct{}
	requests       []dhcpReconnectCapturedRequest
	requestChanged chan struct{}
	daemon         *testenv.RuntimeDaemon
	clock          *fakeClockClient
	link           netlink.Link
}

func (r *dhcpReconnectRuntime) packetNotifyChannel() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.packetChanged == nil {
		r.packetChanged = make(chan struct{})
	}
	return r.packetChanged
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
	behavior := dhcpReconnectBehavior(r.behavior.Load())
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
	if r.packetChanged != nil {
		close(r.packetChanged)
		r.packetChanged = make(chan struct{})
	}
	r.mu.Unlock()
	if requested == nil {
		requested = packet.ClientIPAddr
	}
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
		_, _ = conn.WriteTo(reply.ToBytes(), peer)
	}
}

func startDHCPReconnectRuntime(
	t *testing.T,
	gateway netns.NsHandle,
	t1 time.Duration,
) *dhcpReconnectRuntime {
	t.Helper()
	return startDHCPReconnectRuntimeWithOptions(t, gateway, t1, dhcpReconnectLongT2, false, 0)
}

func startDHCPFakeClockReconnectRuntime(
	t *testing.T,
	gateway netns.NsHandle,
	t1 time.Duration,
	t2 time.Duration,
	restartWindow time.Duration,
) *dhcpReconnectRuntime {
	t.Helper()
	return startDHCPReconnectRuntimeWithOptions(t, gateway, t1, t2, true, restartWindow)
}

func startDHCPReconnectRuntimeWithOptions(
	t *testing.T,
	gateway netns.NsHandle,
	t1 time.Duration,
	t2 time.Duration,
	useFakeClock bool,
	restartWindow time.Duration,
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
	if useFakeClock {
		reconnect.daemon, reconnect.clock = startDHCPFakeClockDaemon(
			t,
			root,
			configPath,
			restartWindow,
		)
	} else {
		reconnect.daemon = startDHCPRecoveryDaemon(t, root, configPath)
	}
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
	deadline := time.After(dhcpReconnectVerifyWait)
	for {
		notify := r.packetNotifyChannel()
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
		select {
		case <-notify:
		case <-deadline:
			t.Fatalf(
				"The server did not receive a verification request after the interface returned. Daemon log: %s",
				testenv.RuntimeLogTail(t, r.daemon, 30),
			)
		}
	}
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
	if r.clock != nil {
		r.clock.WaitForTimerAtLeast(
			t,
			r.clock.Now(t).Add(dhcpReconnectLongT1-5*time.Minute),
			dhcpReconnectVerifyWait,
		)
	}
	if _, err := netlink.LinkByName("unrelated0"); err != nil {
		if err := netlink.LinkAdd(&netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{Name: "unrelated0"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	before := len(r.snapshot())
	beforeLog := len(testenv.RuntimeDaemonLog(t, r.daemon))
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
	r.waitForLinkEventReconciled(t, beforeLog, "link event on enatt0")
	if packets := r.snapshot()[before:]; len(packets) != 0 {
		t.Fatalf(
			"Changes to unrelated interfaces and the interface MTU caused the client to send %d DHCP packets: %+v. Daemon log: %s",
			len(packets),
			packets,
			testenv.RuntimeLogTail(t, r.daemon, 30),
		)
	}
}

func (r *dhcpReconnectRuntime) waitForLinkEventReconciled(
	t *testing.T,
	beforeLog int,
	reason string,
) {
	t.Helper()
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatalf("create daemon log watcher: %v", err)
	}
	defer func() { _ = watcher.Close() }()
	if err := watcher.Add(r.daemon.LogPath); err != nil {
		t.Fatalf("watch daemon log %s: %v", r.daemon.LogPath, err)
	}

	waitCtx, cancel := context.WithTimeout(t.Context(), dhcpReconnectVerifyWait)
	defer cancel()

	needle := `"reason":"` + reason + `"`
	for {
		logText := testenv.RuntimeDaemonLog(t, r.daemon)
		if len(logText) > beforeLog {
			delta := logText[beforeLog:]
			if idx := strings.Index(delta, needle); idx >= 0 {
				afterEvent := delta[idx+len(needle):]
				if strings.Contains(afterEvent, `"module":"addresses"`) {
					return
				}
			}
		}
		testenv.AssertRuntimeDaemonRunning(t, r.daemon)
		select {
		case <-watcher.Events:
		case err := <-watcher.Errors:
			t.Fatalf("watch daemon log %s: %v", r.daemon.LogPath, err)
		case <-waitCtx.Done():
			t.Fatalf(
				"The daemon did not finish reconciling %q within %s. Daemon log: %s",
				reason,
				dhcpReconnectVerifyWait,
				testenv.RuntimeLogTail(t, r.daemon, 30),
			)
		}
	}
}

func TestOwnedDHCPv4ReconnectDuringRenewalVerifiesWithoutStaleRepeat(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
	reconnect := startDHCPFakeClockReconnectRuntime(
		t,
		dhcpReconnectGateway(t),
		dhcpReconnectLongT1,
		dhcpReconnectLongT2,
		dhcpReconnectLongRestartWindow,
	)
	reconnect.clock.WaitForTimer(t, dhcpReconnectVerifyWait)
	t1Deadline := reconnect.clock.Now(t).Add(dhcpReconnectLongT1)
	reconnect.behavior.Store(int32(dhcpReconnectSilent))
	reconnect.clock.Set(t, t1Deadline)

	renewalDeadline := time.After(dhcpReconnectVerifyWait)
	for {
		notify := reconnect.packetNotifyChannel()
		renewing := false
		for _, packet := range reconnect.snapshot() {
			renewing = renewing ||
				(packet.Type == dhcpv4.MessageTypeRequest && !packet.Client.IsUnspecified())
		}
		if renewing {
			break
		}
		select {
		case <-notify:
		case <-renewalDeadline:
			t.Fatalf(
				"The T1 renewal request did not arrive within %s. Daemon log: %s",
				dhcpReconnectVerifyWait,
				testenv.RuntimeLogTail(t, reconnect.daemon, 30),
			)
		}
	}

	flappedAt := time.Now()
	beforeDownLog := len(testenv.RuntimeDaemonLog(t, reconnect.daemon))
	if err := netlink.LinkSetDown(reconnect.link); err != nil {
		t.Fatal(err)
	}
	reconnect.waitForLinkEventReconciled(t, beforeDownLog, "link event on enatt0")
	beforeUpLog := len(testenv.RuntimeDaemonLog(t, reconnect.daemon))
	if err := netlink.LinkSetUp(reconnect.link); err != nil {
		t.Fatal(err)
	}
	reconnect.waitForLinkEventReconciled(t, beforeUpLog, "link event on enatt0")
	reconnect.behavior.Store(int32(dhcpReconnectAnswerOriginal))
	reconnect.clock.Advance(t, 3*time.Second)
	reconnect.requireVerification(t, flappedAt)
	reconnect.requireUnrelatedChangesIgnored(t, 1400)
}

func TestOwnedDHCPv4ReconnectBeforeT1SilentServerKeepsLeaseT1AndT2(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
	reconnect := startDHCPFakeClockReconnectRuntime(
		t,
		dhcpReconnectGateway(t),
		dhcpReconnectLongT1,
		dhcpReconnectLongT2,
		dhcpReconnectLongRestartWindow,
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

	reconnect.clock.WaitForTimer(t, dhcpReconnectVerifyWait)
	boundNow := reconnect.clock.Now(t)
	t1Deadline := boundNow.Add(dhcpReconnectLongT1)
	t2Deadline := boundNow.Add(dhcpReconnectLongT2)

	reconnect.behavior.Store(int32(dhcpReconnectSilent))
	reconnect.requireVerification(t, reconnect.flap(t))

	if request, found := reconnect.firstRequestTo(net.ParseIP(dhcpReconnectServerAddress)); found {
		t.Fatalf("Unicast renewal request arrived before T1: %+v", request)
	}
	if request, found := reconnect.firstRequestTo(net.IPv4bcast); found {
		t.Fatalf("Broadcast rebinding request arrived before T1: %+v", request)
	}
	if !reconnect.hasAddress(t, dhcpReconnectOriginalAddress+"/24") {
		t.Fatalf(
			"DHCP address disappeared before T1: %s",
			testenv.RuntimeLogTail(t, reconnect.daemon, 30),
		)
	}

	reconnect.clock.Set(t, t1Deadline)
	renewal := reconnect.waitLeaseRequestTo(
		t,
		net.ParseIP(dhcpReconnectServerAddress),
		updates,
	)
	if !renewal.Client.Equal(net.ParseIP(dhcpReconnectOriginalAddress)) {
		t.Fatalf("renewal ciaddr = %s, want %s", renewal.Client, dhcpReconnectOriginalAddress)
	}
	if request, found := reconnect.firstRequestTo(net.IPv4bcast); found {
		t.Fatalf("Broadcast rebinding request arrived before T2: %+v", request)
	}
	if !reconnect.hasAddress(t, dhcpReconnectOriginalAddress+"/24") {
		t.Fatalf(
			"DHCP address disappeared before T2: %s",
			testenv.RuntimeLogTail(t, reconnect.daemon, 30),
		)
	}

	reconnect.clock.Set(t, t2Deadline)
	rebinding := reconnect.waitLeaseRequestTo(t, net.IPv4bcast, updates)
	if !rebinding.Client.Equal(net.ParseIP(dhcpReconnectOriginalAddress)) {
		t.Fatalf("rebinding ciaddr = %s, want %s", rebinding.Client, dhcpReconnectOriginalAddress)
	}
	if !reconnect.hasAddress(t, dhcpReconnectOriginalAddress+"/24") {
		t.Fatalf(
			"DHCP address disappeared during rebinding: %s",
			testenv.RuntimeLogTail(t, reconnect.daemon, 30),
		)
	}
}

func (r *dhcpReconnectRuntime) waitLeaseRequestTo(
	t *testing.T,
	destination net.IP,
	updates <-chan netlink.AddrUpdate,
) dhcpReconnectCapturedRequest {
	t.Helper()
	deadline := time.After(dhcpReconnectVerifyWait)
	for {
		if !r.hasAddress(t, dhcpReconnectOriginalAddress+"/24") {
			t.Fatalf(
				"DHCP address disappeared while waiting for request to %s: %s",
				destination,
				testenv.RuntimeLogTail(t, r.daemon, 30),
			)
		}
		if request, found := r.firstRequestTo(destination); found {
			return request
		}
		select {
		case update, open := <-updates:
			if !open {
				t.Fatal("Address subscription closed while waiting for DHCP request.")
			}
			if !update.NewAddr && update.LinkIndex == r.link.Attrs().Index &&
				update.LinkAddress.IP.Equal(net.ParseIP(dhcpReconnectOriginalAddress)) {
				t.Fatalf("DHCP address was removed while waiting for request to %s.", destination)
			}
		case <-r.requestChanged:
		case <-deadline:
			t.Fatalf(
				"DHCP request to %s did not arrive within %s: %s",
				destination,
				dhcpReconnectVerifyWait,
				testenv.RuntimeLogTail(t, r.daemon, 30),
			)
		}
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
