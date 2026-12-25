//go:build protocol

package protocol_test

// These tests verify how DHCPv4 checks an existing lease after the WAN link
// returns. If discovery obtains a different lease, the tests wait for the
// replacement address to appear and the original address to disappear.
//
//	link returns -> verify 198.51.100.101 -> upstream ignores request
//	DHCP discovery -> acquire 198.51.100.102 -> verify old address is absent

import (
	"errors"
	"net"
	"os"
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
	"goodkind.io/mwan/daemon/integration/internal/testenv"
)

const (
	dhcpReconnectOriginalAddress = "198.51.100.101"
	dhcpReconnectChangedAddress  = "198.51.100.102"
	dhcpReconnectServerAddress   = "198.51.100.2"
	dhcpReconnectVerifyWait      = 25 * time.Second
	dhcpReconnectDiscoverWait    = 90 * time.Second
	dhcpReconnectLongT1          = 30 * time.Minute
	dhcpReconnectLongT2          = 50 * time.Minute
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

type dhcpReconnectRuntime struct {
	behavior      atomic.Int32
	mu            sync.Mutex
	packets       []dhcpReconnectPacket
	packetChanged chan struct{}
	daemon        *testenv.RuntimeDaemon
	link          netlink.Link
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
	server, err := server4.NewServer(
		"wan-vlan",
		&net.UDPAddr{IP: net.IPv4zero, Port: 67},
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			reconnect.answer(conn, peer, packet, t1, dhcpReconnectLongT2)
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
	reconnect.daemon = testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpAcquireBackoffBinaryEnv),
		configPath,
		root,
		"dhcpv4",
	)
	t.Cleanup(func() { testenv.StopRuntimeDaemon(t, reconnect.daemon) })
	testenv.WaitStaticRuntimeAddress(
		t,
		reconnect.daemon,
		"enwan0",
		dhcpReconnectOriginalAddress+"/24",
		true,
	)
	reconnect.link, err = netlink.LinkByName("enwan0")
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
