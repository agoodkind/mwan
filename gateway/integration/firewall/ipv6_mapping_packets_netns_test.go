//go:build linux && (firewall || netns)

package firewall_test

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/gateway/integration/internal/testenv"
)

const mappingPacketDeadline = 2 * time.Second

func assertMappingViaRouter(t *testing.T, daemon *testenv.RuntimeDaemon, topology mappingPacketTopology, external, internal string, router int) {
	t.Helper()
	ispCapture := testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.Isp, mappingWANPeer)
	captures := [2]int{}
	for index, name := range topology.names {
		captures[index] = testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.peers[index], name)
	}
	assertMappingPackets(t, daemon, topology, external, internal)
	isp, service := netip.MustParseAddr(mappingISPAddress), netip.MustParseAddr(internal)
	assertMappingCapture(t, mappingWANPeer, testenv.ReadTunnelRuntimeCapture(t, ispCapture), netip.MustParseAddr(external), isp, false)
	for index, capture := range captures {
		frames := testenv.ReadTunnelRuntimeCapture(t, capture)
		if index == router {
			assertMappingCapture(t, topology.names[index], frames, isp, service, true)
			continue
		}
		for _, frame := range frames {
			if !frame.Outgoing && frame.Source == isp && frame.DestinationPort == mappingPort {
				t.Fatalf("%s received traffic for %s routed through %s", topology.names[index], internal, topology.names[router])
			}
		}
	}
}

func assertMappingCapture(t *testing.T, iface string, frames []testenv.TunnelRuntimeFrame, source, destination netip.Addr, inbound bool) {
	t.Helper()
	var tcp, udp bool
	for _, frame := range frames {
		port := frame.SourcePort
		if inbound {
			port = frame.DestinationPort
		}
		if frame.Outgoing || frame.Source != source || frame.Destination != destination || port != mappingPort {
			continue
		}
		if !frame.ValidChecksum {
			t.Fatalf("%s captured protocol %d with an invalid checksum from %s to %s", iface, frame.Protocol, source, destination)
		}
		tcp = tcp || frame.Protocol == unix.IPPROTO_TCP
		udp = udp || frame.Protocol == unix.IPPROTO_UDP
	}
	if !tcp || !udp {
		t.Fatalf("%s received translated traffic from %s to %s: TCP=%t UDP=%t", iface, source, destination, tcp, udp)
	}
}

func assertMappingPackets(t *testing.T, daemon *testenv.RuntimeDaemon, topology mappingPacketTopology, external, internal string) {
	t.Helper()
	destination := netip.AddrPortFrom(netip.MustParseAddr(external), mappingPort).String()
	listen := netip.AddrPortFrom(netip.MustParseAddr(internal), mappingPort).String()
	source := netip.MustParseAddr(mappingISPAddress)
	peer, err := testenv.TunnelRuntimeTransferTo(
		t, topology.TunnelRuntimeTopology, topology.Remote, topology.Isp,
		"tcp6", listen, destination, netip.AddrPortFrom(source, 0).String(), testenv.TunnelRuntimeTransferSize, 5*time.Second,
	)
	if err != nil || peer != source {
		t.Fatalf("TCP transfer to %s mapped to %s: source=%s, error=%v", destination, listen, peer, err)
	}
	testenv.AssertMappedRuntimeReply(t, daemon, topology.Gateway, topology.Isp, topology.Remote, "udp6", destination, listen)
}

func openMappingUDP(
	t *testing.T,
	topology mappingPacketTopology,
	source, destination netns.NsHandle,
	sourceAddress, listenerAddress, targetAddress string,
) (*net.UDPConn, *net.UDPConn) {
	t.Helper()
	defer testenv.SetRuntimeNamespace(t, topology.Gateway)
	testenv.SetRuntimeNamespace(t, destination)
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(listenerAddress)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	testenv.SetRuntimeNamespace(t, source)
	client, err := net.DialUDP(
		"udp6",
		&net.UDPAddr{IP: net.ParseIP(sourceAddress)},
		&net.UDPAddr{IP: net.ParseIP(targetAddress), Port: listener.LocalAddr().(*net.UDPAddr).Port},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, listener
}

func exchangeMappingUDP(t *testing.T, client, listener *net.UDPConn, expectedSource string) netip.AddrPort {
	t.Helper()
	if err := listener.SetReadDeadline(time.Now().Add(mappingPacketDeadline)); err != nil {
		t.Fatal(err)
	}
	request := []byte("mapped UDP request")
	if _, err := client.Write(request); err != nil {
		t.Fatal(err)
	}
	var received [64]byte
	count, peer, err := listener.ReadFromUDPAddrPort(received[:])
	if err != nil || peer.Addr().Unmap().String() != expectedSource || string(received[:count]) != string(request) {
		t.Fatalf("UDP request at %s: from %s, %q, %v; want source %s", listener.LocalAddr(), peer, received[:count], err, expectedSource)
	}
	replyMappingUDP(t, client, listener, peer, "mapped UDP reply")
	return peer
}

func replyMappingUDP(t *testing.T, client, listener *net.UDPConn, peer netip.AddrPort, reply string) {
	t.Helper()
	if err := client.SetReadDeadline(time.Now().Add(mappingPacketDeadline)); err != nil {
		t.Fatal(err)
	}
	if _, err := listener.WriteToUDPAddrPort([]byte(reply), peer); err != nil {
		t.Fatal(err)
	}
	var received [64]byte
	count, err := client.Read(received[:])
	if err != nil || string(received[:count]) != reply {
		t.Fatalf("UDP reply from %s: %q, %v", client.RemoteAddr(), received[:count], err)
	}
}

func requireMappingPacketBlocked(t *testing.T, topology mappingPacketTopology, external, internal string) {
	t.Helper()
	captures := map[string]int{
		mappingWANPeer: testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.Isp, mappingWANPeer),
	}
	for index, name := range topology.names {
		captures[name] = testenv.OpenTunnelRuntimeLinkCapture(t, topology.TunnelRuntimeTopology, topology.peers[index], name)
	}
	client, listener := openMappingUDP(t, topology, topology.Isp, topology.Remote, mappingISPAddress, internal, external)
	const marker = "unexpected inbound mapping"
	if _, err := client.Write([]byte(marker)); err != nil {
		t.Fatalf("send to %s during the blocked observation: %v", external, err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buffer [64]byte
	count, peer, err := listener.ReadFromUDPAddrPort(buffer[:])
	var networkError net.Error
	if !errors.As(err, &networkError) || !networkError.Timeout() {
		t.Fatalf("request to %s was not blocked: received %d bytes from %s, %v", external, count, peer, err)
	}
	var sent bool
	for name, capture := range captures {
		for _, frame := range testenv.ReadTunnelRuntimeCapture(t, capture) {
			if frame.UDPPayload != marker {
				continue
			}
			sent = sent || name == mappingWANPeer && frame.Outgoing
			if !frame.Outgoing {
				t.Fatalf("gateway forwarded a request for %s on %s with destination %s", external, name, frame.Destination)
			}
		}
	}
	if !sent {
		t.Fatalf("ISP did not transmit the test packet to %s", external)
	}
}

func disableMappingPacketOffloads(t *testing.T, iface string) {
	t.Helper()
	const (
		setTXChecksum = 0x17
		setTSO        = 0x1f
		setGSO        = 0x24
		setGRO        = 0x2c
	)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()

	for _, operation := range [...]uint32{setTSO, setGSO, setGRO, setTXChecksum} {
		request := struct {
			name  [unix.IFNAMSIZ]byte
			value *[2]uint32
			_     [16]byte
		}{value: &[2]uint32{operation, 0}}
		copy(request.name[:], iface)
		_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&request)))
		if errno != 0 {
			t.Fatalf("disable ethtool feature %#x on %s: %v", operation, iface, errno)
		}
	}
}
