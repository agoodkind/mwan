//go:build netns

package runtime_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

// An OVS internal port created after the WAN daemon starts uses owner: mwan
// without a hardware-address match or setup script. The daemon brings the port
// up, installs its IPv4 and IPv6 addresses and route, resolves ARP and IPv6
// Neighbor Discovery through OpenFlow rules, and reloads BGP BFD timers on SIGHUP.

func TestOVSNamedInternalPortOwnerMWAN(t *testing.T) {
	runOVSPacketTest(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			run := func(program string, args ...string) string {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				out, err := exec.CommandContext(ctx, program, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("%s %v: %v: %s", program, args, err, out)
				}

				return string(out)
			}

			const peerNS = "nl-peer"
			run("ip", "netns", "add", peerNS)
			t.Cleanup(func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if out, err := exec.CommandContext(
					cleanupCtx,
					"ip",
					"netns",
					"delete",
					peerNS,
				).CombinedOutput(); err != nil {
					t.Errorf("remove %s: %v: %s", peerNS, err, out)
				}
			})

			ovsPacketLink(t, "wire-ovs", "wire-peer")
			ovsPacketLink(t, "mgmt-in", "mgmt-peer")
			run("ip", "link", "set", "wire-peer", "netns", peerNS)
			run("ip", "-n", peerNS, "addr", "add", "100.64.1.1/24", "dev", "wire-peer")
			run("ip", "-n", peerNS, "addr", "add", "fd20:bf2::1/64", "dev", "wire-peer", "nodad")
			run("ip", "-n", peerNS, "link", "set", "wire-peer", "up")

			observedBFD := startPeerBFDResponder(t, peerNS, "fd20:bf2::1", "fd20:bf2::2")

			document := `{
  "ietf-interfaces:interfaces": {
    "interface": [
      {
        "name": "mgmt-in",
        "type": "iana-if-type:other"
      },
      {
        "name": "wire-ovs",
        "type": "iana-if-type:other"
      },
      {
        "name": "probe-a",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:connection-id": "isp-a",
        "goodkind-mwan-steering:owner": "mwan",
        "goodkind-mwan-steering:link": {
          "mtu": 1500
        },
        "ietf-ip:ipv4": {
          "enabled": true,
          "address": [
            {
              "ip": "100.64.1.2",
              "prefix-length": 24
            }
          ],
          "goodkind-mwan-steering:route": [
            {
              "destination": "198.51.100.0/24",
              "gateway": "100.64.1.1"
            }
          ]
        },
        "ietf-ip:ipv6": {
          "enabled": true,
          "address": [
            {
              "ip": "fd20:bf2::2",
              "prefix-length": 64
            }
          ]
        },
        "goodkind-mwan-steering:wan": {
          "name": "isp-a",
          "bgp-session": [
            {
              "name": "peer-a",
              "peer-address": "fd20:bf2::1",
              "local-address": "fd20:bf2::2",
              "local-as": 65001,
              "remote-as": 65002,
              "family": ["ipv6-unicast"],
              "keepalive": 3,
              "hold": 9,
              "connect-retry": 2,
              "route-metric": 313,
              "bfd": {
                "min-tx-millis": 100,
                "min-rx-millis": 100,
                "multiplier": 3
              }
            }
          ]
        }
      }
    ],
    "goodkind-mwan-steering:steering-group": {
      "routes": {
        "internal-interface": ["mgmt-in"]
      },
      "firewall": {
        "management-interface": "mgmt-in",
        "management-service": [{"protocol": "tcp", "port": 22}]
      }
    },
    "goodkind-mwan-steering:dataplane": "ovs",
    "goodkind-mwan-steering:ovs": {
      "database-socket": "` + ovs.DatabaseSocket + `",
      "startup-timeout-millis": 10000,
      "status-poll-millis": 50,
      "port-retry-max-millis": 300000,
      "bridge": "br-named",
      "datapath-type": "netdev",
      "port": [
        {"name": "wire-ovs", "type": "system"},
        {"name": "probe-a", "type": "internal"}
      ],
      "openflow": {
        "update-timeout-millis": 2500,
        "reconnect-max-millis": 1000,
        "socket": "` + ovs.ManagementSocket("br-named") + `",
        "flow": [
          {
            "name": "probe-a-arp-out",
            "priority": 400,
            "match": {"in-port": "probe-a", "protocol": "arp"},
            "action": [{"id": 1, "output": "wire-ovs"}]
          },
          {
            "name": "probe-a-arp-in",
            "priority": 400,
            "match": {"in-port": "wire-ovs", "protocol": "arp"},
            "action": [{"id": 1, "output": "probe-a"}]
          },
          {
            "name": "probe-a-nd-ns-out",
            "priority": 400,
            "match": {
              "in-port": "probe-a",
              "protocol": "icmp6",
              "icmpv6-type": 135
            },
            "action": [{"id": 1, "output": "wire-ovs"}]
          },
          {
            "name": "probe-a-nd-na-out",
            "priority": 400,
            "match": {
              "in-port": "probe-a",
              "protocol": "icmp6",
              "icmpv6-type": 136
            },
            "action": [{"id": 1, "output": "wire-ovs"}]
          },
          {
            "name": "probe-a-nd-ns-in",
            "priority": 400,
            "match": {
              "in-port": "wire-ovs",
              "protocol": "icmp6",
              "icmpv6-type": 135
            },
            "action": [{"id": 1, "output": "probe-a"}]
          },
          {
            "name": "probe-a-nd-na-in",
            "priority": 400,
            "match": {
              "in-port": "wire-ovs",
              "protocol": "icmp6",
              "icmpv6-type": 136
            },
            "action": [{"id": 1, "output": "probe-a"}]
          },
          {
            "name": "probe-a-icmp-out",
            "priority": 300,
            "match": {"in-port": "probe-a", "protocol": "icmp"},
            "action": [{"id": 1, "output": "wire-ovs"}]
          },
          {
            "name": "probe-a-icmp-in",
            "priority": 300,
            "match": {"in-port": "wire-ovs", "protocol": "icmp"},
            "action": [{"id": 1, "output": "probe-a"}]
          },
          {
            "name": "probe-a-icmp6-out",
            "priority": 300,
            "match": {"in-port": "probe-a", "protocol": "icmp6"},
            "action": [{"id": 1, "output": "wire-ovs"}]
          },
          {
            "name": "probe-a-icmp6-in",
            "priority": 300,
            "match": {"in-port": "wire-ovs", "protocol": "icmp6"},
            "action": [{"id": 1, "output": "probe-a"}]
          },
          {
            "name": "probe-a-ipv6-out",
            "priority": 200,
            "match": {"in-port": "probe-a", "protocol": "ipv6"},
            "action": [{"id": 1, "output": "wire-ovs"}]
          },
          {
            "name": "probe-a-ipv6-in",
            "priority": 200,
            "match": {"in-port": "wire-ovs", "protocol": "ipv6"},
            "action": [{"id": 1, "output": "probe-a"}]
          }
        ]
      }
    }
  }
}`

			path := filepath.Join(t.TempDir(), "network.json")
			writeOVSPacketDocument(t, path, document)
			extra := fmt.Sprintf(
				"[daemon.modules.bgp_sessions]\nstate_file = %q\n[bgp]\nrouter_id = \"100.64.1.2\"\n",
				filepath.Join(t.TempDir(), "bgp.json"),
			)
			service := launchOVSPacketService(
				t,
				path,
				writeOVSPacketConfig(t, 200*time.Millisecond, extra),
			)
			startPID := service.pid
			startTime := readProcStartTime(t, startPID)

			const bfdObserveWait = 15 * time.Second

			// Wait for GoBGP BFD control packets carrying the initial 100 ms DesiredMinTxInterval.
			waitForBFDDesiredMinTx(t, observedBFD, 100_000, bfdObserveWait)

			link, err := netlink.LinkByName("probe-a")
			if err != nil {
				t.Fatalf("probe-a absent after BFD startup: %v", err)
			}

			wantV4 := netip.MustParseAddr("100.64.1.2")
			wantV6 := netip.MustParseAddr("fd20:bf2::2")
			if link.Attrs().Flags&unix.IFF_UP == 0 ||
				!hasAssignedAddr(link, netlink.FAMILY_V4, wantV4) ||
				!hasAssignedAddr(link, netlink.FAMILY_V6, wantV6) ||
				!hasStaticRoute(link, "198.51.100.0/24", "100.64.1.1") {
				t.Fatal(
					"mwan did not raise, address, and route late-appearing OVS internal port probe-a",
				)
			}

			run("ping", "-n", "-w", "3", "-c", "1", "100.64.1.1")
			run("ping", "-6", "-n", "-w", "3", "-c", "1", "fd20:bf2::1")

			neigh := run("ip", "neigh", "show", "dev", "probe-a")
			if !strings.Contains(neigh, "100.64.1.1") || !strings.Contains(neigh, "fd20:bf2::1") {
				t.Fatalf(
					"expected dynamic ARP and IPv6 neighbor entries on probe-a, got:\n%s",
					neigh,
				)
			}

			if strings.Contains(neigh, "PERMANENT") {
				t.Fatalf("expected dynamic neighbors without PERMANENT entries, got:\n%s", neigh)
			}

			updated := strings.Replace(document, `"min-tx-millis": 100`, `"min-tx-millis": 150`, 1)
			writeOVSPacketDocument(t, path, updated)
			service.reload(t)

			if err := unix.Kill(startPID, 0); err != nil {
				t.Fatalf("daemon PID %d not alive after SIGHUP: %v", startPID, err)
			}

			if afterStartTime := readProcStartTime(t, startPID); afterStartTime != startTime {
				t.Fatalf(
					"daemon PID %d start time changed across SIGHUP: %q -> %q",
					startPID,
					startTime,
					afterStartTime,
				)
			}

			// Verify live BFD control packets switch from 100000 us to 150000 us after SIGHUP.
			waitForBFDDesiredMinTx(t, observedBFD, 150_000, bfdObserveWait)
		},
	)
}

func startPeerBFDResponder(
	t *testing.T,
	peerNSName string,
	localIP string,
	remoteIP string,
) <-chan uint32 {
	t.Helper()

	observed := make(chan uint32, 64)
	ready := make(chan error, 1)
	stop := make(chan struct{})
	done := make(chan struct{})

	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		origNS, err := netns.Get()
		if err != nil {
			ready <- err
			return
		}
		defer func() {
			_ = netns.Set(origNS)
			_ = origNS.Close()
		}()

		targetNS, err := netns.GetFromName(peerNSName)
		if err != nil {
			ready <- err
			return
		}
		defer func() { _ = targetNS.Close() }()

		if err := netns.Set(targetNS); err != nil {
			ready <- err
			return
		}

		listenAddr, err := net.ResolveUDPAddr("udp6", fmt.Sprintf("[%s]:3784", localIP))
		if err != nil {
			ready <- err
			return
		}

		rxConn, err := net.ListenUDP("udp6", listenAddr)
		if err != nil {
			ready <- err
			return
		}
		defer func() { _ = rxConn.Close() }()

		srcAddr := netip.MustParseAddr(localIP)
		dstAddr := netip.MustParseAddr(remoteIP)
		txRaw, err := net.ListenIP("ip6:udp", &net.IPAddr{IP: srcAddr.AsSlice()})
		if err != nil {
			ready <- err
			return
		}
		defer func() { _ = txRaw.Close() }()

		rawConn, err := txRaw.SyscallConn()
		if err != nil {
			ready <- err
			return
		}

		var hopErr error
		if ctrlErr := rawConn.Control(func(fd uintptr) {
			hopErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 255)
		}); ctrlErr != nil {
			ready <- ctrlErr
			return
		}

		if hopErr != nil {
			ready <- hopErr
			return
		}

		go func() {
			<-stop
			_ = rxConn.Close()
		}()

		ready <- nil

		const (
			bfdMinPacketLen = 24
			bfdVersion1     = 0x20
			bfdFlagPoll     = 0x20
			bfdFlagFinal    = 0x10
			bfdStateDown    = 1
			bfdStateInit    = 2
			bfdStateUp      = 3
			localDiscrim    = uint32(0x12345678)
		)

		dstIPAddr := &net.IPAddr{IP: dstAddr.AsSlice()}
		buf := make([]byte, 128)
		for {
			n, _, err := rxConn.ReadFromUDP(buf)
			if err != nil {
				return
			}

			if n < bfdMinPacketLen || buf[0]&0xe0 != bfdVersion1 {
				continue
			}

			peerState := (buf[1] >> 6) & 0x03
			peerDiscrim := binary.BigEndian.Uint32(buf[4:8])
			desiredMinTx := binary.BigEndian.Uint32(buf[12:16])

			var replyState byte
			switch peerState {
			case bfdStateDown:
				replyState = bfdStateInit
			case bfdStateInit, bfdStateUp:
				replyState = bfdStateUp
			default:
				replyState = bfdStateDown
			}

			var reply [bfdMinPacketLen]byte
			reply[0] = bfdVersion1
			reply[1] = replyState << 6
			if buf[1]&bfdFlagPoll != 0 {
				reply[1] |= bfdFlagFinal
			}
			reply[2] = 3
			reply[3] = bfdMinPacketLen
			binary.BigEndian.PutUint32(reply[4:8], localDiscrim)
			binary.BigEndian.PutUint32(reply[8:12], peerDiscrim)
			binary.BigEndian.PutUint32(reply[12:16], 100_000)
			binary.BigEndian.PutUint32(reply[16:20], 100_000)
			udpPacket := buildUDPv6BFDReply(srcAddr.As16(), dstAddr.As16(), reply[:])
			_, _ = txRaw.WriteToIP(udpPacket, dstIPAddr)

			select {
			case observed <- desiredMinTx:
			default:
			}
		}
	}()

	if err := <-ready; err != nil {
		t.Fatalf("start peer BFD responder: %v", err)
	}

	t.Cleanup(func() {
		close(stop)
		<-done
	})

	return observed
}

func buildUDPv6BFDReply(src16, dst16 [16]byte, payload []byte) []byte {
	const (
		udpHeaderLen = 8
		srcPort      = 49152
		dstPort      = 3784
	)

	packet := make([]byte, udpHeaderLen+len(payload))
	binary.BigEndian.PutUint16(packet[0:2], srcPort)
	binary.BigEndian.PutUint16(packet[2:4], dstPort)
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)))
	copy(packet[udpHeaderLen:], payload)

	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src16[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst16[i : i+2]))
	}

	sum += uint32(len(packet))
	sum += unix.IPPROTO_UDP
	for i := 0; i < len(packet); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(packet[i : i+2]))
	}

	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}

	csum := ^uint16(sum)
	if csum == 0 {
		csum = 0xffff
	}

	binary.BigEndian.PutUint16(packet[6:8], csum)

	return packet
}

func waitForBFDDesiredMinTx(
	t *testing.T,
	observed <-chan uint32,
	wantMicros uint32,
	timeout time.Duration,
) {
	t.Helper()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var last uint32
	for {
		select {
		case got := <-observed:
			last = got
			if got == wantMicros {
				return
			}
		case <-timer.C:
			t.Fatalf(
				"BFD DesiredMinTxInterval did not reach %d us before deadline (last=%d us)",
				wantMicros,
				last,
			)
		}
	}
}

func readProcStartTime(t *testing.T, pid int) string {
	t.Helper()
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/stat: %v", pid, err)
	}

	raw := string(data)
	closeParen := strings.LastIndexByte(raw, ')')
	if closeParen < 0 || closeParen+2 >= len(raw) {
		t.Fatalf("unexpected /proc/%d/stat format: %q", pid, raw)
	}

	// Field 22 (starttime) is index 19 after the closing ')' and space (field 3 is index 0).
	fields := strings.Fields(raw[closeParen+2:])
	if len(fields) <= 19 {
		t.Fatalf("short /proc/%d/stat fields: %q", pid, raw)
	}

	return fields[19]
}

func hasAssignedAddr(link netlink.Link, family int, want netip.Addr) bool {
	addrs, err := netlink.AddrList(link, family)
	if err != nil {
		return false
	}

	for _, entry := range addrs {
		ip, ok := netip.AddrFromSlice(entry.IP)
		if !ok {
			continue
		}

		if ip.Unmap() == want && entry.Flags&unix.IFA_F_TENTATIVE == 0 {
			return true
		}
	}

	return false
}

func hasStaticRoute(link netlink.Link, destination, gateway string) bool {
	routes, err := netlink.RouteList(link, netlink.FAMILY_V4)
	if err != nil {
		return false
	}

	for _, route := range routes {
		if route.Dst != nil && route.Dst.String() == destination &&
			route.Gw != nil && route.Gw.String() == gateway {
			return true
		}
	}

	return false
}

// TestOVSHealthConditions uses these helpers to check packet delivery while
// mwan stops and starts against a running software switch. Each UDP source port
// identifies one IPv6 packet. Packet capture checks for duplicates and counts
// lost packets. A new switch rule identifies the restarted process, and
// GetStatus shows when probe results have not yet reached healthy.

func waitForOVSRestartFlow(t *testing.T, bridge string) {
	t.Helper()
	deadline := time.Now().Add(ovsReconcileWait)
	var output []byte
	for time.Now().Before(deadline) {
		var err error
		output, err = runOVSTestCommand(
			t,
			"ovs-ofctl",
			"-O",
			"OpenFlow15",
			"dump-flows",
			bridge,
			"dl_type=0x88b5",
		)
		if err != nil {
			t.Fatalf("read restart flow: %v: %s", err, output)
		}
		if bytes.Contains(output, []byte("priority=321,")) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("restarted service did not install priority 321: %s", output)
}

func checkOVSProbeState(t *testing.T, socket string, firstHealthy, secondHealthy bool) {
	t.Helper()
	deadline := time.Now().Add(ovsReconcileWait)
	var lastProviders []*mwanv1.ProviderStatus
	var lastErr error
	for time.Now().Before(deadline) {
		providers, err := readProviderStatuses(t.Context(), socket)
		lastErr = err
		if err == nil {
			lastProviders = providers
			byName := make(map[string]*mwanv1.ProviderStatus, len(providers))
			for _, provider := range providers {
				byName[provider.GetName()] = provider
			}
			first, firstOK := byName["wan-a"]
			second, secondOK := byName["wan-b"]
			if firstOK && secondOK &&
				first.GetIpv4Healthy() == firstHealthy &&
				second.GetIpv4Healthy() == secondHealthy {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf(
		"wanted wan-a=%t wan-b=%t, last providers=%+v err=%v",
		firstHealthy,
		secondHealthy,
		lastProviders,
		lastErr,
	)
}

func readProviderStatuses(
	ctx context.Context,
	socket string,
) ([]*mwanv1.ProviderStatus, error) {
	conn, err := grpc.NewClient(
		"unix://"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	callCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	resp, err := mwanv1.NewMwanDaemonClient(conn).GetStatus(
		callCtx,
		&mwanv1.GetStatusRequest{},
	)
	if err != nil {
		return nil, err
	}

	return resp.GetProviders(), nil
}

type ovsRestartTraffic struct {
	sent     int
	received atomic.Int32
	stop     func()
}

func (stream *ovsRestartTraffic) sample(t *testing.T) int32 {
	t.Helper()
	start := stream.received.Load()
	deadline := time.Now().Add(ovsReconcileWait)
	for time.Now().Before(deadline) {
		if count := stream.received.Load(); count >= start+10 {
			return count
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("IPv6 output stopped at %d packets", stream.received.Load())
	return 0
}

func startOVSRestartTraffic(t *testing.T, input, selected int) *ovsRestartTraffic {
	t.Helper()
	const family = layers.EthernetTypeIPv6
	const firstPort = 30000
	const marker = "mwan continuous restart traffic"
	const capacity = 4096
	var packets [capacity][]byte
	for index := range packets {
		packets[index] = ovsIPFrame(
			t,
			family,
			layers.UDPPort(firstPort+index),
			gopacket.Payload(marker),
		)
	}
	sender := ovsPacketSocket(t, input, uint16(family))
	receiver := ovsPacketSocket(t, selected, uint16(family))
	address := &unix.SockaddrLinklayer{
		Ifindex:  input,
		Protocol: bits.ReverseBytes16(uint16(family)),
	}
	stream := &ovsRestartTraffic{}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		var seen [capacity]bool
		var buffer [1500]byte
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		var drainUntil time.Time
		for range ticker.C {
			if ctx.Err() == nil {
				if stream.sent == len(packets) {
					done <- fmt.Errorf("restart exceeded %d packets", stream.sent)
					return
				}
				if err := unix.Sendto(sender, packets[stream.sent], 0, address); err != nil {
					done <- err
					return
				}
				stream.sent++
			} else if drainUntil.IsZero() {
				drainUntil = time.Now().Add(300 * time.Millisecond)
			}
			for {
				length, _, err := unix.Recvfrom(receiver, buffer[:], 0)
				if err == unix.EAGAIN {
					break
				}
				if err != nil {
					done <- err
					return
				}
				packet := gopacket.NewPacket(
					buffer[:length],
					layers.LayerTypeEthernet,
					gopacket.Default,
				)
				udp, ok := packet.TransportLayer().(*layers.UDP)
				if !ok || !bytes.Equal(udp.Payload, []byte(marker)) {
					continue
				}
				index := int(udp.SrcPort) - firstPort
				if index < 0 || index >= stream.sent || seen[index] {
					done <- fmt.Errorf("unexpected IPv6 packet on source port %d", udp.SrcPort)
					return
				}
				seen[index] = true
				stream.received.Add(1)
			}
			if !drainUntil.IsZero() &&
				(int(stream.received.Load()) == stream.sent || time.Now().After(drainUntil)) {
				done <- nil
				return
			}
		}
	}()
	stream.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		if int(stream.received.Load()) != stream.sent {
			t.Errorf(
				"restart forwarded %d of %d IPv6 packets on hc-a",
				stream.received.Load(),
				stream.sent,
			)
		}
	})
	t.Cleanup(stream.stop)
	return stream
}
