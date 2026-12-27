//go:build netns

package runtime_test

// Kernel dataplane adapter for the shared packet contract suite. It launches
// an isolated network and mount namespace, runs real mwan-daemon with
// testdata/packet-contract-kernel.json, and exposes LAN, WAN-48, and WAN-56
// packet endpoints over virtual Ethernet pairs.
//
// For example, sending an IPv6 packet on LAN writes a raw Ethernet frame into
// the LAN peer veth, routes it through Linux nftables and eBPF NPTv6 on the
// gateway namespace, and captures the egress frame on the WAN peer veth.

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
)

const (
	kernelContractChildEnv  = "MWAN_PACKET_CONTRACT_KERNEL_CHILD"
	kernelContractBinaryEnv = "MWAN_PACKET_CONTRACT_KERNEL_BINARY"
)

type kernelEndpoint struct {
	peerIndex int
	peerMAC   net.HardwareAddr
	gwMAC     net.HardwareAddr
	sockV4    int
	sockV6    int
}

type kernelPacketAdapter struct {
	daemon    *testenv.RuntimeDaemon
	endpoints map[packetSide]kernelEndpoint
}

func runKernelPacketContract(t *testing.T) {
	if os.Getenv(kernelContractChildEnv) != "1" {
		binary := ovsMwanBinary(t)
		child := exec.Command(os.Args[0], "-test.run=^TestPacketContract/kernel$", "-test.v")
		child.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
		}
		child.Env = append(
			os.Environ(),
			kernelContractChildEnv+"=1",
			kernelContractBinaryEnv+"="+binary,
		)
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("kernel packet contract child failed: %v\n%s", err, output)
		}

		return
	}

	testenv.MountPrivateRuntimeDirectories(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	gatewayNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gatewayNS.Close()

	peerNS, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer peerNS.Close()
	testenv.SetRuntimeNamespace(t, gatewayNS)

	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/forwarding",
		[]byte("1"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/accept_dad",
		[]byte("0"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/default/accept_dad",
		[]byte("0"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)

	mgmt := &netlink.Dummy{}
	mgmt.Name = "pc-mgmt"
	if err := netlink.LinkAdd(mgmt); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(mgmt); err != nil {
		t.Fatal(err)
	}

	endpoints := map[packetSide]kernelEndpoint{
		sideLAN: setupKernelVeth(
			t, gatewayNS, peerNS, "pc-lan", "pc-lan-peer",
			net.HardwareAddr{0x02, 0x10, 0x00, 0x00, 0x01, 0x01},
			net.HardwareAddr{0x02, 0x10, 0x00, 0x00, 0x01, 0x02},
		),
		sideWAN48: setupKernelVeth(
			t, gatewayNS, peerNS, "pc-wan1", "pc-wan1-peer",
			net.HardwareAddr{0x02, 0x10, 0x00, 0x00, 0x02, 0x01},
			net.HardwareAddr{0x02, 0x10, 0x00, 0x00, 0x02, 0x02},
		),
		sideWAN56: setupKernelVeth(
			t, gatewayNS, peerNS, "pc-wan2", "pc-wan2-peer",
			net.HardwareAddr{0x02, 0x10, 0x00, 0x00, 0x03, 0x01},
			net.HardwareAddr{0x02, 0x10, 0x00, 0x00, 0x03, 0x02},
		),
	}

	configureKernelTopology(t, endpoints)

	root := t.TempDir()
	networkDoc, err := os.ReadFile("testdata/packet-contract-kernel.json")
	if err != nil {
		t.Fatal(err)
	}
	networkPath := filepath.Join(root, "network.json")
	if err := os.WriteFile(networkPath, networkDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	schemaDir, err := filepath.Abs("../../../yangpub/schema")
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.toml")
	configText := fmt.Sprintf(
		`[daemon]
role = "wan"
reconcile_interval = "1h"
lease_directory = %q
[daemon.modules.links]
state_file = %q
[daemon.modules.addresses]
state_file = %q
[daemon.modules.autoconfiguration]
state_file = %q
[api]
socket_path = ""
tcp_addr = ""
[wanconfig]
publish = false
`,
		root,
		filepath.Join(root, "links.json"),
		filepath.Join(root, "addresses.json"),
		filepath.Join(root, "policy.json"),
	)
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}

	binary := os.Getenv(kernelContractBinaryEnv)
	daemon := testenv.StartRuntimeDaemonProcess(
		t,
		binary,
		filepath.Join(root, "kernel-daemon.log"),
		nil,
		"run",
		"--role",
		"wan",
		"--config",
		configPath,
		"--network",
		networkPath,
		"--schema-dir",
		schemaDir,
		"--debug",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)

	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)
	testenv.WaitRuntimeTable(t, daemon, "ip", "mwan_nat", 10*time.Second)
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_mangle", 10*time.Second)
	waitForKernelNPTFilters(t, daemon, []string{"pc-lan", "pc-wan1", "pc-wan2"}, 10*time.Second)
	waitForKernelPolicyRoutes(t, daemon, 10*time.Second)

	adapter := &kernelPacketAdapter{
		daemon:    daemon,
		endpoints: endpoints,
	}
	runPacketContractSuite(t, adapter)
}

func setupKernelVeth(
	t *testing.T,
	gatewayNS, peerNS netns.NsHandle,
	gwName, peerName string,
	gwMAC, peerMAC net.HardwareAddr,
) kernelEndpoint {
	t.Helper()

	veth := &netlink.Veth{PeerName: peerName}
	veth.Name = gwName
	veth.HardwareAddr = gwMAC
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("create veth %s/%s: %v", gwName, peerName, err)
	}
	gwLink, err := netlink.LinkByName(gwName)
	if err != nil {
		t.Fatal(err)
	}
	peerLink, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetHardwareAddr(peerLink, peerMAC); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(gwLink); err != nil {
		t.Fatal(err)
	}

	testenv.SetRuntimeNamespace(t, peerNS)
	peerInNS, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(peerInNS); err != nil {
		t.Fatal(err)
	}
	sockV4 := ovsPacketSocket(t, peerInNS.Attrs().Index, unix.ETH_P_IP)
	sockV6 := ovsPacketSocket(t, peerInNS.Attrs().Index, unix.ETH_P_IPV6)
	testenv.SetRuntimeNamespace(t, gatewayNS)

	return kernelEndpoint{
		peerIndex: peerInNS.Attrs().Index,
		peerMAC:   peerMAC,
		gwMAC:     gwMAC,
		sockV4:    sockV4,
		sockV6:    sockV6,
	}
}

func configureKernelTopology(t *testing.T, endpoints map[packetSide]kernelEndpoint) {
	t.Helper()

	addAddr := func(linkName, cidr string) netlink.Link {
		link, err := netlink.LinkByName(linkName)
		if err != nil {
			t.Fatal(err)
		}
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatal(err)
		}
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrReplace(link, addr); err != nil {
			t.Fatalf("add %s to %s: %v", cidr, linkName, err)
		}

		return link
	}

	addNeigh := func(link netlink.Link, ipStr string, mac net.HardwareAddr) {
		neigh := &netlink.Neigh{
			LinkIndex:    link.Attrs().Index,
			State:        netlink.NUD_PERMANENT,
			IP:           net.ParseIP(ipStr),
			HardwareAddr: mac,
		}
		if err := netlink.NeighSet(neigh); err != nil {
			t.Fatalf("set neighbor %s on %s: %v", ipStr, link.Attrs().Name, err)
		}
	}

	addRoute := func(link netlink.Link, dstCIDR, gwIP string) {
		_, dst, err := net.ParseCIDR(dstCIDR)
		if err != nil {
			t.Fatal(err)
		}
		route := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       dst,
			Gw:        net.ParseIP(gwIP),
		}
		if err := netlink.RouteReplace(route); err != nil {
			t.Fatalf("add route %s via %s on %s: %v", dstCIDR, gwIP, link.Attrs().Name, err)
		}
	}

	lanLink := addAddr("pc-lan", "192.0.2.1/24")
	addAddr("pc-lan", "fd01:203:405:1::1/64")
	addAddr("pc-lan", "fd01:203:406:1::1/64")
	addNeigh(lanLink, "192.0.2.10", endpoints[sideLAN].peerMAC)
	addNeigh(lanLink, pcLAN48V6.String(), endpoints[sideLAN].peerMAC)
	addNeigh(lanLink, pcLAN56V6.String(), endpoints[sideLAN].peerMAC)
	addNeigh(lanLink, pcLAN56ScanV6.String(), endpoints[sideLAN].peerMAC)

	wan1Link := addAddr("pc-wan1", "203.0.113.10/30")
	addAddr("pc-wan1", "2001:db8:fe01::1/64")
	addNeigh(wan1Link, "203.0.113.9", endpoints[sideWAN48].peerMAC)
	addNeigh(wan1Link, "2001:db8:fe01::2", endpoints[sideWAN48].peerMAC)
	addRoute(wan1Link, "0.0.0.0/0", "203.0.113.9")
	if err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: wan1Link.Attrs().Index,
		Gw:        net.ParseIP("2001:db8:fe01::2"),
		Priority:  100,
		Table:     unix.RT_TABLE_MAIN,
	}); err != nil {
		t.Fatalf("add default ipv6 route on pc-wan1: %v", err)
	}

	wan2Link := addAddr("pc-wan2", "2001:db8:fe02::1/64")
	addNeigh(wan2Link, "2001:db8:fe02::2", endpoints[sideWAN56].peerMAC)
	if err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: wan2Link.Attrs().Index,
		Gw:        net.ParseIP("2001:db8:fe02::2"),
		Priority:  200,
		Table:     unix.RT_TABLE_MAIN,
	}); err != nil {
		t.Fatalf("add default ipv6 route on pc-wan2: %v", err)
	}
}

func waitForKernelNPTFilters(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	ifaces []string,
	timeout time.Duration,
) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ready := true
		for _, name := range ifaces {
			link, err := netlink.LinkByName(name)
			if err != nil {
				ready = false

				break
			}
			ingress, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
			if err != nil || len(ingress) == 0 {
				ready = false

				break
			}
			egress, err := netlink.FilterList(link, netlink.HANDLE_MIN_EGRESS)
			if err != nil || len(egress) == 0 {
				ready = false

				break
			}
		}
		if ready {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf(
		"mwan-daemon did not attach tc eBPF NPTv6 filters on %v:\n%s",
		ifaces,
		testenv.RuntimeLogTail(t, daemon, 40),
	)
}

func waitForKernelPolicyRoutes(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	timeout time.Duration,
) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if hasKernelPolicyRule(netlink.FAMILY_V6, 1, 100) &&
			hasKernelPolicyRule(netlink.FAMILY_V6, 2, 200) &&
			hasKernelPolicyRule(netlink.FAMILY_V4, 1, 100) &&
			hasKernelDefaultRoute(netlink.FAMILY_V6, 100) &&
			hasKernelDefaultRoute(netlink.FAMILY_V6, 200) &&
			hasKernelDefaultRoute(netlink.FAMILY_V4, 100) {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf(
		"mwan-daemon did not install kernel policy rules and routes for tables 100 and 200:\n%s",
		testenv.RuntimeLogTail(t, daemon, 40),
	)
}

func hasKernelPolicyRule(family int, mark uint32, table int) bool {
	rules, err := netlink.RuleList(family)
	if err != nil {
		return false
	}
	for _, rule := range rules {
		if rule.Mark == mark && rule.Table == table {
			return true
		}
	}

	return false
}

func hasKernelDefaultRoute(family, table int) bool {
	routes, err := netlink.RouteListFiltered(
		family,
		&netlink.Route{Table: table},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return false
	}
	for _, route := range routes {
		if route.Dst == nil {
			return true
		}
		ones, _ := route.Dst.Mask.Size()
		if ones == 0 {
			return true
		}
	}

	return false
}

func (a *kernelPacketAdapter) send(t *testing.T, side packetSide, l3Packet []byte) {
	t.Helper()

	ep := a.endpoints[side]
	etherType := l3EtherType(t, l3Packet)
	frame := wrapEthernet(ep.peerMAC, ep.gwMAC, etherType, l3Packet)
	sock := ep.sockV6
	if etherType == unix.ETH_P_IP {
		sock = ep.sockV4
	}
	addr := &unix.SockaddrLinklayer{
		Ifindex:  ep.peerIndex,
		Protocol: bits.ReverseBytes16(etherType),
	}
	if err := unix.Sendto(sock, frame, 0, addr); err != nil {
		t.Fatalf("send %s packet on %s: %v", side, ep.gwMAC, err)
	}
}

func (a *kernelPacketAdapter) receive(
	t *testing.T,
	side packetSide,
	etherType uint16,
	timeout time.Duration,
	match func([]byte) bool,
) []byte {
	t.Helper()

	ep := a.endpoints[side]
	sock := ep.sockV6
	if etherType == unix.ETH_P_IP {
		sock = ep.sockV4
	}

	return receiveSingleL3Packet(t, sock, timeout, match)
}

func (a *kernelPacketAdapter) receiveAll(
	t *testing.T,
	side packetSide,
	etherType uint16,
	timeout time.Duration,
	match func([]byte) bool,
	complete func([][]byte) bool,
) [][]byte {
	t.Helper()

	ep := a.endpoints[side]
	sock := ep.sockV6
	if etherType == unix.ETH_P_IP {
		sock = ep.sockV4
	}

	return receiveAllL3Packets(t, sock, timeout, match, complete)
}

func (a *kernelPacketAdapter) assertHealthy(t *testing.T) {
	t.Helper()

	testenv.AssertRuntimeDaemonRunning(t, a.daemon)
}

func l3EtherType(t *testing.T, l3 []byte) uint16 {
	t.Helper()

	if len(l3) == 0 {
		t.Fatal("empty L3 packet")
	}
	switch l3[0] >> 4 {
	case 4:
		return unix.ETH_P_IP
	case 6:
		return unix.ETH_P_IPV6
	default:
		t.Fatalf("unexpected IP version %d", l3[0]>>4)

		return 0
	}
}

func wrapEthernet(src, dst net.HardwareAddr, etherType uint16, l3 []byte) []byte {
	frame := make([]byte, 14+len(l3))
	copy(frame[0:6], dst)
	copy(frame[6:12], src)
	binary.BigEndian.PutUint16(frame[12:14], etherType)
	copy(frame[14:], l3)

	return frame
}

func receiveSingleL3Packet(
	t *testing.T,
	sock int,
	timeout time.Duration,
	match func([]byte) bool,
) []byte {
	t.Helper()

	poll := []unix.PollFd{{Fd: int32(sock), Events: unix.POLLIN}}
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil
		}
		waitMS := min(max(int(remaining.Milliseconds()), 1), 50)
		if pollOVSPackets(t, poll, waitMS) == 0 {
			continue
		}
		var buf [4096]byte
		n, _, err := unix.Recvfrom(sock, buf[:], 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				continue
			}
			t.Fatal(err)
		}
		if n <= 14 {
			continue
		}
		l3 := append([]byte(nil), buf[14:n]...)
		if match == nil || match(l3) {
			return l3
		}
	}
}

func receiveAllL3Packets(
	t *testing.T,
	sock int,
	timeout time.Duration,
	match func([]byte) bool,
	complete func([][]byte) bool,
) [][]byte {
	t.Helper()

	poll := []unix.PollFd{{Fd: int32(sock), Events: unix.POLLIN}}
	deadline := time.Now().Add(timeout)
	var captured [][]byte
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return captured
		}
		waitMS := min(max(int(remaining.Milliseconds()), 1), 50)
		if pollOVSPackets(t, poll, waitMS) == 0 {
			continue
		}
		var buf [4096]byte
		n, _, err := unix.Recvfrom(sock, buf[:], 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
				continue
			}
			t.Fatal(err)
		}
		if n <= 14 {
			continue
		}
		l3 := append([]byte(nil), buf[14:n]...)
		if match != nil && !match(l3) {
			continue
		}
		captured = append(captured, l3)
		if complete != nil && complete(captured) {
			return captured
		}
	}
}
