//go:build protocol

package protocol_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	dhcpv6ExpiryShortAddress     = "2001:db8:30::100/128"
	dhcpv6ExpiryDelegatedAddress = "2001:db8:30::1/128"
	dhcpv6ExpiryValidAfter       = 6 * time.Second
	dhcpv6ExpirySettleAfter      = 3 * time.Second
)

func TestOwnedDHCPv6IAShortAddressExpiryKeepsRoutesRuntime(t *testing.T) {
	if os.Getenv(dhcpv6RuntimeChildEnv) == "1" {
		runOwnedDHCPv6IAShortAddressExpiry(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), dhcpv6RuntimeChildEnv+"=1", dhcpv6RuntimeBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated DHCPv6 IA expiry daemon test: %v: %s", err, output)
	}
}

func runOwnedDHCPv6IAShortAddressExpiry(t *testing.T) {
	testenv.MountPrivateRuntimeDirectories(t)
	t.Setenv("SYSREPO_REPOSITORY_PATH", t.TempDir())
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root := t.TempDir()
	networkDir := filepath.Join(root, "mwan")
	if err := os.MkdirAll(networkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, schemaDir, "/usr/local/share/wanconfig/yang")
	networkdDir := filepath.Join(root, "networkd")
	if err := os.MkdirAll(networkdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	writeDHCPv6IARuntimeNetwork(t, networkDir, true)
	if _, err := networkload.Load(
		filepath.Join(networkDir, "network.json"),
		schemaDir,
	); err != nil {
		t.Fatalf("load runtime network: %v", err)
	}
	configPath := filepath.Join(root, "config.toml")
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[daemon.modules.links]\nstate_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = true\n",
		filepath.Join(root, "owned-links.json"),
		filepath.Join(root, "owned-addresses.json"),
		filepath.Join(root, "kernel-policy.json"),
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"mgmt-host",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	downstream := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"lan-host",
		[]string{"192.0.2.1/29", "2001:db8:b01:fe::3/64"},
		[]string{"192.0.2.2/29", "2001:db8:b01:fe::2/64"},
		"",
	)
	defer downstream.Namespace.Close()
	provider := testenv.NewRuntimePeer(t, gateway, "wan-under", "wan-host", nil, nil, "")
	defer provider.Namespace.Close()
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	parent, err := netlink.LinkByName("wan-host")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: "wan-vlan", ParentIndex: parent.Attrs().Index},
		VlanId:    101,
	}); err != nil {
		t.Fatal(err)
	}
	testenv.ConfigureRuntimeLink(t, "wan-vlan", []string{"2001:db8:2::2/64"})
	testenv.WaitAutoconfigurationLinkLocal(t, "wan-vlan")
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/wan-vlan/forwarding",
		[]byte("1\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	testenv.AddMappedRuntimeRoute(t, "2001:db8:30::/60", "2001:db8:2::1", "wan-vlan")
	testenv.SetRuntimeNamespace(t, downstream.Namespace)
	testenv.AddMappedRuntimeRoute(t, "2001:db8:2::/64", "2001:db8:b01:fe::3", "lan-host")
	testenv.SetRuntimeNamespace(t, gateway)
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/forwarding",
		[]byte("1\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	testenv.AddMappedRuntimeRoute(t, "2001:db8:b01::/60", "", "enmwanbr0")
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	shorten := make(chan struct{})
	replies, stopServer := startDHCPv6IAUnequalServer(t, shorten)
	defer stopServer()
	stopRouter := startDHCPv6RuntimeRouter(t, true)
	defer stopRouter()
	testenv.SetRuntimeNamespace(t, gateway)
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpv6RuntimeBinaryEnv),
		configPath,
		root,
		"dhcpv6ia-expiry",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	waitDHCPv6IAReply(t, replies, "Request")
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", dhcpv6ExpiryShortAddress, true)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", dhcpv6ExpiryDelegatedAddress, true)
	waitDHCPv6ExpiryRouting(t, daemon)
	link, err := netlink.LinkByName("enwan0")
	if err != nil {
		t.Fatal(err)
	}
	updates := make(chan netlink.AddrUpdate, 16)
	stopUpdates := make(chan struct{})
	if err := netlink.AddrSubscribe(updates, stopUpdates); err != nil {
		t.Fatal(err)
	}
	defer func() {
		close(stopUpdates)
		for range updates {
		}
	}()
	close(shorten)
	replied := waitDHCPv6IAReply(t, replies, "Renew")
	stopServer()
	until := replied.Add(dhcpv6ExpiryValidAfter + dhcpv6ExpirySettleAfter)
	assertDHCPv6ExpiryRoutingHeld(t, daemon, until, link.Attrs().Index, updates)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", dhcpv6ExpiryDelegatedAddress, true)
}

func waitDHCPv6ExpiryRouting(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	missing := ""
	for time.Now().Before(deadline) {
		missing = dhcpv6ExpiryMissingRouting()
		if missing == "" {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"IPv6 WAN routing did not become ready: missing %s; daemon: %s",
		missing,
		testenv.RuntimeLogTail(t, daemon, 40),
	)
}

func assertDHCPv6ExpiryRoutingHeld(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	until time.Time,
	linkIndex int,
	updates <-chan netlink.AddrUpdate,
) {
	t.Helper()
	started := time.Now()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	shortLifetimeApplied := false
	shortAddressGone := false
	for time.Now().Before(until) || !shortAddressGone || !shortLifetimeApplied {
		if time.Since(until) > 10*time.Second {
			t.Fatalf(
				"short-lived address %s renewal and expiry incomplete: short_lifetime_applied=%t short_address_gone=%t daemon: %s",
				dhcpv6ExpiryShortAddress,
				shortLifetimeApplied,
				shortAddressGone,
				testenv.RuntimeLogTail(t, daemon, 40),
			)
		}
		if missing := dhcpv6ExpiryMissingRouting(); missing != "" {
			routes, _ := netlink.RouteListFiltered(
				netlink.FAMILY_V6,
				&netlink.Route{Table: dhcpv6ExpiryWANTable},
				netlink.RT_FILTER_TABLE,
			)
			rules, _ := netlink.RuleList(netlink.FAMILY_V6)
			t.Fatalf(
				"IPv6 WAN routing lost %s after %s while the short-lived address expired: short_address_gone=%t table=%v rules=%v daemon: %s",
				missing,
				time.Since(started),
				shortAddressGone,
				routes,
				rules,
				testenv.RuntimeLogTail(t, daemon, 60),
			)
		}
		_, shortAddressPresent := runtimeIPv6AddressFlags(t, "enwan0", dhcpv6ExpiryShortAddress)
		shortAddressGone = !shortAddressPresent
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		select {
		case update, ok := <-updates:
			if !ok {
				t.Fatal("DHCPv6 expiry address subscription closed")
			}
			if observeDHCPv6ExpiryAddress(t, daemon, linkIndex, update) {
				shortLifetimeApplied = true
			}
		case <-poll.C:
		}
	}
	for range len(updates) {
		observeDHCPv6ExpiryAddress(t, daemon, linkIndex, <-updates)
	}
}

func observeDHCPv6ExpiryAddress(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	linkIndex int,
	update netlink.AddrUpdate,
) bool {
	t.Helper()
	if update.LinkIndex != linkIndex {
		return false
	}
	address := update.LinkAddress.String()
	if address == dhcpv6ExpiryDelegatedAddress && !update.NewAddr {
		t.Fatalf(
			"delegated address %s was deleted from enwan0 during IA_NA expiry: %s",
			address, testenv.RuntimeLogTail(t, daemon, 60),
		)
	}
	return address == dhcpv6ExpiryShortAddress && update.NewAddr &&
		update.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) == 0 &&
		update.ValidLft > 0 && time.Duration(update.ValidLft)*time.Second <= dhcpv6ExpiryValidAfter
}

const (
	dhcpv6TentativeLeasedAddress = "2001:db8:2::100/128"
	dhcpv6TentativeEdge          = "2001:db8:30::1/128"
	dhcpv6TentativeLinkLocal     = "fe80::5/64"
	dhcpv6TentativeDADTransmits  = "3"
	dhcpv6TentativeAddrGenNone   = "1"
	dhcpv6TentativeWait          = 20 * time.Second
)

func TestOwnedDHCPv6IATentativeAddressInstallsNPTEdgeRuntime(t *testing.T) {
	if os.Getenv(dhcpv6RuntimeChildEnv) == "1" {
		runOwnedDHCPv6IATentativeAddress(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), dhcpv6RuntimeChildEnv+"=1", dhcpv6RuntimeBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated DHCPv6 IA tentative address daemon test: %v: %s", err, output)
	}
}

func runOwnedDHCPv6IATentativeAddress(t *testing.T) {
	testenv.MountPrivateRuntimeDirectories(t)
	t.Setenv("SYSREPO_REPOSITORY_PATH", t.TempDir())
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root := t.TempDir()
	networkDir := filepath.Join(root, "mwan")
	if err := os.MkdirAll(networkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, schemaDir, "/usr/local/share/wanconfig/yang")
	networkdDir := filepath.Join(root, "networkd")
	if err := os.MkdirAll(networkdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	writeDHCPv6IARuntimeNetwork(t, networkDir, true)
	if _, err := networkload.Load(
		filepath.Join(networkDir, "network.json"),
		schemaDir,
	); err != nil {
		t.Fatalf("load runtime network: %v", err)
	}
	configPath := filepath.Join(root, "config.toml")
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[daemon.modules.links]\nstate_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = true\n",
		filepath.Join(root, "owned-links.json"),
		filepath.Join(root, "owned-addresses.json"),
		filepath.Join(root, "kernel-policy.json"),
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"mgmt-host",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	downstream := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"lan-host",
		[]string{"192.0.2.1/29", "2001:db8:b01:fe::3/64"},
		[]string{"192.0.2.2/29", "2001:db8:b01:fe::2/64"},
		"",
	)
	defer downstream.Namespace.Close()
	provider := testenv.NewRuntimePeer(t, gateway, "wan-under", "wan-host", nil, nil, "")
	defer provider.Namespace.Close()
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	parent, err := netlink.LinkByName("wan-host")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: "wan-vlan", ParentIndex: parent.Attrs().Index},
		VlanId:    101,
	}); err != nil {
		t.Fatal(err)
	}
	testenv.ConfigureRuntimeLink(t, "wan-vlan", []string{"2001:db8:2::2/64"})
	testenv.WaitAutoconfigurationLinkLocal(t, "wan-vlan")
	testenv.SetRuntimeNamespace(t, downstream.Namespace)
	testenv.AddMappedRuntimeRoute(t, "2001:db8:2::/64", "2001:db8:b01:fe::3", "lan-host")
	testenv.SetRuntimeNamespace(t, gateway)
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/forwarding",
		[]byte("1\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	testenv.AddMappedRuntimeRoute(t, "2001:db8:b01::/60", "", "enmwanbr0")
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	for _, directory := range []string{
		filepath.Join(root, "kea-run"),
		filepath.Join(root, "kea-state"),
	} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	testenv.BindStartupDirectory(t, filepath.Join(root, "kea-run"), "/run/kea")
	testenv.BindStartupDirectory(t, filepath.Join(root, "kea-state"), "/var/lib/kea")
	service := startDHCPv6IARuntimeKea(t, root, true)
	defer func() {
		testenv.SetRuntimeNamespace(t, provider.Namespace)
		testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
		testenv.SetRuntimeNamespace(t, gateway)
	}()
	testenv.SetRuntimeNamespace(t, gateway)
	// The DHCPv6 client needs a link-local address before duplicate address
	// detection finishes on the static address. The test adds that link-local
	// address without duplicate address detection.
	for name, value := range map[string]string{
		"dad_transmits": dhcpv6TentativeDADTransmits,
		"addr_gen_mode": dhcpv6TentativeAddrGenNone,
	} {
		if err := os.WriteFile(
			"/proc/sys/net/ipv6/conf/default/"+name,
			[]byte(value),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
	}
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpv6RuntimeBinaryEnv),
		configPath,
		root,
		"dhcpv6ia-tentative",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	addDHCPv6TentativeLinkLocal(t, daemon)
	waitNPTEdgeBeforeLeasedAddressReady(t, daemon)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", dhcpv6TentativeEdge, true)
}

func addDHCPv6TentativeLinkLocal(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	deadline := time.Now().Add(dhcpv6TentativeWait)
	for time.Now().Before(deadline) {
		link, err := netlink.LinkByName("enwan0")
		if err == nil {
			address, err := netlink.ParseAddr(dhcpv6TentativeLinkLocal)
			if err != nil {
				t.Fatal(err)
			}
			address.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(link, address); err != nil {
				t.Fatalf("add link-local address to enwan0: %v", err)
			}
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("daemon did not create enwan0: %s", testenv.RuntimeLogTail(t, daemon, 60))
}

func waitNPTEdgeBeforeLeasedAddressReady(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	deadline := time.Now().Add(dhcpv6TentativeWait)
	for time.Now().Before(deadline) {
		leasedFlags, leased := runtimeIPv6AddressFlags(t, "enwan0", dhcpv6TentativeLeasedAddress)
		_, edged := runtimeIPv6AddressFlags(t, "enwan0", dhcpv6TentativeEdge)
		leasedReady := leased && leasedFlags&unix.IFA_F_TENTATIVE == 0
		if leasedReady {
			t.Fatalf(
				"The kernel finished duplicate address detection for IA_NA address %s before the test observed NPT edge %s: edge=%t; daemon: %s",
				dhcpv6TentativeLeasedAddress,
				dhcpv6TentativeEdge,
				edged,
				testenv.RuntimeLogTail(t, daemon, 60),
			)
		}
		if edged {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf(
		"DHCPv6 IA_NA address %s and NPT edge %s did not appear: %s",
		dhcpv6TentativeLeasedAddress,
		dhcpv6TentativeEdge,
		testenv.RuntimeLogTail(t, daemon, 60),
	)
}

const dhcpv6ExpiryWANTable = 100

func dhcpv6ExpiryMissingRouting() string {
	routes, err := netlink.RouteListFiltered(
		netlink.FAMILY_V6,
		&netlink.Route{Table: dhcpv6ExpiryWANTable},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		return "table route list: " + err.Error()
	}
	tableDefault := false
	for _, route := range routes {
		if route.Dst == nil || route.Dst.String() == "::/0" {
			tableDefault = true
		}
	}
	if !tableDefault {
		return fmt.Sprintf("table %d default route", dhcpv6ExpiryWANTable)
	}
	rules, err := netlink.RuleList(netlink.FAMILY_V6)
	if err != nil {
		return "rule list: " + err.Error()
	}
	sourceRule := false
	markRule := false
	for _, rule := range rules {
		if rule.Table != dhcpv6ExpiryWANTable {
			continue
		}
		if rule.Priority == 55 && rule.Src != nil && rule.Src.String() == "2001:db8:30::/60" {
			sourceRule = true
		}
		if rule.Priority == 100 && rule.Mark == 1 {
			markRule = true
		}
	}
	if !sourceRule {
		return "policy rule 55"
	}
	if !markRule {
		return "policy rule 100"
	}
	return ""
}

func runtimeIPv6AddressFlags(t *testing.T, linkName, prefix string) (int, bool) {
	t.Helper()
	link, err := netlink.LinkByName(linkName)
	if err != nil && strings.Contains(err.Error(), "not found") {
		return 0, false
	}
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if address.IPNet.String() == prefix {
			return address.Flags, true
		}
	}
	return 0, false
}

type dhcpv6IAReply struct {
	sent time.Time
	err  error
}

func startDHCPv6IAUnequalServer(t *testing.T, shorten <-chan struct{}) (<-chan dhcpv6IAReply, func()) {
	t.Helper()
	listener, err := net.ListenPacket("udp6", "[::]:547")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stop := func() {
		cancel()
		listener.Close()
	}
	t.Cleanup(stop)
	link, err := net.InterfaceByName("wan-vlan")
	if err != nil {
		t.Fatal(err)
	}
	if err := ipv6.NewPacketConn(listener).JoinGroup(
		link,
		&net.UDPAddr{IP: net.ParseIP("ff02::1:2")},
	); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	serverID, err := dhcpv6.DUIDFromBytes([]byte{0, 3, 0, 1, 2, 0, 94, 0, 83, 3})
	if err != nil {
		t.Fatal(err)
	}
	_, prefix, err := net.ParseCIDR(dhcpv6TimerPrefix)
	if err != nil {
		t.Fatal(err)
	}
	replies := make(chan dhcpv6IAReply, 2)
	go func() {
		defer listener.Close()
		buffer := make([]byte, 1500)
		acquired := false
		for {
			count, peer, err := listener.ReadFrom(buffer)
			if err != nil {
				replies <- dhcpv6IAReply{err: err}
				return
			}
			request, err := dhcpv6.MessageFromBytes(buffer[:count])
			if err != nil {
				continue
			}
			renewing := request.MessageType == dhcpv6.MessageTypeRenew
			if !renewing && request.MessageType != dhcpv6.MessageTypeSolicit &&
				request.MessageType != dhcpv6.MessageTypeRequest {
				continue
			}
			if acquired != renewing {
				continue
			}
			response, err := dhcpv6IAUnequalResponse(request, serverID, prefix, shorten != nil && !renewing)
			if err != nil {
				replies <- dhcpv6IAReply{err: err}
				return
			}
			if renewing {
				select {
				case <-shorten:
				case <-ctx.Done():
					return
				}
			}
			if _, err := listener.WriteTo(response.ToBytes(), peer); err != nil {
				replies <- dhcpv6IAReply{err: err}
				return
			}
			if response.MessageType == dhcpv6.MessageTypeReply {
				replies <- dhcpv6IAReply{sent: time.Now()}
				if shorten == nil || renewing {
					return
				}
				acquired = true
			}
		}
	}()
	return replies, stop
}

func dhcpv6IAUnequalResponse(
	request *dhcpv6.Message,
	serverID dhcpv6.DUID,
	prefix *net.IPNet,
	long bool,
) (*dhcpv6.Message, error) {
	prefixes := request.Options.IAPD()
	addresses := request.Options.IANA()
	if len(prefixes) != 1 || len(addresses) != 1 || request.Options.ClientID() == nil {
		return nil, fmt.Errorf(
			"%s requested %d IA_PD and %d IA_NA associations",
			request.MessageType, len(prefixes), len(addresses),
		)
	}
	response := &dhcpv6.Message{
		MessageType:   dhcpv6.MessageTypeReply,
		TransactionID: request.TransactionID,
	}
	if request.MessageType == dhcpv6.MessageTypeSolicit {
		response.MessageType = dhcpv6.MessageTypeAdvertise
	}
	dhcpv6.WithClientID(request.Options.ClientID())(response)
	dhcpv6.WithServerID(serverID)(response)
	response.AddOption(&dhcpv6.OptionGeneric{
		OptionCode: dhcpv6.OptionSolMaxRT,
		OptionData: []byte{0, 0, 0, 60},
	})
	prefixPreferred, prefixValid := 20*time.Second, 30*time.Second
	prefixT2, addressT2 := 20*time.Second, 4*time.Second
	addressPreferred, addressValid := 2*time.Second, dhcpv6ExpiryValidAfter
	if long {
		// Keep the first Renew exchange open while the daemon installs initial routing.
		prefixPreferred, prefixValid = 60*time.Second, 90*time.Second
		prefixT2, addressT2 = 60*time.Second, 60*time.Second
		addressPreferred, addressValid = 60*time.Second, 90*time.Second
	}
	prefixOptions := dhcpv6.PDOptions{}
	prefixOptions.Add(&dhcpv6.OptIAPrefix{
		Prefix:            prefix,
		PreferredLifetime: prefixPreferred,
		ValidLifetime:     prefixValid,
	})
	response.AddOption(&dhcpv6.OptIAPD{
		IaId:    prefixes[0].IaId,
		T1:      10 * time.Second,
		T2:      prefixT2,
		Options: prefixOptions,
	})
	addressOptions := dhcpv6.IdentityOptions{}
	addressOptions.Add(&dhcpv6.OptIAAddress{
		IPv6Addr:          net.ParseIP("2001:db8:30::100"),
		PreferredLifetime: addressPreferred,
		ValidLifetime:     addressValid,
	})
	response.AddOption(&dhcpv6.OptIANA{
		IaId:    addresses[0].IaId,
		T1:      2 * time.Second,
		T2:      addressT2,
		Options: addressOptions,
	})
	return response, nil
}

func waitDHCPv6IAReply(t *testing.T, replies <-chan dhcpv6IAReply, exchange string) time.Time {
	t.Helper()
	select {
	case reply := <-replies:
		if reply.err != nil {
			t.Fatalf("serve DHCPv6 %s with IA_NA and IA_PD: %v", exchange, reply.err)
		}
		return reply.sent
	case <-time.After(15 * time.Second):
		t.Fatalf("DHCPv6 %s with IA_NA and IA_PD did not complete", exchange)
		return time.Time{}
	}
}
