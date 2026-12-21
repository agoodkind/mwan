//go:build protocol

package protocol_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/netif"
)

const (
	dhcpOwnedUplink        = "uplink0"
	dhcpOwnedUpstream      = "upstream0"
	dhcpOwnedHealth        = `"from-prio":55,"health":{"enabled":true,"ping-count":1,"success-threshold":1,"failure-threshold":2,"recovery-threshold":1,"check-interval":1,"targets-v4":["198.51.100.2"],"targets-v6":[]}}`
	dhcpOwnedNewServerPeer = "198.51.100.3/24"
)

type dhcpOwnedRuntime struct {
	*dhcpReconnectRuntime
	gateway  netns.NsHandle
	bridge   netns.NsHandle
	upstream netns.NsHandle
}

func writeDHCPOwnedRuntimeNetwork(t *testing.T, directory string) {
	t.Helper()
	writeDHCPv4RuntimeNetwork(t, directory)
	path := filepath.Join(directory, "network.json")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		path,
		[]byte(strings.Replace(string(content), `"from-prio":55}`, dhcpOwnedHealth, 1)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
}

func dhcpOwnedAddLink(t *testing.T, link netlink.Link) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	added, err := netlink.LinkByName(link.Attrs().Name)
	if err != nil {
		t.Fatal(err)
	}
	return added
}

func dhcpOwnedSetAddress(t *testing.T, name, remove, add string) {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	address, err := netlink.ParseAddr(add)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
	if remove == "" {
		return
	}
	address, err = netlink.ParseAddr(remove)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrDel(link, address); err != nil {
		t.Fatal(err)
	}
}

func startDHCPOwnedRuntime(t *testing.T, gateway netns.NsHandle) *dhcpOwnedRuntime {
	t.Helper()
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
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
	writeDHCPOwnedRuntimeNetwork(t, networkDir)
	configPath := filepath.Join(root, "config.toml")
	config := "[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n" +
		"[daemon.modules.links]\nstate_file = \"" + filepath.Join(
		root,
		"owned-links.json",
	) + "\"\n" +
		"[daemon.modules.addresses]\nstate_file = \"" + filepath.Join(
		root,
		"owned-addresses.json",
	) + "\"\n" +
		"[daemon.modules.autoconfiguration]\nstate_file = \"" + filepath.Join(
		root,
		"kernel-policy.json",
	) + "\"\n" +
		"[daemon.modules.health]\nstate_file = \"" + filepath.Join(root, "health.state") + "\"\n" +
		"[daemon.modules.wan.routes]\nhealth_state_file = \"" + filepath.Join(
		root,
		"health.state",
	) + "\"\n" +
		"[wanconfig]\npublish = false\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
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
	t.Cleanup(func() { _ = management.Namespace.Close() })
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
	bridgeHost := testenv.NewRuntimePeer(t, gateway, "wan-under", "wan-host", nil, nil, "")
	t.Cleanup(func() { _ = bridgeHost.Namespace.Close() })

	testenv.SetRuntimeNamespace(t, bridgeHost.Namespace)
	parent, err := netlink.LinkByName("wan-host")
	if err != nil {
		t.Fatal(err)
	}
	guestPort := dhcpOwnedAddLink(
		t,
		&netlink.Vlan{
			LinkAttrs: netlink.LinkAttrs{Name: "wan-vlan", ParentIndex: parent.Attrs().Index},
			VlanId:    101,
		},
	)
	bridge := dhcpOwnedAddLink(t, &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}})
	uplink := dhcpOwnedAddLink(
		t,
		&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: dhcpOwnedUplink},
			PeerName:  dhcpOwnedUpstream,
		},
	)
	for _, port := range []netlink.Link{guestPort, uplink} {
		if err := netlink.LinkSetMaster(port, bridge); err != nil {
			t.Fatal(err)
		}
	}
	for _, link := range []netlink.Link{bridge, guestPort, uplink} {
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	upstreamLink, err := netlink.LinkByName(dhcpOwnedUpstream)
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upstream.Close() })
	testenv.SetRuntimeNamespace(t, bridgeHost.Namespace)
	if err := netlink.LinkSetNsFd(upstreamLink, int(upstream)); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, upstream)
	dhcpOwnedSetAddress(t, dhcpOwnedUpstream, "", dhcpReconnectServerAddress+"/24")
	upstreamLink, err = netlink.LinkByName(dhcpOwnedUpstream)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(upstreamLink); err != nil {
		t.Fatal(err)
	}
	reconnect := &dhcpReconnectRuntime{}
	reconnect.captureLeaseRequests(t, dhcpOwnedUpstream)
	server, err := server4.NewServer(
		dhcpOwnedUpstream,
		&net.UDPAddr{IP: net.IPv4zero, Port: 67},
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			reconnect.answer(conn, peer, packet, dhcpReconnectLongT1, dhcpReconnectLongT2)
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
		"enatt0",
		dhcpReconnectOriginalAddress+"/24",
		true,
	)
	reconnect.link, err = netlink.LinkByName("enatt0")
	if err != nil {
		t.Fatal(err)
	}
	return &dhcpOwnedRuntime{
		dhcpReconnectRuntime: reconnect,
		gateway:              gateway,
		bridge:               bridgeHost.Namespace,
		upstream:             upstream,
	}
}

func TestOwnedDHCPv4ReconnectNAKReplacesLease(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
	reconnect := startDHCPOwnedRuntime(t, dhcpReconnectGateway(t))
	parent, err := netlink.LinkByName("wan-under")
	if err != nil {
		t.Fatal(err)
	}
	flappedAt := time.Now()
	reconnect.behavior.Store(int32(dhcpReconnectNAKOriginal))
	if err := netlink.LinkSetDown(parent); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(parent); err != nil {
		t.Fatal(err)
	}
	reconnect.requireVerification(t, flappedAt)
	reconnect.requireReplacement(t, dhcpReconnectVerifyWait)
}

func TestOwnedDHCPv4UpstreamChangeBehindBridgeReplacesLease(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
	reconnect := startDHCPOwnedRuntime(t, dhcpReconnectGateway(t))
	waitDHCPv4RuntimeState(t, reconnect.daemon, `"to":"healthy"`, dhcpReconnectVerifyWait)
	updates := make(chan netlink.LinkUpdate, 64)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	if err := netlink.LinkSubscribe(updates, done); err != nil {
		t.Fatal(err)
	}
	var guestUpdates atomic.Int64
	go func() {
		for update := range updates {
			if update.Attrs().Name == "enatt0" {
				guestUpdates.Add(1)
			}
		}
	}()
	changedAt := time.Now()
	reconnect.behavior.Store(int32(dhcpReconnectNAKOriginal))
	testenv.SetRuntimeNamespace(t, reconnect.bridge)
	uplink, err := netlink.LinkByName(dhcpOwnedUplink)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetDown(uplink); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, reconnect.upstream)
	dhcpOwnedSetAddress(
		t,
		dhcpOwnedUpstream,
		dhcpReconnectServerAddress+"/24",
		dhcpOwnedNewServerPeer,
	)
	testenv.SetRuntimeNamespace(t, reconnect.bridge)
	if err := netlink.LinkSetUp(uplink); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, reconnect.gateway)
	reconnect.requireVerification(t, changedAt)
	if count := guestUpdates.Load(); count != 0 {
		t.Fatalf(
			"The upstream change behind the bridge produced %d link updates for the guest interface; expected 0. Daemon log: %s",
			count,
			testenv.RuntimeLogTail(t, reconnect.daemon, 30),
		)
	}
	reconnect.requireReplacement(t, dhcpReconnectVerifyWait)
}

const (
	dhcpRestartChildEnv  = "MWAN_DHCP_RESTART_TEST_CHILD"
	dhcpRestartBinaryEnv = "MWAN_DHCP_RESTART_TEST_BINARY"
)

func TestOwnedDHCPv4DaemonRestartRecovery(t *testing.T) {
	testOwnedDHCPv4DaemonRestartRecovery(t, false, false)
}

func TestOwnedDHCPv4DaemonLateInterfaceRecovery(t *testing.T) {
	testOwnedDHCPv4DaemonRestartRecovery(t, true, false)
}

func TestOwnedDHCPv4DaemonRejectedRecovery(t *testing.T) {
	testOwnedDHCPv4DaemonRestartRecovery(t, false, true)
}

func testOwnedDHCPv4DaemonRestartRecovery(t *testing.T, lateInterface, rejected bool) {
	if os.Getenv(dhcpRestartChildEnv) == "1" {
		runOwnedDHCPv4DaemonRestartRecovery(t, lateInterface, rejected)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), dhcpRestartChildEnv+"=1", dhcpRestartBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated DHCP restart test: %v: %s", err, output)
	}
}

func runOwnedDHCPv4DaemonRestartRecovery(t *testing.T, lateInterface, rejected bool) {
	testenv.MountPrivateRuntimeDirectories(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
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
	defer downstream.Namespace.Close()
	provider := newDHCPv4WANProvider(t, gateway, "198.51.100.2/24")
	defer provider.Namespace.Close()
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	leaseSeconds := 40
	if rejected {
		leaseSeconds = 8
	}
	service := testenv.StartDHCPv4RuntimeKea(
		t,
		root,
		false,
		leaseSeconds,
		"198.51.100.2",
		"198.51.100.100",
		true,
	)
	serviceRunning := true
	defer func() {
		if serviceRunning {
			testenv.SetRuntimeNamespace(t, provider.Namespace)
			testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
		}
	}()
	testenv.SetRuntimeNamespace(t, gateway)
	configPath := prepareDHCPv4WAN(t, root, true, false)
	leaseDirectory := filepath.Join(root, "leases", "wan")
	binary := os.Getenv(dhcpRestartBinaryEnv)
	daemon := testenv.StartRuntimeDaemon(t, binary, configPath, root, "dhcpv4")
	defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", "198.51.100.100/24", true)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, true)
	waitDHCPRecoveryRecord(t, daemon, leaseDirectory, leaseSeconds)
	testenv.StopRuntimeDaemon(t, daemon)
	if lateInterface {
		renameDHCPWANParent(t, "wan-under", "wan-under-old")
	}
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
	serviceRunning = false
	if rejected {
		testenv.SetRuntimeNamespace(t, gateway)
		expireDHCPRecoveryRecord(t, leaseDirectory, time.Duration(leaseSeconds)*time.Second)
		testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", "198.51.100.100/24", true)
		testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, true)
		daemon = testenv.StartRuntimeDaemon(t, binary, configPath, root, "dhcpv4")
		testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", "198.51.100.100/24", false)
		testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, false)
		logContent := testenv.RuntimeDaemonLog(t, daemon)
		if !strings.Contains(logContent, "addresses: DHCPv4 saved lease rejected") ||
			!strings.Contains(logContent, "saved DHCPv4 assignment is invalid or expired") ||
			strings.Contains(logContent, "state=BOUND") {
			t.Fatalf(
				"saved lease rejection not observed: %s",
				testenv.RuntimeLogTail(t, daemon, 30),
			)
		}
		entries, err := os.ReadDir(leaseDirectory)
		if err != nil || len(entries) != 0 {
			t.Fatalf("rejected WAN lease remains saved: entries=%v err=%v", entries, err)
		}
		return
	}
	observer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 67})
	if err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, gateway)
	daemon = testenv.StartRuntimeDaemon(t, binary, configPath, root, "dhcpv4")
	if lateInterface {
		waitDHCPRecoveryMainLoop(t, daemon)
		if err := observer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}

		if count, _, err := observer.ReadFromUDP(make([]byte, 1500)); !errors.Is(
			err,
			os.ErrDeadlineExceeded,
		) {
			t.Fatalf("DHCP received %d bytes before the VLAN parent returned: %v", count, err)
		}

		renameDHCPWANParent(t, "wan-under-old", "wan-under")
	}
	packet := readDHCPRecoveryPacket(t, observer)
	if packet.MessageType() != dhcpv4.MessageTypeRequest ||
		!packet.RequestedIPAddress().Equal(net.IPv4(198, 51, 100, 100)) ||
		!packet.ClientIPAddr.Equal(net.IPv4zero) ||
		packet.Options.Has(dhcpv4.OptionServerIdentifier) {
		t.Fatalf("first restart packet = %s", packet.Summary())
	}
	if err := observer.Close(); err != nil {
		t.Fatal(err)
	}

	if lateInterface {
		return
	}

	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", "198.51.100.100/24", true)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, true)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	const replacementLeaseSeconds = 8
	service = testenv.StartDHCPv4RuntimeKea(
		t,
		root,
		false,
		replacementLeaseSeconds,
		"198.51.100.2",
		"198.51.100.100",
		false,
	)
	serviceRunning = true
	testenv.SetRuntimeNamespace(t, gateway)
	waitDHCPRecoveryRecord(t, daemon, leaseDirectory, replacementLeaseSeconds)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, true)
	testenv.StopRuntimeDaemon(t, daemon)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
	serviceRunning = false
	testenv.SetRuntimeNamespace(t, gateway)
	daemon = testenv.StartRuntimeDaemon(t, binary, configPath, root, "dhcpv4")
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", "198.51.100.100/24", false)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, false)
}

func expireDHCPRecoveryRecord(t *testing.T, directory string, lifetime time.Duration) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("saved lease directory contains %d records", len(entries))
	}
	store := netif.NewLeaseStore(filepath.Join(directory, entries[0].Name()))
	record, err := store.Load("att", netif.LeaseProtocolDHCPv4)
	if err != nil {
		t.Fatal(err)
	}

	if record.Clock.Uptime >= lifetime {
		record.Clock.Uptime -= lifetime
	} else {
		// A lease older than the current boot uses wall time for recovery.
		record.Clock.BootID = "previous-boot"
		record.Clock.WallTime = record.Clock.WallTime.Add(-lifetime)
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(record.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"acquired_at", "renew_at", "rebind_at", "expires_at"} {
			var timestamp time.Time
			if err := json.Unmarshal(payload[key], &timestamp); err != nil {
				t.Fatal(err)
			}
			payload[key], err = timestamp.Add(-lifetime).MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
		}
		record.Payload, err = json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Save(record); err != nil {
		t.Fatal(err)
	}
}

func waitDHCPRecoveryMainLoop(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		logContent := testenv.RuntimeDaemonLog(t, daemon)
		if strings.Contains(logContent, `"phase":"initial-reconcile"`) &&
			strings.Contains(logContent, "controller: entering main loop") {
			testenv.AssertRuntimeDaemonRunning(t, daemon)
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"daemon did not finish startup reconciliation before interface creation: %s",
		testenv.RuntimeLogTail(t, daemon, 30),
	)
}

func readDHCPRecoveryPacket(t *testing.T, observer *net.UDPConn) *dhcpv4.DHCPv4 {
	t.Helper()
	if err := observer.SetReadDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 1500)
	for {
		count, _, err := observer.ReadFromUDP(packet)
		if err != nil {
			t.Fatalf("read first DHCP restart packet: %v", err)
		}
		message, err := dhcpv4.FromBytes(packet[:count])
		if err == nil {
			return message
		}
	}
}

func waitDHCPRecoveryRecord(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	directory string,
	leaseSeconds int,
) {
	t.Helper()
	store, err := netif.NewLeaseRecoveryStore(directory)
	if err != nil {
		t.Fatal(err)
	}
	link, err := net.InterfaceByName("enatt0")
	if err != nil {
		t.Fatal(err)
	}
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer watcher.Close()
	if err := watcher.Add(filepath.Dir(directory)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	for {
		if err := watcher.Add(directory); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		lease, err := store.LoadDHCPv4("att", link, []byte{0x01, 0xaa, 0xbb})
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if lease != nil && lease.LeaseTime == time.Duration(leaseSeconds)*time.Second {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		select {
		case <-watcher.Events:
		case err := <-watcher.Errors:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatalf(
				"waiting for committed %ds lease: last lease=%+v: %s",
				leaseSeconds,
				lease,
				testenv.RuntimeLogTail(t, daemon, 30),
			)
		}
	}
}
