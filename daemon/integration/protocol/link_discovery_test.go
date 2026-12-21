//go:build protocol

package protocol_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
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

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/netif"
	daemonruntime "goodkind.io/mwan/daemon/internal/runtime"
)

const (
	dhcpRenamedLinkChildEnv  = "MWAN_DHCP_RENAMED_LINK_CHILD"
	dhcpRenamedLinkBinaryEnv = "MWAN_DHCP_RENAMED_LINK_BINARY"
	dhcpRenamedLinkAddress   = "198.51.100.100/24"
	dhcpRenamedLinkForeign   = "203.0.113.9/24"
)

type dhcpRecoveryLinkChange int

const (
	dhcpRecoveryDeleteForeignAddress dhcpRecoveryLinkChange = iota
	dhcpRecoveryRenameFastRebind
	dhcpRecoveryRenameAfterBoundLongLease
	dhcpRecoveryFlapAfterBoundLongLease
)

func TestOwnedDHCPv4RecoveryPreservesForeignAddressOnRecreatedLink(t *testing.T) {
	testOwnedDHCPv4RecoveryLinkChange(t, dhcpRecoveryDeleteForeignAddress)
}

func TestOwnedDHCPv4RecoveryRenamedLinkFastRebind(t *testing.T) {
	testOwnedDHCPv4RecoveryLinkChange(t, dhcpRecoveryRenameFastRebind)
}

func TestOwnedDHCPv4BoundRenamedLinkLongLease(t *testing.T) {
	testOwnedDHCPv4RecoveryLinkChange(t, dhcpRecoveryRenameAfterBoundLongLease)
}

func TestOwnedDHCPv4BoundLinkFlapKeepsLease(t *testing.T) {
	testOwnedDHCPv4RecoveryLinkChange(t, dhcpRecoveryFlapAfterBoundLongLease)
}

func renameDHCPRecoveryLink(t *testing.T, oldLink netlink.Link) {
	t.Helper()
	renameDHCPWANParent(t, "wan-under", "wan-under-old")
	if err := netlink.LinkSetDown(oldLink); err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetName(oldLink, "enatt0-old"); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetAlias(oldLink, ""); err != nil {
		t.Fatal(err)
	}
	foreignAddress, err := netlink.ParseAddr(dhcpRenamedLinkForeign)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(oldLink, foreignAddress); err != nil {
		t.Fatal(err)
	}
}

func assertDHCPRenamedLinkForeignAddress(t *testing.T, oldLink netlink.Link) {
	t.Helper()
	addresses, err := netlink.AddrList(oldLink, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	foreignPresent := false
	for _, address := range addresses {
		foreignPresent = foreignPresent || address.IPNet.String() == dhcpRenamedLinkForeign
	}
	if !foreignPresent {
		t.Fatalf("foreignPresent = false: addresses=%v", addresses)
	}
}

func testOwnedDHCPv4RecoveryLinkChange(t *testing.T, change dhcpRecoveryLinkChange) {
	if os.Getenv(dhcpRenamedLinkChildEnv) == "1" {
		runOwnedDHCPv4RecoveryLinkChange(t, change)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(
		os.Environ(),
		dhcpRenamedLinkChildEnv+"=1",
		dhcpRenamedLinkBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("exec %s: %v: %s", t.Name(), err, output)
	}
}

func runOwnedDHCPv4RecoveryLinkChange(t *testing.T, change dhcpRecoveryLinkChange) {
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
	service := testenv.StartDHCPv4RuntimeKea(
		t,
		root,
		false,
		600,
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
	binary := os.Getenv(dhcpRenamedLinkBinaryEnv)
	daemon := testenv.StartRuntimeDaemon(t, binary, configPath, root, "dhcpv4")
	defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRenamedLinkAddress, true)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, true)
	waitDHCPRecoveryRecord(t, daemon, leaseDirectory, 600)
	if change == dhcpRecoveryFlapAfterBoundLongLease {
		testenv.SetRuntimeNamespace(t, provider.Namespace)
		testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
		serviceRunning = false
		testenv.SetRuntimeNamespace(t, gateway)
		assertDHCPBoundLinkFlapKeepsLease(t, daemon, provider.Namespace, gateway, leaseDirectory)
		return
	}
	if change == dhcpRecoveryRenameAfterBoundLongLease {
		boundLink, err := netlink.LinkByName("enatt0")
		if err != nil {
			t.Fatal(err)
		}
		renamedAt := time.Now()
		renameDHCPRecoveryLink(t, boundLink)
		replacement := newDHCPv4WANProvider(t, gateway, "198.51.100.2/24")
		defer replacement.Namespace.Close()
		defer startDHCPRenamedLinkServer(t, replacement.Namespace, gateway)()
		testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", "198.51.100.77/24", true)
		if elapsed := time.Since(renamedAt); elapsed > 30*time.Second {
			t.Fatalf("New DHCP address appeared after %s, want at most 30s", elapsed)
		}
		assertDHCPRenamedLinkForeignAddress(t, boundLink)
		return
	}
	testenv.StopRuntimeDaemon(t, daemon)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
	serviceRunning = false
	testenv.SetRuntimeNamespace(t, gateway)

	daemon = testenv.StartRuntimeDaemon(t, binary, configPath, root, "dhcpv4")
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRenamedLinkAddress, true)
	oldLink, err := netlink.LinkByName("enatt0")
	if err != nil {
		t.Fatal(err)
	}
	if change == dhcpRecoveryDeleteForeignAddress {
		renameDHCPWANParent(t, "wan-under", "wan-under-old")
		if err := netlink.LinkDel(oldLink); err != nil {
			t.Fatal(err)
		}
		replacement := testenv.NewRuntimePeer(
			t,
			gateway,
			"enatt0",
			"wan-new",
			[]string{dhcpRenamedLinkAddress},
			nil,
			"",
		)
		defer replacement.Namespace.Close()
		renameDHCPWANParent(t, "wan-under-old", "wan-under")
		time.Sleep(2 * time.Second)
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRenamedLinkAddress, true)
		return
	}
	renameDHCPRecoveryLink(t, oldLink)
	replacement := newDHCPv4WANProvider(t, gateway, "198.51.100.2/24")
	defer replacement.Namespace.Close()
	defer startDHCPRenamedLinkServer(t, replacement.Namespace, gateway)()
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", "198.51.100.77/24", true)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRenamedLinkAddress, false)
	testenv.AssertRuntimeDaemonRunning(t, daemon)
	assertDHCPRenamedLinkForeignAddress(t, oldLink)
}

func assertDHCPBoundLinkFlapKeepsLease(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	serverNamespace netns.NsHandle,
	gateway netns.NsHandle,
	leaseDirectory string,
) {
	t.Helper()
	flappedLink, err := netlink.LinkByName("enatt0")
	if err != nil {
		t.Fatal(err)
	}
	verified := make(chan struct{}, 1)
	var otherPacketCount atomic.Int64
	hardwareAddress := flappedLink.Attrs().HardwareAddr
	defer startDHCPRuntimeServer(
		t,
		"wan-vlan",
		serverNamespace,
		gateway,
		func(_ net.PacketConn, _ net.Addr, packet *dhcpv4.DHCPv4) {
			if !bytes.Equal(packet.ClientHWAddr, hardwareAddress) {
				return
			}
			if packet.MessageType() == dhcpv4.MessageTypeRequest &&
				packet.ClientIPAddr.IsUnspecified() &&
				!packet.Options.Has(dhcpv4.OptionServerIdentifier) {
				select {
				case verified <- struct{}{}:
				default:
				}
				return
			}
			otherPacketCount.Add(1)
		},
	)()
	store, err := netif.NewLeaseRecoveryStore(leaseDirectory)
	if err != nil {
		t.Fatal(err)
	}
	flappedInterface, err := net.InterfaceByName("enatt0")
	if err != nil {
		t.Fatal(err)
	}
	savedBefore, err := store.LoadDHCPv4("att", flappedInterface, []byte{1, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetDown(flappedLink); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(flappedLink); err != nil {
		t.Fatal(err)
	}
	select {
	case <-verified:
	case <-time.After(5 * time.Second):
		t.Fatalf(
			"The server did not receive a verification request after the interface returned. Daemon log: %s",
			testenv.RuntimeLogTail(t, daemon, 30),
		)
	}
	testenv.AssertRuntimeDaemonRunning(t, daemon)
	if count := otherPacketCount.Load(); count != 0 {
		t.Fatalf(
			"DHCP client packet count = %d, want 0: %s",
			count,
			testenv.RuntimeLogTail(t, daemon, 30),
		)
	}
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRenamedLinkAddress, true)
	savedAfter, err := store.LoadDHCPv4("att", flappedInterface, []byte{1, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	if savedAfter.ExpiresAt.Sub(savedBefore.ExpiresAt).Abs() > time.Second {
		t.Fatalf(
			"saved lease ExpiresAt before=%s after=%s",
			savedBefore.ExpiresAt,
			savedAfter.ExpiresAt,
		)
	}
}

func startDHCPRenamedLinkServer(t *testing.T, serverNamespace, gateway netns.NsHandle) func() {
	t.Helper()
	return startDHCPRuntimeServer(
		t,
		"wan-vlan",
		serverNamespace,
		gateway,
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			responseType := dhcpv4.MessageTypeOffer
			if packet.MessageType() == dhcpv4.MessageTypeRequest {
				if !packet.Options.Has(dhcpv4.OptionServerIdentifier) {
					return
				}
				responseType = dhcpv4.MessageTypeAck
			}
			reply, replyErr := dhcpv4.NewReplyFromRequest(
				packet,
				dhcpv4.WithMessageType(responseType),
				dhcpv4.WithYourIP(net.ParseIP("198.51.100.77")),
				dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("198.51.100.2"))),
				dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
				dhcpv4.WithOption(dhcpv4.OptRouter(net.ParseIP("198.51.100.3"))),
				dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(10*time.Minute)),
			)
			if replyErr == nil {
				_, _ = conn.WriteTo(reply.ToBytes(), peer)
			}
		},
	)
}

func startDHCPRuntimeServer(
	t *testing.T,
	ifaceName string,
	serverNamespace netns.NsHandle,
	gateway netns.NsHandle,
	handler server4.Handler,
) func() {
	t.Helper()
	testenv.SetRuntimeNamespace(t, serverNamespace)
	server, err := server4.NewServer(ifaceName, &net.UDPAddr{IP: net.IPv4zero, Port: 67}, handler)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve() }()
	testenv.SetRuntimeNamespace(t, gateway)
	return func() {
		t.Helper()
		_ = server.Close()
		if err := <-serveResult; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("server4.Server.Serve: %v", err)
		}
	}
}

func renameDHCPWANParent(t *testing.T, currentName, newName string) {
	t.Helper()
	link, err := netlink.LinkByName(currentName)
	if err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetName(link, newName); err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
}

const (
	dhcpRecoveryDiscoverChildEnv  = "MWAN_DHCP_RECOVERY_DISCOVER_CHILD"
	dhcpRecoveryDiscoverBinaryEnv = "MWAN_DHCP_RECOVERY_DISCOVER_BINARY"
	dhcpRecoveryDaemonConfigEnv   = "MWAN_DHCP_RECOVERY_DAEMON_CONFIG"
	dhcpRecoverySavedAddress      = "198.51.100.100/24"
	dhcpRecoverySavedGateway      = "198.51.100.2"
	dhcpRecoveryChildTimeout      = 3 * time.Minute
	dhcpRecoveryPhaseTimeout      = 20 * time.Second
)

func TestOwnedDHCPv4RecoveryDiscoverNewAddress(t *testing.T) {
	testOwnedDHCPv4RecoveryDiscover(t, "198.51.100.77", "198.51.100.3", false)
}

func TestOwnedDHCPv4RecoveryDiscoverSameAddress(t *testing.T) {
	testOwnedDHCPv4RecoveryDiscover(t, "198.51.100.100", "198.51.100.3", false)
}

func TestOwnedDHCPv4RecoveryDiscoverInterfaceReplacement(t *testing.T) {
	testOwnedDHCPv4RecoveryDiscover(t, "", "", false)
}

func TestOwnedDHCPv4RecoveryDiscoverLinkReturnsLater(t *testing.T) {
	testOwnedDHCPv4RecoveryDiscover(t, "", "", true)
}

func testOwnedDHCPv4RecoveryDiscover(
	t *testing.T,
	offeredAddress string,
	offeredGateway string,
	linkReturnsLater bool,
) {
	if configPath := os.Getenv(dhcpRecoveryDaemonConfigEnv); configPath != "" {
		runDHCPRecoveryDaemon(t, configPath)
		return
	}
	if os.Getenv(dhcpRecoveryDiscoverChildEnv) == "1" {
		runOwnedDHCPv4RecoveryDiscover(
			t,
			net.ParseIP(offeredAddress),
			net.ParseIP(offeredGateway),
			linkReturnsLater,
		)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), dhcpRecoveryChildTimeout)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
		Setpgid:    true,
	}
	child.Cancel = func() error { return unix.Kill(-child.Process.Pid, unix.SIGKILL) }
	child.WaitDelay = 2 * time.Second
	child.Env = append(
		os.Environ(),
		dhcpRecoveryDiscoverChildEnv+"=1",
		dhcpRecoveryDiscoverBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("exec %s: %v: %s", t.Name(), err, output)
	}
}

func startDHCPRecoveryDaemon(t *testing.T, root, configPath string) *testenv.RuntimeDaemon {
	t.Helper()
	return testenv.StartRuntimeDaemonProcess(
		t,
		os.Args[0],
		filepath.Join(root, "dhcpv4.log"),
		[]string{dhcpRecoveryDaemonConfigEnv + "=" + configPath},
		"-test.run=^"+t.Name()+"$",
	)
}

func runDHCPRecoveryDaemon(t *testing.T, configPath string) {
	t.Helper()
	settings, err := config.LoadPath(configPath)
	if err != nil {
		t.Fatal(err)
	}
	startClient := func(ctx context.Context, log *slog.Logger, clientConfig netif.DHCPConfig) *netif.DHCPClient {
		clientConfig.RestartWindow = 5 * time.Second
		clientConfig.RequestTimeout = 2 * time.Second
		clientConfig.DiscoverTimeout = 2 * time.Second
		clientConfig.InitialBackoff = time.Second
		clientConfig.MaxBackoff = 2 * time.Second
		return netif.StartDHCPClient(ctx, log, clientConfig)
	}
	if err := daemonruntime.RunDaemon(
		t.Context(),
		settings,
		daemonruntime.RunOptions{Role: "wan", Debug: true, DHCPv4Starter: startClient},
		os.Stderr,
		nil,
	); err != nil {
		t.Fatal(err)
	}
}

func runOwnedDHCPv4RecoveryDiscover(
	t *testing.T,
	offeredAddress net.IP,
	offeredGateway net.IP,
	linkReturnsLater bool,
) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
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
	service := testenv.StartDHCPv4RuntimeKea(
		t,
		root,
		false,
		600,
		dhcpRecoverySavedGateway,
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
	binary := os.Getenv(dhcpRecoveryDiscoverBinaryEnv)
	daemon := testenv.StartRuntimeDaemon(t, binary, configPath, root, "dhcpv4")
	defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRecoverySavedAddress, true)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, true)
	waitDHCPRecoveryRecord(t, daemon, leaseDirectory, 600)
	testenv.StopRuntimeDaemon(t, daemon)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
	serviceRunning = false
	testenv.SetRuntimeNamespace(t, gateway)

	daemon = startDHCPRecoveryDaemon(t, root, configPath)
	waitDHCPRecoveryDiscoverFailure(t, daemon)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRecoverySavedAddress, true)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, true)

	discoverSeen := make(chan struct{}, 1)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	server, err := server4.NewServer(
		"wan-vlan",
		&net.UDPAddr{IP: net.IPv4zero, Port: 67},
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			if offeredAddress == nil {
				if packet.MessageType() == dhcpv4.MessageTypeDiscover {
					select {
					case discoverSeen <- struct{}{}:
					default:
					}
				}
				return
			}
			responseType := dhcpv4.MessageTypeOffer
			if packet.MessageType() == dhcpv4.MessageTypeRequest {
				if !packet.Options.Has(dhcpv4.OptionServerIdentifier) {
					return
				}
				responseType = dhcpv4.MessageTypeAck
			}
			reply, replyErr := dhcpv4.NewReplyFromRequest(
				packet,
				dhcpv4.WithMessageType(responseType),
				dhcpv4.WithYourIP(offeredAddress),
				dhcpv4.WithOption(
					dhcpv4.OptServerIdentifier(net.ParseIP(dhcpRecoverySavedGateway)),
				),
				dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
				dhcpv4.WithOption(dhcpv4.OptRouter(offeredGateway)),
				dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(10*time.Minute)),
			)
			if replyErr == nil {
				_, _ = conn.WriteTo(reply.ToBytes(), peer)
			}
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve() }()
	defer func() { _ = server.Close() }()
	testenv.SetRuntimeNamespace(t, gateway)

	if offeredAddress == nil {
		select {
		case <-discoverSeen:
		case <-time.After(dhcpRecoveryPhaseTimeout):
			t.Fatalf("discoverSeen deadline: %s", testenv.RuntimeLogTail(t, daemon, 40))
		}
		oldLink, err := netlink.LinkByName("enatt0")
		if err != nil {
			t.Fatal(err)
		}
		if linkReturnsLater {
			assertDHCPRecoveryAfterLinkReturns(t, daemon, gateway, oldLink)
			return
		}
		renameDHCPWANParent(t, "wan-under", "wan-under-old")
		if err := netlink.LinkDel(oldLink); err != nil {
			t.Fatal(err)
		}
		replacement := newDHCPv4WANProvider(t, gateway, "198.51.100.2/24")
		defer replacement.Namespace.Close()
		testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRecoverySavedAddress, false)
		testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, false)
		return
	}

	waitDHCPv4RuntimeState(t, daemon, "state=BOUND", dhcpRecoveryPhaseTimeout)
	offeredPrefix := offeredAddress.String() + "/24"
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", offeredPrefix, true)
	waitDHCPRecoveryGateway(t, daemon, offeredGateway)
	if offeredPrefix != dhcpRecoverySavedAddress {
		testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRecoverySavedAddress, false)
	}
}

func assertDHCPRecoveryAfterLinkReturns(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	gateway netns.NsHandle,
	oldLink netlink.Link,
) {
	t.Helper()
	previousLogSize := len(testenv.RuntimeDaemonLog(t, daemon))
	renameDHCPRecoveryLink(t, oldLink)
	missingLinkDeadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(
		testenv.RuntimeDaemonLog(t, daemon)[previousLogSize:],
		"connection link is not ready: att",
	) {
		if !time.Now().Before(missingLinkDeadline) {
			t.Fatalf(
				"WAN did not report the missing link: %s",
				testenv.RuntimeLogTail(t, daemon, 40),
			)
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, false)

	replacement := newDHCPv4WANProvider(t, gateway, "198.51.100.2/24")
	defer replacement.Namespace.Close()
	replacementDiscover := make(chan string, 1)
	defer startDHCPRuntimeServer(
		t,
		"wan-vlan",
		replacement.Namespace,
		gateway,
		func(_ net.PacketConn, _ net.Addr, packet *dhcpv4.DHCPv4) {
			if packet.MessageType() == dhcpv4.MessageTypeDiscover {
				select {
				case replacementDiscover <- packet.ClientHWAddr.String():
				default:
				}
			}
		},
	)()
	select {
	case clientMAC := <-replacementDiscover:
		replacementLink, err := netlink.LinkByName("enatt0")
		if err != nil {
			t.Fatal(err)
		}
		if want := replacementLink.Attrs().HardwareAddr.String(); clientMAC != want {
			t.Fatalf("Replacement DHCP DISCOVER client MAC = %s, want %s", clientMAC, want)
		}
	case <-time.After(dhcpRecoveryPhaseTimeout):
		t.Fatalf(
			"Replacement provider did not receive DHCP DISCOVER: %s",
			testenv.RuntimeLogTail(t, daemon, 40),
		)
	}
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpRecoverySavedAddress, false)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, false)
	assertDHCPRenamedLinkForeignAddress(t, oldLink)
}

func waitDHCPRecoveryDiscoverFailure(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	deadline := time.Now().Add(dhcpRecoveryPhaseTimeout)
	for time.Now().Before(deadline) {
		if strings.Contains(testenv.RuntimeDaemonLog(t, daemon), "dhcp: recovery DISCOVER failed") {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		assertDHCPRecoverySavedAssignment(t, daemon)
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("waitDHCPRecoveryDiscoverFailure: %s", testenv.RuntimeLogTail(t, daemon, 40))
}

func assertDHCPRecoverySavedAssignment(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	link, err := netlink.LinkByName("enatt0")
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	addressPresent := false
	for _, address := range addresses {
		addressPresent = addressPresent || address.IPNet.String() == dhcpRecoverySavedAddress
	}
	routes, err := netlink.RouteListFiltered(
		unix.AF_INET,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		t.Fatal(err)
	}
	routePresent := false
	for _, route := range routes {
		routePresent = routePresent || route.Gw.Equal(net.ParseIP(dhcpRecoverySavedGateway))
	}
	if !addressPresent || !routePresent {
		t.Fatalf(
			"assertDHCPRecoverySavedAssignment: addresses=%v routes=%v: %s",
			addresses,
			routes,
			testenv.RuntimeLogTail(t, daemon, 30),
		)
	}
}

func waitDHCPRecoveryGateway(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	gatewayAddress net.IP,
) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var observed []netlink.Route
	for time.Now().Before(deadline) {
		routes, err := netlink.RouteListFiltered(
			unix.AF_INET,
			&netlink.Route{Table: unix.RT_TABLE_MAIN},
			netlink.RT_FILTER_TABLE,
		)
		if err != nil {
			t.Fatal(err)
		}
		observed = routes
		defaults := 0
		matched := false
		for _, route := range routes {
			if route.Dst != nil && route.Dst.String() != "0.0.0.0/0" {
				continue
			}
			defaults++
			matched = matched || route.Gw.Equal(gatewayAddress)
		}
		if defaults == 1 && matched {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"waitDHCPRecoveryGateway %s: routes=%v: %s",
		gatewayAddress,
		observed,
		testenv.RuntimeLogTail(t, daemon, 30),
	)
}
