//go:build protocol

package protocol_test

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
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
)

// These tests verify how DHCPv4 acquisition backoff responds to WAN link flaps,
// unrelated interface changes, and disabled connections in isolated namespaces.
//
// For example, a test brings the WAN peer link down during acquisition, waits
// for backoff, and brings the link up to confirm immediate lease recovery.

const (
	dhcpAcquireBackoffChildEnv  = "MWAN_DHCP_ACQUIRE_BACKOFF_CHILD"
	dhcpAcquireBackoffBinaryEnv = "MWAN_DHCP_ACQUIRE_BACKOFF_BINARY"
	dhcpLinkWakeTimeout         = 3 * time.Second
)

func TestOwnedDHCPv4LinkFlapDuringAcquireWakesRetry(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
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
	provider := newDHCPv4WANProvider(t, gateway, dhcpReconnectServerAddress+"/24")
	defer provider.Namespace.Close()
	var discoverCount atomic.Int64
	var firstTransaction atomic.Uint32
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	server, err := server4.NewServer(
		"wan-vlan",
		&net.UDPAddr{IP: net.IPv4zero, Port: 67},
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			discoverCount.Add(1)
			transaction := binary.BigEndian.Uint32(packet.TransactionID[:])
			firstTransaction.CompareAndSwap(0, transaction)
			if transaction == firstTransaction.Load() {
				return
			}
			responseType := dhcpv4.MessageTypeOffer
			if packet.MessageType() == dhcpv4.MessageTypeRequest {
				responseType = dhcpv4.MessageTypeAck
			}
			reply, replyErr := dhcpv4.NewReplyFromRequest(
				packet,
				dhcpv4.WithMessageType(responseType),
				dhcpv4.WithYourIP(net.ParseIP("198.51.100.101")),
				dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("198.51.100.2"))),
				dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
				dhcpv4.WithOption(dhcpv4.OptRouter(net.ParseIP("198.51.100.2"))),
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
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve() }()
	defer func() {
		_ = server.Close()
		if err := <-serveResult; !errors.Is(err, net.ErrClosed) {
			t.Errorf("server4.Server.Serve: %v", err)
		}
	}()
	testenv.SetRuntimeNamespace(t, gateway)
	configPath := prepareDHCPv4WAN(t, root, true, false)
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpAcquireBackoffBinaryEnv),
		configPath,
		root,
		"dhcpv4",
	)
	defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
	discoverDeadline := time.Now().Add(20 * time.Second)
	for discoverCount.Load() == 0 {
		if !time.Now().Before(discoverDeadline) {
			t.Fatalf("DHCP packet count = 0: %s", testenv.RuntimeLogTail(t, daemon, 30))
		}
		time.Sleep(10 * time.Millisecond)
	}
	link, err := netlink.LinkByName("enwan0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	waitDHCPv4RuntimeState(t, daemon, "dhcp: acquire failed; will retry", 20*time.Second)
	failedAt := time.Now()
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "198.51.100.101/24", true)
	if elapsed := time.Since(failedAt); elapsed > dhcpLinkWakeTimeout {
		t.Fatalf("198.51.100.101/24 elapsed = %s, want at most %s", elapsed, dhcpLinkWakeTimeout)
	}
}

func dhcpAcquireBackoffIsolated(t *testing.T) bool {
	t.Helper()
	if os.Getenv(dhcpAcquireBackoffChildEnv) == "1" {
		return true
	}
	t.Parallel()
	daemonBinary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(
		os.Environ(),
		dhcpAcquireBackoffChildEnv+"=1",
		dhcpAcquireBackoffBinaryEnv+"="+daemonBinary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("exec %s: %v: %s", t.Name(), err, output)
	}
	return false
}

func TestOwnedDHCPv4UnrelatedLinkFlapKeepsAcquisitionBackoff(t *testing.T) {
	const (
		minInitialBackoff = 3 * time.Second
		maxInitialBackoff = 5 * time.Second
	)
	// Compare wall time because the daemon and receiver use separate processes.
	const timestampTolerance = 250 * time.Millisecond

	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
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
	provider := newDHCPv4WANProvider(t, gateway, dhcpReconnectServerAddress+"/24")
	defer provider.Namespace.Close()
	unrelatedName := "unrelated0"
	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: unrelatedName},
	}); err != nil {
		t.Fatal(err)
	}

	configPath := prepareDHCPv4WAN(t, root, true, false)
	binaryPath := os.Getenv(dhcpAcquireBackoffBinaryEnv)
	setup := testenv.StartRuntimeDaemon(t, binaryPath, configPath, root, "dhcpv4-setup")
	defer testenv.StopRuntimeDaemon(t, setup)
	waitDHCPRecoveryMainLoop(t, setup)
	testenv.StopRuntimeDaemon(t, setup)
	wan, err := netlink.LinkByName("enwan0")
	if err != nil {
		t.Fatal(err)
	}
	if wan.Attrs().OperState != netlink.OperUp {
		t.Fatalf(
			"Expected the existing WAN VLAN to be up. Its operational state is %s.",
			wan.Attrs().OperState,
		)
	}

	var transactionsMu sync.Mutex
	transactions := map[uint32]struct{}{}
	var transactionTimes []time.Time
	snapshotTransactionTimes := func() []time.Time {
		transactionsMu.Lock()
		defer transactionsMu.Unlock()
		return slices.Clone(transactionTimes)
	}
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	server, err := server4.NewServer(
		"wan-vlan",
		&net.UDPAddr{IP: net.IPv4zero, Port: 67},
		func(_ net.PacketConn, _ net.Addr, packet *dhcpv4.DHCPv4) {
			transactionsMu.Lock()
			defer transactionsMu.Unlock()
			transaction := binary.BigEndian.Uint32(packet.TransactionID[:])
			if _, exists := transactions[transaction]; exists {
				return
			}
			transactions[transaction] = struct{}{}
			transactionTimes = append(transactionTimes, time.Now())
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve() }()
	defer func() {
		_ = server.Close()
		if err := <-serveResult; !errors.Is(err, net.ErrClosed) {
			t.Errorf("server4.Server.Serve: %v", err)
		}
	}()
	testenv.SetRuntimeNamespace(t, gateway)
	daemon := testenv.StartRuntimeDaemon(t, binaryPath, configPath, root, "dhcpv4")
	defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
	failedAt, initialBackoff := waitDHCPAcquireFailureTime(
		t,
		daemon,
		minInitialBackoff,
		maxInitialBackoff,
	)
	initialTransactions := snapshotTransactionTimes()
	initialCount := len(initialTransactions)
	if initialCount != 1 || initialTransactions[0].After(failedAt) {
		t.Fatalf(
			"Expected one DHCP transaction before the failure at %s. Received %v.",
			failedAt,
			initialTransactions,
		)
	}
	earliestRetry := failedAt.Add(initialBackoff - timestampTolerance)
	for _, name := range []string{unrelatedName, "enmwanbr0", unrelatedName, "enmwanbr0"} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetDown(link); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	link, err := netlink.LinkByName("enwan0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMTU(link, 1400); err != nil {
		t.Fatal(err)
	}
	if !time.Now().Before(earliestRetry) {
		t.Fatal("The link and MTU updates did not finish within the first DHCP backoff.")
	}

	retryDeadline := failedAt.Add(initialBackoff + 5*time.Second)
	for time.Now().Before(retryDeadline) {
		observed := snapshotTransactionTimes()
		if len(observed) > initialCount {
			retryAt := observed[initialCount]
			if retryAt.Before(earliestRetry) {
				t.Fatalf(
					"DHCP retried %s after failure. Expected at least %s. Initial packet at %s, failure at %s, retry at %s.",
					retryAt.Sub(failedAt),
					initialBackoff-timestampTolerance,
					initialTransactions[0],
					failedAt,
					retryAt,
				)
			}
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"The server did not receive the scheduled DHCP retry: %s",
		testenv.RuntimeLogTail(t, daemon, 30),
	)
}

func waitDHCPAcquireFailureTime(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	minBackoff time.Duration,
	maxBackoff time.Duration,
) (time.Time, time.Duration) {
	t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		for line := range strings.SplitSeq(testenv.RuntimeDaemonLog(t, daemon), "\n") {
			if !strings.Contains(line, `"msg":"dhcp: acquire failed; will retry"`) {
				continue
			}
			var failure struct {
				Time    time.Time `json:"time"`
				Backoff string    `json:"backoff"`
			}
			if err := json.Unmarshal([]byte(line), &failure); err != nil {
				t.Fatalf("Could not read the DHCP failure timestamp: %v", err)
			}
			parsedBackoff, parseErr := time.ParseDuration(failure.Backoff)
			if failure.Time.IsZero() || parseErr != nil ||
				parsedBackoff < minBackoff || parsedBackoff > maxBackoff {
				t.Fatalf(
					"DHCP failure time = %s, backoff = %q. Expected a timestamp and backoff in [%s, %s].",
					failure.Time,
					failure.Backoff,
					minBackoff,
					maxBackoff,
				)
			}
			return failure.Time, parsedBackoff
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"The daemon did not report a DHCP acquisition failure: %s",
		testenv.RuntimeLogTail(t, daemon, 30),
	)
	return time.Time{}, 0
}

func TestOwnedDHCPv4LinkUpWakesAcquisitionBackoff(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}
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
	provider := newDHCPv4WANProvider(t, gateway, dhcpReconnectServerAddress+"/24")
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
	defer func() {
		testenv.SetRuntimeNamespace(t, provider.Namespace)
		testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
	}()
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	link, err := netlink.LinkByName("wan-host")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, gateway)
	configPath := prepareDHCPv4WAN(t, root, true, false)
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpAcquireBackoffBinaryEnv),
		configPath,
		root,
		"dhcpv4",
	)
	defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
	backoffDeadline := time.Now().Add(40 * time.Second)
	for !strings.Contains(testenv.RuntimeDaemonLog(t, daemon), "dhcp: acquire failed; will retry") {
		if !time.Now().Before(backoffDeadline) {
			t.Fatalf("acquire failure absent: %s", testenv.RuntimeLogTail(t, daemon, 30))
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, gateway)
	linkUpAt := time.Now()
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "198.51.100.100/24", true)
	if elapsed := time.Since(linkUpAt); elapsed > dhcpLinkWakeTimeout {
		t.Fatalf("198.51.100.100/24 elapsed = %s, want at most %s", elapsed, dhcpLinkWakeTimeout)
	}
	t.Logf("198.51.100.100/24 elapsed = %s", time.Since(linkUpAt))
}

func TestOwnedDHCPv4DisabledRuntime(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}

	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}

	gateway := dhcpReconnectGateway(t)
	testenv.SetRuntimeLoopback(t)
	root := t.TempDir()
	configPath := prepareDHCPv4WAN(t, root, false, false)
	downstream := testenv.NewRuntimePeer(t, gateway, "enmwanbr0", "lan-host", nil, nil, "")
	t.Cleanup(func() { _ = downstream.Namespace.Close() })
	provider := newDHCPv4WANProvider(t, gateway, dhcpReconnectServerAddress+"/24")
	t.Cleanup(func() { _ = provider.Namespace.Close() })
	replies := &dhcpReconnectRuntime{}
	defer startDHCPRuntimeServer(
		t,
		"wan-vlan",
		provider.Namespace,
		gateway,
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			replies.answer(conn, peer, packet, dhcpReconnectLongT1, dhcpReconnectLongT2)
		},
	)()
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpAcquireBackoffBinaryEnv),
		configPath,
		root,
		"dhcpv4",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	waitDHCPRecoveryMainLoop(t, daemon)
	if _, err := netlink.LinkByName("enwan0"); err != nil {
		t.Fatal(err)
	}

	testenv.SyncRuntimeReconcile(t, daemon)
	testenv.AssertRuntimeDaemonRunning(t, daemon)
	if count := len(replies.snapshot()); count != 0 {
		t.Fatalf("DHCP sent %d packets for the disabled connection", count)
	}

	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", dhcpReconnectOriginalAddress+"/24", false)
	testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", dhcpReconnectServerAddress, 20, false)
}

// SO_TIMESTAMPNS_NEW uses two native-endian 64-bit values.
const dhcpv6TimerTimespecSize = 16

func enableDHCPv6TimerTimestamps(t *testing.T, listener *net.UDPConn) {
	t.Helper()
	raw, err := listener.SyscallConn()
	if err != nil {
		t.Fatalf("open DHCPv6 timer socket control: %v", err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, 1)
	}); err != nil {
		t.Fatalf("control DHCPv6 timer socket: %v", err)
	}
	if optionErr != nil {
		t.Fatalf("enable DHCPv6 timer kernel receive timestamps: %v", optionErr)
	}
}

func dhcpv6TimerReceiveTimestamp(control []byte, flags int) (time.Time, error) {
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return time.Time{}, errors.New("DHCPv6 timer datagram or timestamp was truncated")
	}
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse DHCPv6 timer socket metadata: %w", err)
	}
	for _, message := range messages {
		if message.Header.Level != unix.SOL_SOCKET || message.Header.Type != unix.SO_TIMESTAMPNS_NEW {
			continue
		}
		if len(message.Data) != dhcpv6TimerTimespecSize {
			return time.Time{}, fmt.Errorf("invalid DHCPv6 timer receive timestamp size: %d", len(message.Data))
		}
		seconds := int64(binary.NativeEndian.Uint64(message.Data[:8]))
		nanoseconds := int64(binary.NativeEndian.Uint64(message.Data[8:]))
		if seconds <= 0 || nanoseconds < 0 || nanoseconds >= int64(time.Second) {
			return time.Time{}, fmt.Errorf("invalid DHCPv6 timer receive timestamp: seconds=%d nanoseconds=%d", seconds, nanoseconds)
		}
		return time.Unix(seconds, nanoseconds).UTC(), nil
	}
	return time.Time{}, errors.New("DHCPv6 timer datagram lacks a kernel receive timestamp")
}
