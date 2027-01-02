//go:build protocol

package protocol_test

import (
	"encoding/json"
	"errors"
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
	"github.com/insomniacslk/dhcp/iana"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	fsbackend "goodkind.io/mwan/daemon/internal/backends/fs"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

const (
	dhcpv6RestartChildEnv  = "MWAN_DHCPV6_RESTART_TEST_CHILD"
	dhcpv6RestartBinaryEnv = "MWAN_DHCPV6_RESTART_TEST_BINARY"
	dhcpv6RestartCaseEnv   = "MWAN_DHCPV6_RESTART_TEST_CASE"
	dhcpv6RestartReadWait  = 90 * time.Second
	dhcpv6RestartDrainWait = 200 * time.Millisecond
	// Set T1 beyond the measured stop time and the short lifetime beyond the measured
	// restart Rebind time. Keep the second prefix valid after the first expires.
	dhcpv6ExpiryT1             = 5 * time.Second
	dhcpv6ExpiryT2             = 8 * time.Second
	dhcpv6ExpiryPreferred      = 12 * time.Second
	dhcpv6ExpiryValid          = 15 * time.Second
	dhcpv6ExpiryOtherPreferred = 30 * time.Second
	dhcpv6ExpiryOtherValid     = 45 * time.Second
	dhcpv6EdgeReleaseWait      = 10 * time.Second
)

func TestOwnedDHCPv6DaemonRestartRecovery(t *testing.T) {
	if os.Getenv(dhcpv6RestartChildEnv) == "1" {
		runOwnedDHCPv6DaemonRestartRecovery(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	for _, scenario := range []string{
		"validation-and-expiry",
		"rejection",
		"withdrawal",
		"prefix-expiry",
	} {
		t.Run(
			scenario,
			func(t *testing.T) {
				t.Parallel()
				runDHCPv6RestartChild(t, binary, scenario)
			},
		)
	}
}

func runDHCPv6RestartChild(t *testing.T, binary, scenario string) {
	t.Helper()
	child := exec.Command(os.Args[0], "-test.v", "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(
		os.Environ(),
		dhcpv6RestartChildEnv+"=1",
		dhcpv6RestartBinaryEnv+"="+binary,
		dhcpv6RestartCaseEnv+"="+scenario,
	)
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated DHCPv6 restart test: %v: %s", err, output)
	}
	t.Logf("isolated DHCPv6 restart result: %s", output)
}

func runOwnedDHCPv6DaemonRestartRecovery(t *testing.T) {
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
	writeDHCPv6PDRuntimeNetwork(t, networkDir, "solicit")
	leaseDirectory := filepath.Join(root, "leases")
	journalDirectory := filepath.Join(leaseDirectory, "wan")
	if err := os.MkdirAll(journalDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.toml")
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\nlease_directory = %q\n[daemon.modules.links]\nstate_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = true\n",
		leaseDirectory,
		filepath.Join(root, "owned-links.json"),
		filepath.Join(root, "owned-addresses.json"),
		filepath.Join(root, "kernel-policy.json"),
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)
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
	service := startDHCPv6RestartKea(t, root)
	testenv.AddMappedRuntimeRoute(t, "2001:db8:30::/60", "2001:db8:2::1", "wan-vlan")
	stopRouter := startDHCPv6RuntimeRouter(t, false)
	defer stopRouter()
	serviceRunning := true
	defer func() {
		if serviceRunning {
			testenv.SetRuntimeNamespace(t, provider.Namespace)
			testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
		}
	}()
	testenv.SetRuntimeNamespace(t, gateway)
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/forwarding",
		[]byte("1\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpv6RestartBinaryEnv),
		configPath,
		root,
		"dhcpv6-first",
	)
	defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "2001:db8:30::1/128", true)
	waitDHCPv6RestartRecord(t, daemon, journalDirectory)
	waitDHCPv6RuntimeDefault(t, daemon)
	testenv.WaitMappedRuntimeRule(
		t,
		daemon,
		"ip6",
		testenv.RuntimeNPTTable,
		"2001:db8:30::1",
		5*time.Second,
	)
	testenv.StopRuntimeDaemon(t, daemon)
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
	serviceRunning = false
	observer := listenDHCPv6Restart(t)
	defer observer.Close()
	testenv.SetRuntimeNamespace(t, gateway)
	for attempt := 0; attempt < 3; attempt++ {
		stopWatching := watchDHCPv6RestartAddress(t)
		daemon = testenv.StartRuntimeDaemon(
			t,
			os.Getenv(dhcpv6RestartBinaryEnv),
			configPath,
			root,
			fmt.Sprintf("dhcpv6-validated-%d", attempt),
		)
		request, peer := readDHCPv6RestartPacket(t, observer)
		if request.MessageType != dhcpv6.MessageTypeRebind || len(request.Options.IAPD()) != 1 {
			t.Fatalf("validated restart did not send Rebind: %s", request)
		}
		waitDHCPv6RuntimeLog(t, daemon.LogPath, "controller: entering main loop")
		testenv.AssertRuntimeNPTEdges(
			t,
			filepath.Join(root, "owned-addresses.json"),
			"2001:db8:30::1/128",
		)
		testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "2001:db8:30::1/128", true)
		waitDHCPv6RuntimeNPTRule(t, daemon, false)
		switch os.Getenv(dhcpv6RestartCaseEnv) {
		case "rejection":
			rejectDHCPv6Restart(t, observer, request, peer)
			waitDHCPv6RuntimeLog(t, daemon.LogPath, "dhcpv6 recovery completed")
			testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "2001:db8:30::1/128", false)
			testenv.AssertRuntimeNPTEdges(t, filepath.Join(root, "owned-addresses.json"))
			waitDHCPv6RestartRecordGone(t, daemon, journalDirectory)
			return
		case "withdrawal":
			testenv.StopRuntimeDaemon(t, daemon)
			withdrawDHCPv6RestartNPT(t, networkDir)
			daemon = testenv.StartRuntimeDaemon(
				t,
				os.Getenv(dhcpv6RestartBinaryEnv),
				configPath,
				root,
				"dhcpv6-withdrawn-npt",
			)
			waitDHCPv6RestartEdgeReleased(
				t,
				daemon,
				filepath.Join(root, "owned-addresses.json"),
				dhcpv6EdgeReleaseWait,
			)
			waitDHCPv6RuntimeNPTRule(t, daemon, false)
			return
		}
		replyDHCPv6Restart(t, observer, request, peer)
		replied := time.Now()
		waitDHCPv6RuntimeLog(t, daemon.LogPath, "dhcpv6 recovery completed")
		waitDHCPv6RuntimeLog(t, daemon.LogPath, "dhcpv6 assignment changed")
		testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "2001:db8:30::1/128", true)
		testenv.WaitMappedRuntimeRule(
			t,
			daemon,
			"ip6",
			testenv.RuntimeNPTTable,
			"2001:db8:30::1",
			5*time.Second,
		)
		stopWatching()
		testenv.StopRuntimeDaemon(t, daemon)
		stopped := time.Since(replied)
		drained := drainDHCPv6RestartPackets(t, observer)
		if os.Getenv(dhcpv6RestartCaseEnv) == "prefix-expiry" {
			daemon = testenv.StartRuntimeDaemon(
				t,
				os.Getenv(dhcpv6RestartBinaryEnv),
				configPath,
				root,
				"dhcpv6-own-prefix-expiry",
			)
			request, _ := readDHCPv6RestartPacket(t, observer)
			t.Logf(
				"prefix-expiry timing: daemon stopped %s after the reply, %d earlier packets drained, restart Rebind arrived %s after the reply",
				stopped,
				drained,
				time.Since(replied),
			)
			if request.MessageType != dhcpv6.MessageTypeRebind ||
				len(request.Options.IAPD()) != 1 ||
				len(request.Options.IAPD()[0].Options.Prefixes()) != 2 {
				t.Fatalf("cached multi-prefix restart did not send both prefixes: %s", request)
			}
			waitDHCPv6RestartEdgeReleased(
				t,
				daemon,
				filepath.Join(root, "owned-addresses.json"),
				time.Until(replied.Add(dhcpv6ExpiryValid))+dhcpv6EdgeReleaseWait,
				"2001:db8:40::1/128",
			)
			assertDHCPv6OtherPrefixValid(t, journalDirectory)
			return
		}
	}
	validUntil := savedDHCPv6RestartDeadline(t, journalDirectory)
	daemon = testenv.StartRuntimeDaemon(
		t,
		os.Getenv(dhcpv6RestartBinaryEnv),
		configPath,
		root,
		"dhcpv6-restart",
	)
	first, _ := readDHCPv6RestartPacket(t, observer)
	if first.MessageType != dhcpv6.MessageTypeRebind || len(first.Options.IAPD()) != 1 ||
		len(first.Options.IAPD()[0].Options.Prefixes()) != 1 {
		t.Fatalf("first restart packet did not validate saved prefix: %s", first)
	}
	if entries, err := os.ReadDir(journalDirectory); err != nil || len(entries) != 1 {
		t.Fatalf(
			"saved DHCPv6 assignment removed during validation: entries=%v err=%v",
			entries,
			err,
		)
	}
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "2001:db8:30::1/128", true)
	waitDHCPv6RuntimeNPTRule(t, daemon, false)
	second, _ := readDHCPv6RestartPacket(t, observer)
	for second.MessageType == dhcpv6.MessageTypeRebind && second.TransactionID == first.TransactionID {
		second, _ = readDHCPv6RestartPacket(t, observer)
	}
	if second.MessageType != dhcpv6.MessageTypeRebind ||
		second.TransactionID == first.TransactionID {
		t.Fatalf("unanswered first exchange did not retry Rebind: %s", second)
	}
	if entries, err := readNonTempDirEntries(journalDirectory); err != nil || len(entries) != 1 {
		t.Fatalf(
			"saved DHCPv6 assignment removed after one unanswered exchange: entries=%v err=%v",
			entries,
			err,
		)
	}
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "2001:db8:30::1/128", true)
	for {
		message, _ := readDHCPv6RestartPacket(t, observer)
		if message.MessageType == dhcpv6.MessageTypeSolicit {
			observedAt := time.Now()
			if observedAt.Before(validUntil) {
				lines := strings.Split(testenv.RuntimeDaemonLog(t, daemon), "\n")
				if len(lines) > 20 {
					lines = lines[len(lines)-20:]
				}
				t.Fatalf(
					"fresh Solicit at %s preceded original valid deadline %s by %s; daemon log tail:\n%s",
					observedAt,
					validUntil,
					validUntil.Sub(observedAt),
					strings.Join(lines, "\n"),
				)
			}
			break
		}
		if message.MessageType != dhcpv6.MessageTypeRebind {
			t.Fatalf("unexpected packet before restart timeout: %s", message)
		}
	}
	waitDHCPv6RestartRecordGone(t, daemon, journalDirectory)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enwan0", "2001:db8:30::1/128", false)
	testenv.AssertRuntimeNPTEdges(t, filepath.Join(root, "owned-addresses.json"))
}

func readNonTempDirEntries(directory string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var visible []os.DirEntry
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		visible = append(visible, entry)
	}
	return visible, nil
}

func waitDHCPv6RestartEdgeReleased(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	path string,
	wait time.Duration,
	wantRemaining ...string,
) {
	t.Helper()
	// Wait for journal persistence after the kernel removes the address.
	deadline := time.Now().Add(wait)
	var data []byte
	var addresses []netlink.Addr
	for time.Now().Before(deadline) {
		link, err := netlink.LinkByName("enwan0")
		if nlbackend.IsLinkNotFound(err) {
			testenv.AssertRuntimeDaemonRunning(t, daemon)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		addresses, err = netlink.AddrList(link, netlink.FAMILY_V6)
		if err != nil {
			t.Fatal(err)
		}
		addressPresent := false
		for _, address := range addresses {
			addressPresent = addressPresent || address.IPNet.String() == "2001:db8:30::1/128"
		}
		data, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var journal struct {
			Objects []struct {
				Scope  string `json:"scope"`
				Prefix string `json:"prefix"`
			} `json:"objects"`
		}
		if err := json.Unmarshal(data, &journal); err != nil {
			t.Fatal(err)
		}
		present := false
		for _, record := range journal.Objects {
			present = present || (record.Scope == "npt-edge" && record.Prefix == "2001:db8:30::1/128")
		}
		if !addressPresent && !present {
			testenv.AssertRuntimeNPTEdges(t, path, wantRemaining...)
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"NPT edge release incomplete: addresses=%v journal=%s: %s",
		addresses,
		data,
		testenv.RuntimeLogTail(t, daemon, 50),
	)
}

func withdrawDHCPv6RestartNPT(t *testing.T, directory string) {
	t.Helper()
	path := filepath.Join(directory, "network.json")
	document, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := `"mode":"ietf-nat:nptv6","nptv6":{"internal-prefix":"2001:db8:b01::/60","external-source":"delegated","expected-prefix":"2001:db8:30::/60",` + testenv.RuntimeIPv6LocalMapping + `}`
	if !strings.Contains(string(document), policy) {
		t.Fatal("delegated NPT configuration is absent")
	}
	if err := os.WriteFile(
		path,
		[]byte(strings.Replace(string(document), policy, `"mode":"native"`, 1)),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
}

func rejectDHCPv6Restart(
	t *testing.T,
	listener *net.UDPConn,
	request *dhcpv6.Message,
	peer *net.UDPAddr,
) {
	t.Helper()
	serverID, err := dhcpv6.DUIDFromBytes([]byte{0, 3, 0, 1, 2, 0, 94, 0, 83, 2})
	if err != nil {
		t.Fatal(err)
	}
	response, err := dhcpv6.NewMessage(
		dhcpv6.WithClientID(request.Options.ClientID()),
		dhcpv6.WithServerID(serverID),
	)
	if err != nil {
		t.Fatal(err)
	}
	response.MessageType = dhcpv6.MessageTypeReply
	response.TransactionID = request.TransactionID
	response.AddOption(&dhcpv6.OptStatusCode{StatusCode: iana.StatusNoBinding})
	if _, err := listener.WriteToUDP(response.ToBytes(), peer); err != nil {
		t.Fatal(err)
	}
}

func savedDHCPv6RestartDeadline(t *testing.T, directory string) time.Time {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("read saved DHCPv6 assignment: entries=%v err=%v", entries, err)
	}
	record, err := fsbackend.NewLeaseStore(filepath.Join(directory, entries[0].Name())).Load(
		"isp1",
		fsbackend.LeaseProtocolDHCPv6,
	)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Prefixes []struct {
			ValidUntil time.Time `json:"valid_until"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(record.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Prefixes) != 1 || payload.Prefixes[0].ValidUntil.IsZero() {
		t.Fatalf("saved DHCPv6 prefix deadline missing: %+v", payload)
	}
	t.Logf(
		"saved DHCPv6 recovery clock: %+v; prefix valid deadline: %s",
		record.Clock,
		payload.Prefixes[0].ValidUntil,
	)
	return payload.Prefixes[0].ValidUntil
}

func assertDHCPv6OtherPrefixValid(t *testing.T, directory string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("multi-prefix recovery record is absent: entries=%v err=%v", entries, err)
	}
	record, err := fsbackend.NewLeaseStore(filepath.Join(directory, entries[0].Name())).Load(
		"isp1",
		fsbackend.LeaseProtocolDHCPv6,
	)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Prefixes []struct {
			Prefix     string    `json:"prefix"`
			ValidUntil time.Time `json:"valid_until"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(record.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range payload.Prefixes {
		if prefix.Prefix == "2001:db8:40::/56" && time.Now().Before(prefix.ValidUntil) {
			t.Logf(
				"matching edge expired while other cached prefix remains valid until %s",
				prefix.ValidUntil,
			)
			return
		}
	}
	t.Fatalf("other cached prefix was not valid after matching edge removal: %+v", payload)
}

func waitDHCPv6RestartRecord(t *testing.T, daemon *testenv.RuntimeDaemon, directory string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(directory)
		if err == nil && len(entries) == 1 {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	entries, err := os.ReadDir(directory)
	var relevant []string
	for _, line := range strings.Split(testenv.RuntimeDaemonLog(t, daemon), "\n") {
		if strings.Contains(line, "DHCPv6") || strings.Contains(line, "lease recovery") ||
			strings.Contains(line, "lease_directory") {
			relevant = append(relevant, line)
		}
	}
	t.Fatalf(
		"saved DHCPv6 assignment absent: entries=%v err=%v logs=%s",
		entries,
		err,
		strings.Join(relevant, "\n"),
	)
}

func startDHCPv6RestartKea(t *testing.T, root string) testenv.ProtocolService {
	t.Helper()
	config := `{"Dhcp6":{"interfaces-config":{"interfaces":["wan-vlan"]},"lease-database":{"type":"memfile","persist":true,"name":"/var/lib/kea/leases6.csv"},"valid-lifetime":30,"preferred-lifetime":20,"subnet6":[{"id":1,"subnet":"2001:db8:2::/64","interface":"wan-vlan","pd-pools":[{"prefix":"2001:db8:30::","prefix-len":56,"delegated-len":56}]}]}}`
	configPath := filepath.Join(root, "kea-dhcp6-restart.conf")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "kea-dhcp6-restart.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("kea-dhcp6", "-c", configPath, "-d")
	command.Stdout, command.Stderr = logFile, logFile
	if err := command.Start(); err != nil {
		logFile.Close()
		t.Fatal(err)
	}
	logFile.Close()
	service := testenv.ProtocolService{Name: "kea-dhcp6", Command: command, LogPath: logPath}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if content, err := os.ReadFile(logPath); err == nil &&
			strings.Contains(string(content), "DHCP6_STARTED") {
			return service
		}
		time.Sleep(25 * time.Millisecond)
	}
	content, _ := os.ReadFile(logPath)
	t.Fatalf("Kea DHCPv6 did not start: %s", content)
	return service
}

func listenDHCPv6Restart(t *testing.T) *net.UDPConn {
	t.Helper()
	listener, err := net.ListenUDP(
		"udp6",
		&net.UDPAddr{IP: net.IPv6unspecified, Port: dhcpv6.DefaultServerPort},
	)
	if err != nil {
		t.Fatal(err)
	}
	link, err := net.InterfaceByName("wan-vlan")
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	if err := ipv6.NewPacketConn(listener).JoinGroup(
		link,
		&net.UDPAddr{IP: net.ParseIP("ff02::1:2")},
	); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(dhcpv6RestartReadWait)); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	return listener
}

func drainDHCPv6RestartPackets(t *testing.T, listener *net.UDPConn) int {
	t.Helper()
	packet := make([]byte, 1500)
	drained := 0
	for {
		if err := listener.SetReadDeadline(time.Now().Add(dhcpv6RestartDrainWait)); err != nil {
			t.Fatal(err)
		}
		_, _, err := listener.ReadFromUDP(packet)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatalf("drain DHCPv6 restart packets: %v", err)
		}
		drained++
	}
	if err := listener.SetReadDeadline(time.Now().Add(dhcpv6RestartReadWait)); err != nil {
		t.Fatal(err)
	}
	return drained
}

func readDHCPv6RestartPacket(t *testing.T, listener *net.UDPConn) (*dhcpv6.Message, *net.UDPAddr) {
	t.Helper()
	packet := make([]byte, 1500)
	for {
		count, peer, err := listener.ReadFromUDP(packet)
		if err != nil {
			t.Fatalf("read DHCPv6 restart packet: %v", err)
		}
		message, err := dhcpv6.MessageFromBytes(packet[:count])
		if err == nil {
			return message, peer
		}
	}
}

func replyDHCPv6Restart(
	t *testing.T,
	listener *net.UDPConn,
	request *dhcpv6.Message,
	peer *net.UDPAddr,
) {
	t.Helper()
	if request.Options.ClientID() == nil {
		t.Fatal("Rebind omitted client ID")
	}
	serverID, err := dhcpv6.DUIDFromBytes([]byte{0, 3, 0, 1, 2, 0, 94, 0, 83, 2})
	if err != nil {
		t.Fatal(err)
	}
	response, err := dhcpv6.NewMessage(
		dhcpv6.WithClientID(request.Options.ClientID()),
		dhcpv6.WithServerID(serverID),
	)
	if err != nil {
		t.Fatal(err)
	}
	response.MessageType = dhcpv6.MessageTypeReply
	response.TransactionID = request.TransactionID
	_, prefix, err := net.ParseCIDR("2001:db8:30::/56")
	if err != nil {
		t.Fatal(err)
	}
	association := &dhcpv6.OptIAPD{
		IaId: request.Options.IAPD()[0].IaId,
		T1:   5 * time.Second,
		T2:   10 * time.Second,
	}
	// Keep the prefix valid through the first 10-second recovery exchange and its retry.
	association.Options.Add(&dhcpv6.OptIAPrefix{
		Prefix:            prefix,
		PreferredLifetime: 12 * time.Second,
		ValidLifetime:     17 * time.Second,
	})
	if os.Getenv(dhcpv6RestartCaseEnv) == "prefix-expiry" {
		association.Options = dhcpv6.PDOptions{}
		association.T1, association.T2 = dhcpv6ExpiryT1, dhcpv6ExpiryT2
		association.Options.Add(&dhcpv6.OptIAPrefix{
			Prefix:            prefix,
			PreferredLifetime: dhcpv6ExpiryPreferred,
			ValidLifetime:     dhcpv6ExpiryValid,
		})
		_, other, err := net.ParseCIDR("2001:db8:40::/56")
		if err != nil {
			t.Fatal(err)
		}
		association.Options.Add(&dhcpv6.OptIAPrefix{
			Prefix:            other,
			PreferredLifetime: dhcpv6ExpiryOtherPreferred,
			ValidLifetime:     dhcpv6ExpiryOtherValid,
		})
	}
	response.AddOption(association)
	if _, err := listener.WriteToUDP(response.ToBytes(), peer); err != nil {
		t.Fatal(err)
	}
}

func watchDHCPv6RestartAddress(t *testing.T) func() {
	t.Helper()
	link, err := netlink.LinkByName("enwan0")
	if err != nil {
		t.Fatal(err)
	}
	const address = "2001:db8:30::1/128"
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, current := range addresses {
		if current.IPNet.String() == address {
			found = true
		}
	}
	if !found {
		t.Fatal("saved NPT address was absent before daemon restart")
	}
	updates := make(chan netlink.AddrUpdate, 128)
	errors := make(chan error, 1)
	done := make(chan struct{})
	if err := netlink.AddrSubscribeWithOptions(
		updates,
		done,
		netlink.AddrSubscribeOptions{
			ErrorCallback: func(subscriptionErr error) {
				// Closing an idle netlink socket can interrupt its read with EAGAIN.
				select {
				case <-done:
					return
				default:
				}
				select {
				case errors <- subscriptionErr:
				default:
				}
			},
		},
	); err != nil {
		close(done)
		t.Fatal(err)
	}
	return func() {
		time.Sleep(300 * time.Millisecond)
		close(done)
		for update := range updates {
			if update.LinkIndex == link.Attrs().Index &&
				update.LinkAddress.String() == address &&
				!update.NewAddr {
				t.Fatal("validated Rebind removed the saved NPT address")
			}
		}
		select {
		case err := <-errors:
			t.Fatalf("IPv6 address observation failed: %v", err)
		default:
		}
	}
}

func waitDHCPv6RestartRecordGone(t *testing.T, daemon *testenv.RuntimeDaemon, directory string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(directory)
		if err == nil && len(entries) == 0 {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"saved DHCPv6 assignment remained after original expiry: %s",
		testenv.RuntimeLogTail(t, daemon, 40),
	)
}
