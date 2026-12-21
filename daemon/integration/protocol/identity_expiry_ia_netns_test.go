//go:build linux && protocol

package protocol_test

import (
	"fmt"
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
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpv6ExpiryShortAddress, true)
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpv6ExpiryDelegatedAddress, true)
	waitDHCPv6ExpiryRouting(t, daemon)
	link, err := netlink.LinkByName("enatt0")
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
	testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", dhcpv6ExpiryDelegatedAddress, true)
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
		_, shortAddressPresent := runtimeIPv6AddressFlags(t, "enatt0", dhcpv6ExpiryShortAddress)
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
			"delegated address %s was deleted from enatt0 during IA_NA expiry: %s",
			address, testenv.RuntimeLogTail(t, daemon, 60),
		)
	}
	return address == dhcpv6ExpiryShortAddress && update.NewAddr &&
		update.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) == 0 &&
		update.ValidLft > 0 && time.Duration(update.ValidLft)*time.Second <= dhcpv6ExpiryValidAfter
}
