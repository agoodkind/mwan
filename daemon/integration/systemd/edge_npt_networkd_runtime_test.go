//go:build linux && systemd

package systemd_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/networkd"
	"goodkind.io/mwan/daemon/internal/pd"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func TestNetworkdNPTEdgeDaemonRuntime(t *testing.T) {
	requireSystemd(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	if err := os.MkdirAll("/var/lib/mwan", 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp("/var/lib/mwan", "networkd-npt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	networkDir := filepath.Join(root, "network")
	unitDir := filepath.Join(root, "units")
	for _, directory := range []string{networkDir, unitDir} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	for destination, source := range map[string]string{
		"/etc/mwan":                       networkDir,
		"/etc/systemd/network":            unitDir,
		"/usr/local/share/wanconfig/yang": schemaDir,
	} {
		testenv.BindStartupDirectory(t, source, destination)
		t.Cleanup(func() {
			if err := unix.Unmount(destination, 0); err != nil {
				t.Errorf("unmount %s: %v", destination, err)
			}
		})
	}
	requireSystemdOutput(t, "systemctl", "start", "systemd-udevd")
	requireSystemdOutput(t, "systemctl", "set-environment", "SYSTEMD_LOG_LEVEL=debug")
	t.Cleanup(func() {
		requireSystemdOutput(t, "systemctl", "stop", "systemd-networkd.socket")
		requireSystemdOutput(t, "systemctl", "stop", "systemd-networkd")
	})
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"npt-mgmt",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	lan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"npt-lan",
		[]string{"192.0.2.1/29", "2001:db8:b01:fe::3/64"},
		[]string{"192.0.2.3/29", "2001:db8:b01:fe::2/64"},
		"",
	)
	defer lan.Namespace.Close()
	provider := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwebpass0",
		"wan-host",
		nil,
		[]string{"198.51.100.2/24", "2001:db8:2::2/64"},
		testenv.LegacyRuntimeMAC,
	)
	defer provider.Namespace.Close()
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	testenv.WaitAutoconfigurationLinkLocal(t, "wan-host")
	services := testenv.StartProtocolServicesForInterface(t, root, "wan-host", 56)
	defer testenv.StopProtocolServices(t, services)
	for _, destination := range []string{"/run/kea", "/var/lib/kea"} {
		t.Cleanup(func() {
			if err := unix.Unmount(destination, 0); err != nil {
				t.Errorf("unmount %s: %v", destination, err)
			}
		})
	}
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.WriteStaticRuntimeNetwork(
		t,
		networkDir,
		"10.39.7.1",
		"fd39:7::1",
		"10.39.7.2",
		"fd39:7::2",
		398,
		24,
		true,
	)
	testenv.AddMappedRuntimeRoute(t, "2001:db8:b01::/60", "", "enmwanbr0")
	testenv.WriteMappedRuntimeProvider(t, networkDir, "10.39.7.3", "2001:db8:beef:300::/60")
	testenv.WriteRuntimeLegacyNPT(t, networkDir, "2001:db8:30::/56", false)
	path := filepath.Join(networkDir, "network.json")
	input, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	input = []byte(
		strings.ReplaceAll(
			string(input),
			`"external-source":"configured","external-prefix":"2001:db8:30::/56"`,
			`"external-source":"delegated","expected-prefix":"2001:db8:30::/56"`,
		),
	)
	input = []byte(
		strings.ReplaceAll(
			string(input),
			`"ietf-ip:ipv6":{"goodkind-mwan-steering:translation"`,
			`"ietf-ip:ipv6":{"goodkind-mwan-steering:dhcp":true,"goodkind-mwan-steering:delegation":{"hint":"::/56","without-ra":"solicit","use-delegated-prefix":true},"goodkind-mwan-steering:translation"`,
		),
	)
	if err := os.WriteFile(path, input, 0o600); err != nil {
		t.Fatal(err)
	}
	unit := "[Match]\nName=enwebpass0\n[Network]\nDHCP=ipv6\nIPv6AcceptRA=yes\nKeepConfiguration=yes\n[IPv6AcceptRA]\nDHCPv6Client=always\n[DHCPv6]\nWithoutRA=solicit\nUseAddress=yes\nUseDelegatedPrefix=yes\nPrefixDelegationHint=::/56\n"
	if err := os.WriteFile(
		filepath.Join(unitDir, "10-legacy.network"),
		[]byte(unit),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	requireSystemdOutput(t, "systemctl", "restart", "systemd-networkd")
	configuration := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"100ms\"\n[daemon.modules.addresses]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n",
		filepath.Join(root, "addresses.json"),
	)
	configPath := filepath.Join(root, "config.toml")
	if err := os.WriteFile(configPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := testenv.ProtocolTestBinary(t)
	daemon := testenv.StartRuntimeDaemon(t, binary, configPath, root, "networkd-npt")
	defer testenv.KillOwnedRuntimeDaemon(t, daemon)
	defer func() {
		if t.Failed() {
			t.Logf("network JSON: %s", input)
			t.Logf("complete networkd NPT daemon log: %s", testenv.RuntimeDaemonLog(t, daemon))
			t.Logf(
				"networkd state: %s",
				requireSystemdOutput(t, "networkctl", "status", "enwebpass0", "--no-pager"),
			)
			t.Logf(
				"networkd journal: %s",
				requireSystemdOutput(
					t,
					"journalctl",
					"-u",
					"systemd-networkd",
					"--no-pager",
					"-n",
					"150",
				),
			)
			for _, service := range services {
				data, err := os.ReadFile(service.LogPath)
				t.Logf("%s log: %s (%v)", service.Name, data, err)
			}
		}
	}()
	testenv.WaitMappedRuntimeRule(
		t,
		daemon,
		"ip6",
		testenv.RuntimeNPTTable,
		"2001:db8:30::1",
		10*time.Second,
	)
	testenv.AssertRuntimeNPTEdges(t, filepath.Join(root, "addresses.json"), "2001:db8:30::1/128")
	status := requireSystemdOutput(t, "networkctl", "status", "enwebpass0", "--no-pager")
	pdContext, cancelPD := context.WithTimeout(t.Context(), systemdCommandTimeout)
	defer cancelPD()
	prefix, ok, err := pd.New(slog.Default()).Prefix(pdContext, "enwebpass0")
	if err != nil || !ok || !strings.Contains(status, "10-legacy.network") ||
		prefix.String() != "2001:db8:30::/56" {
		t.Fatalf(
			"networkd did not acquire the delegated prefix: prefix=%q ok=%t error=%v status=%s",
			prefix,
			ok,
			err,
			status,
		)
	}
	leased := waitNetworkdDHCPv6MappingAddress(t)
	link, err := netlink.LinkByName("enwebpass0")
	if err != nil {
		t.Fatal(err)
	}
	before, err := netlink.AddrList(link, unix.AF_INET6)
	if err != nil {
		t.Fatal(err)
	}
	testenv.KillOwnedRuntimeDaemon(t, daemon)
	leaseMapping := fmt.Sprintf(
		`{"name":"leased","internal":%q,"external-address":%q,"direction":"inbound","delivery":"local"}`,
		testenv.TunnelRuntimeClientV6,
		leased.String(),
	)
	mappings := strings.TrimSuffix(testenv.RuntimeIPv6LocalMapping, "]") + "," + leaseMapping + "]"
	input = []byte(strings.Replace(string(input), testenv.RuntimeIPv6LocalMapping, mappings, 1))
	if err := os.WriteFile(path, input, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted := testenv.StartRuntimeDaemon(t, binary, configPath, root, "networkd-npt-restarted")
	defer testenv.KillOwnedRuntimeDaemon(t, restarted)
	defer func() {
		if t.Failed() {
			t.Logf("complete restarted NPT daemon log: %s", testenv.RuntimeDaemonLog(t, restarted))
		}
	}()
	testenv.WaitMappedRuntimeRule(
		t,
		restarted,
		"ip6",
		testenv.RuntimeNPTTable,
		"2001:db8:30::1",
		10*time.Second,
	)
	testenv.WaitMappedRuntimeRule(t, restarted, "ip6", testenv.RuntimeNPTTable, leased.String(), 10*time.Second)
	testenv.AssertRuntimeNPTEdges(t, filepath.Join(root, "addresses.json"), "2001:db8:30::1/128")
	after, err := netlink.AddrList(link, unix.AF_INET6)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range before {
		found := false
		for _, current := range after {
			if current.IPNet.String() == address.IPNet.String() {
				found = true
			}
		}
		if !found {
			t.Fatalf("restart removed networkd address %s", address.IPNet)
		}
	}
	requireSystemdOutput(t, "systemctl", "is-active", "systemd-networkd")
	testenv.AssertRuntimeDaemonRunning(t, restarted)
	testenv.KillOwnedRuntimeDaemon(t, restarted)
	checkNetworkdNPTEdgeService(t, gateway, lan.Namespace, binary, configPath, networkDir, root)
}

func waitNetworkdDHCPv6MappingAddress(t *testing.T) netip.Addr {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), systemdCommandTimeout)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var lastAddresses []networkd.Address
	var lastErr error
	for {
		addresses, err := networkd.Addresses(ctx, "enwebpass0")
		if ctx.Err() == nil {
			lastAddresses, lastErr = addresses, err
		}
		for _, address := range addresses {
			if address.ConfigSource == "DHCPv6" && address.ConfigState == networkd.ConfiguredAddressState {
				return address.Prefix.Addr()
			}
		}

		select {
		case <-ctx.Done():
			t.Fatalf(
				"networkd did not configure a DHCPv6 address on enwebpass0: addresses=%+v err=%v",
				lastAddresses,
				lastErr,
			)
		case <-ticker.C:
		}
	}
}

func checkNetworkdNPTEdgeService(
	t *testing.T,
	gateway netns.NsHandle,
	downstream netns.NsHandle,
	binary string,
	configPath string,
	networkDir string,
	root string,
) {
	t.Helper()
	provider := testenv.NewRuntimePeer(t, gateway, "service-parent", "service-peer", nil, nil, "")
	defer provider.Namespace.Close()
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	parent, err := netlink.LinkByName("service-peer")
	if err != nil {
		t.Fatal(err)
	}
	peerVLAN := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: "service-vlan", ParentIndex: parent.Attrs().Index},
		VlanId:    53,
	}
	if err := netlink.LinkAdd(peerVLAN); err != nil {
		t.Fatal(err)
	}
	testenv.ConfigureRuntimeLink(t, "service-vlan", []string{"fd53::2/64"})
	testenv.AddMappedRuntimeRoute(t, "2001:db8:53::/60", "fd53::1", "service-vlan")
	testenv.SetRuntimeNamespace(t, downstream)
	testenv.AddMappedRuntimeRoute(t, "fd53::/64", "2001:db8:b01:fe::3", "npt-lan")
	testenv.SetRuntimeNamespace(t, gateway)
	forwardingPath := "/proc/sys/net/ipv6/conf/all/forwarding"
	forwarding, err := os.ReadFile(forwardingPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(forwardingPath, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() {
		testenv.SetRuntimeNamespace(t, gateway)
		if err := os.WriteFile(forwardingPath, forwarding, 0o600); err != nil {
			t.Error(err)
		}
	}()
	writeNPTServiceProvider(t, networkDir, false)
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/usr/local/bin/mwan-daemon", data, 0o755); err != nil {
		t.Fatal(err)
	}
	if output, err := systemdFixtureOutput("getent", "group", "sysrepo"); err != nil {
		t.Logf("provision sysrepo group: %s", output)
		requireSystemdOutput(t, "groupadd", "--system", "sysrepo")
	}
	installStartupDaemonUnit(t, configPath)
	t.Cleanup(func() {
		requireSystemdOutput(t, "systemctl", "stop", "mwan-daemon", "mwan-link-setup.service")
		for _, path := range []string{
			"/etc/systemd/system/mwan-link-setup.service",
			"/etc/systemd/system/mwan-daemon.service",
			"/etc/systemd/system/mwan-daemon.service.d",
			"/usr/local/bin/mwan-daemon",
		} {
			if err := os.RemoveAll(path); err != nil {
				t.Error(err)
			}
		}
		requireSystemdOutput(t, "systemctl", "daemon-reload")
	})
	defer func() {
		if t.Failed() {
			testenv.SetRuntimeNamespace(t, gateway)
			t.Log(requireSystemdOutput(t, "journalctl", "-u", "mwan-daemon", "--no-pager"))
			for _, arguments := range [][]string{
				{"-6", "route", "show", "table", "all"},
				{"-6", "rule", "show"},
				{"-6", "neigh", "show"},
			} {
				output, err := systemdFixtureOutput("ip", arguments...)
				t.Logf("service ip %v: %s (%v)", arguments, output, err)
			}
			output, err := systemdFixtureOutput("nft", "list", "ruleset")
			t.Logf("service ruleset: %s (%v)", output, err)
			forwarding, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
			t.Logf("service IPv6 forwarding: %s (%v)", forwarding, err)
		}
	}()
	startOrderedDaemon(t, "start")
	t.Log(
		requireSystemdOutput(
			t,
			"systemctl",
			"show",
			"mwan-daemon",
			"--property=AmbientCapabilities",
			"--property=CapabilityBoundingSet",
		),
	)
	waitNPTServiceAddress(t, "enservice0", "2001:db8:53::1/128", true)
	testenv.AssertRuntimeNPTEdges(
		t,
		filepath.Join(root, "addresses.json"),
		"2001:db8:30::1/128",
		"2001:db8:53::1/128",
	)
	testenv.WaitRuntimeAttachedEdge(t, "enmwanbr0", "2001:db8:30::1")
	testenv.WaitRuntimeAttachedEdge(t, "enservice0", "2001:db8:53::1")
	waitNPTServiceForwarding(t, 500, nil, "")
	assertNPTServiceReply(t, gateway, provider.Namespace, downstream)
	checkRenderedNPTStaticContinuity(t, gateway, provider.Namespace, downstream, networkDir, root)
	previousPrograms := nptServicePrograms(t)
	// The kernel retains the attached BPF programs after SIGKILL.
	requireSystemdOutput(
		t,
		"systemctl",
		"kill",
		"--kill-whom=main",
		"--signal=SIGKILL",
		"mwan-daemon",
	)
	requireSystemdOutput(t, "systemctl", "stop", "mwan-daemon")
	testenv.WaitRuntimeAttachedEdge(t, "enmwanbr0", "2001:db8:30::1")
	writeNPTServiceProvider(t, networkDir, true)
	startOrderedDaemon(t, "start")
	waitNPTServiceAddress(t, "enwebpass0", "2001:db8:30::1/128", false)
	waitNPTServiceAddress(t, "enservice0", "2001:db8:53::1/128", true)
	testenv.WaitRuntimeAttachedEdge(t, "enservice0", "2001:db8:53::1")
	waitNPTServiceForwarding(t, 501, previousPrograms, filepath.Join(root, "addresses.json"))
	testenv.AssertRuntimeNPTEdges(t, filepath.Join(root, "addresses.json"), "2001:db8:53::1/128")
	testenv.AssertMappedRuntimeRuleAbsent(t, "ip6", testenv.RuntimeNPTTable, "2001:db8:30::1")
	assertNPTServiceReply(t, gateway, provider.Namespace, downstream)
}

func nptServicePrograms(t *testing.T) map[string][2]int {
	t.Helper()
	programs := make(map[string][2]int)
	for _, name := range []string{"enmwanbr0", "enservice0"} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		var ids [2]int
		for index, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
			filters, err := netlink.FilterList(link, parent)
			if err != nil {
				t.Fatal(err)
			}
			for _, filter := range filters {
				attached, ok := filter.(*netlink.BpfFilter)
				if ok && attached.Handle == 0x4e50 && attached.Priority == 45010 &&
					(attached.Name == "mwan-npt-ingress" || attached.Name == "mwan-npt-egress") &&
					testenv.RuntimeProgramReferencesEdge(
						t,
						attached.Id,
						uint32(link.Attrs().Index),
						netip.MustParseAddr("2001:db8:53::1").As16(),
					) {
					ids[index] = attached.Id
				}
			}
		}
		programs[name] = ids
	}
	return programs
}

func nptServiceReceiptReady(t *testing.T, path string) bool {
	t.Helper()
	data, err := os.ReadFile(path)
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
	edges := 0
	for _, record := range journal.Objects {
		if record.Scope != "npt-edge" {
			continue
		}
		if record.Prefix != "2001:db8:53::1/128" {
			return false
		}
		edges++
	}
	return edges == 1
}

func waitNPTServiceForwarding(
	t *testing.T,
	metric int,
	previous map[string][2]int,
	receiptPath string,
) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		programs := nptServicePrograms(t)
		attachmentsReady := true
		for name, ids := range programs {
			for index, id := range ids {
				if id == 0 || previous != nil && id == previous[name][index] {
					attachmentsReady = false
				}
			}
		}
		output, err := systemdFixtureOutput("nft", "list", "chain", "inet", "mwan_steer", "forward")
		// Startup accepts established forwarded traffic until firewall reconciliation.
		filter, filterErr := systemdFixtureOutput(
			"nft",
			"list",
			"chain",
			"inet",
			"filter",
			"forward",
		)
		filterReady := filterErr == nil &&
			testenv.MappedRuntimeHasLine(
				string(filter),
				[]string{`iifname "enservice0" oifname "enmwanbr0" meta nfproto ipv6 accept`},
			)
		if attachmentsReady && filterReady && err == nil &&
			testenv.MappedRuntimeHasLine(
				string(output),
				[]string{
					`iifname "enmwanbr0" oifname "enservice0" meta nfproto ipv6`,
					`meta mark != 0x00000005 drop`,
				},
			) {
			link, err := netlink.LinkByName("enservice0")
			if err != nil {
				t.Fatal(err)
			}
			routes, err := netlink.RouteListFiltered(
				unix.AF_INET6,
				&netlink.Route{LinkIndex: link.Attrs().Index, Table: unix.RT_TABLE_UNSPEC},
				netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE,
			)
			if err != nil {
				t.Fatal(err)
			}
			mainReady, policyReady := false, false
			for _, route := range routes {
				if route.Dst != nil && route.Dst.String() != "::/0" ||
					!route.Gw.Equal(net.ParseIP("fd53::2")) {
					continue
				}
				mainReady = mainReady ||
					route.Table == unix.RT_TABLE_MAIN && route.Priority == metric
				// Linux reports metric 1024 for an IPv6 route with metric zero.
				policyReady = policyReady || route.Table == 530 && route.Priority == 1024
			}
			rules, err := netlink.RuleList(unix.AF_INET6)
			if err != nil {
				t.Fatal(err)
			}
			markReady, sourceReady := false, false
			for _, rule := range rules {
				markReady = markReady || rule.Priority == 530 && rule.Table == 530 && rule.Mark == 5
				sourceReady = sourceReady ||
					rule.Priority == 60 && rule.Table == 530 && rule.Src != nil &&
						rule.Src.String() == "2001:db8:53::/60"
			}
			if mainReady && policyReady && markReady && sourceReady &&
				(receiptPath == "" || nptServiceReceiptReady(t, receiptPath)) {
				t.Logf(
					"service forwarding verified: metric=%d previous programs=%v current programs=%v",
					metric,
					previous,
					programs,
				)
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("service provider forwarding did not become ready")
}

func checkRenderedNPTStaticContinuity(
	t *testing.T,
	gateway netns.NsHandle,
	upstream netns.NsHandle,
	downstream netns.NsHandle,
	directory string,
	root string,
) {
	t.Helper()
	link, err := netlink.LinkByName("enservice0")
	if err != nil {
		t.Fatal(err)
	}
	vlan, ok := link.(*netlink.Vlan)
	parent, parentErr := netlink.LinkByIndex(link.Attrs().ParentIndex)
	if !ok || vlan.VlanId != 53 || parentErr != nil || parent.Attrs().Name != "service-parent" {
		t.Fatalf("networkd provider is not VLAN 53 on service-parent: %+v, %v", link, parentErr)
	}
	before := runtimeScopedNPTReceipt(
		t,
		filepath.Join(root, "addresses.json"),
		"2001:db8:53::1/128",
	)
	updates := make(chan netlink.AddrUpdate, 128)
	done := make(chan struct{})
	var mutex sync.Mutex
	var observationErrors []error
	if err := netlink.AddrSubscribeWithOptions(
		updates,
		done,
		netlink.AddrSubscribeOptions{
			Namespace: &gateway,
			ErrorCallback: func(err error) {
				select {
				case <-done:
					return
				default:
				}
				mutex.Lock()
				observationErrors = append(observationErrors, err)
				mutex.Unlock()
			},
		},
	); err != nil {
		t.Fatal(err)
	}
	collected := make(chan []netlink.AddrUpdate, 1)
	go func() {
		var events []netlink.AddrUpdate
		for event := range updates {
			events = append(events, event)
		}
		collected <- events
	}()
	defer func() {
		close(done)
		events := <-collected
		mutex.Lock()
		defer mutex.Unlock()
		if len(observationErrors) != 0 {
			t.Errorf("continuous address observer failed: %v", observationErrors)
		}
		for _, event := range events {
			if event.LinkIndex == link.Attrs().Index &&
				event.LinkAddress.String() == "2001:db8:53::1/128" {
				t.Errorf("networkd reconfiguration changed the configured NPT edge: %+v", event)
			}
		}
	}()
	path := filepath.Join(directory, "network.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(
		string(data),
		`"goodkind-mwan-steering:route-metric":500`,
		`"goodkind-mwan-steering:route-metric":501`,
		1,
	)
	if updated == string(data) {
		t.Fatal("configured provider route metric was absent")
	}
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	previousPrograms := nptServicePrograms(t)
	startOrderedDaemon(t, "restart")
	waitNPTServiceAddress(t, "enservice0", "2001:db8:53::1/128", true)
	testenv.WaitRuntimeAttachedEdge(t, "enservice0", "2001:db8:53::1")
	waitNPTServiceForwarding(t, 501, previousPrograms, "")
	assertNPTServiceReply(t, gateway, upstream, downstream)
	after := runtimeScopedNPTReceipt(t, filepath.Join(root, "addresses.json"), "2001:db8:53::1/128")
	if !reflect.DeepEqual(before, after) {
		t.Fatalf(
			"networkd reconfiguration changed the scoped receipt: before=%s after=%s",
			before,
			after,
		)
	}
}

func runtimeScopedNPTReceipt(t *testing.T, path, prefix string) json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var journal struct {
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(data, &journal); err != nil {
		t.Fatal(err)
	}
	for _, object := range journal.Objects {
		var record struct {
			Scope  string `json:"scope"`
			Prefix string `json:"prefix"`
		}
		if err := json.Unmarshal(object, &record); err != nil {
			t.Fatal(err)
		}
		if record.Scope == "npt-edge" && record.Prefix == prefix {
			return object
		}
	}
	t.Fatalf("scoped NPT receipt %s was absent: %s", prefix, data)
	return nil
}

func writeNPTServiceProvider(t *testing.T, directory string, withdraw bool) {
	t.Helper()
	path := filepath.Join(directory, "network.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	var interfaces map[string]json.RawMessage
	if err := json.Unmarshal(document["ietf-interfaces:interfaces"], &interfaces); err != nil {
		t.Fatal(err)
	}
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(interfaces["interface"], &entries); err != nil {
		t.Fatal(err)
	}
	if withdraw {
		for _, entry := range entries {
			if string(entry["name"]) == `"enwebpass0"` {
				entry["ietf-ip:ipv6"] = json.RawMessage(
					`{"goodkind-mwan-steering:dhcp":true,"goodkind-mwan-steering:delegation":{"hint":"::/56","without-ra":"solicit","use-delegated-prefix":true}}`,
				)
			}
		}
	} else {
		var provider map[string]json.RawMessage
		if err := json.Unmarshal(
			[]byte(
				`{"name":"enservice0","type":"iana-if-type:l2vlan","enabled":true,"goodkind-mwan-steering:connection-id":"service-provider","goodkind-mwan-steering:owner":"networkd","goodkind-mwan-steering:link-files":"rendered","goodkind-mwan-steering:link":{"vlan":{"parent":"service-parent","id":53}},"ietf-ip:ipv6":{"address":[{"ip":"fd53::1","prefix-length":64}],"goodkind-mwan-steering:dhcp":false,"goodkind-mwan-steering:accept-ra":false,"goodkind-mwan-steering:gateway":"fd53::2","goodkind-mwan-steering:route-metric":500,"goodkind-mwan-steering:translation":{"mode":"ietf-nat:nptv6","nptv6":{"internal-prefix":"2001:db8:b01::/60","external-source":"configured","external-prefix":"2001:db8:53::/60",`+testenv.RuntimeIPv6LocalMapping+`}}},"goodkind-mwan-steering:wan":{"name":"service","table-id":530,"fw-mark":5,"fw-mark-prio":530,"from-prio":60,"health":{"enabled":false}},"goodkind-mwan-steering:steering":{"tier":1,"weight":1}}`,
			),
			&provider,
		); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, provider)
		parentLink, err := netlink.LinkByName("service-parent")
		if err != nil {
			t.Fatal(err)
		}
		var parent map[string]json.RawMessage
		parentJSON := fmt.Sprintf(
			`{"name":"service-parent","type":"iana-if-type:ethernetCsmacd","goodkind-mwan-steering:owner":"networkd","goodkind-mwan-steering:link-files":"rendered","goodkind-mwan-steering:link":{"match":{"hardware-address":%q}}}`,
			parentLink.Attrs().HardwareAddr.String(),
		)
		if err := json.Unmarshal([]byte(parentJSON), &parent); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, parent)
	}
	interfaces["interface"], err = json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	document["ietf-interfaces:interfaces"], err = json.Marshal(interfaces)
	if err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitNPTServiceAddress(t *testing.T, name, prefix string, present bool) {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		addresses, err := netlink.AddrList(link, unix.AF_INET6)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, address := range addresses {
			found = found || address.IPNet.String() == prefix
		}
		if found == present {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("service address %s on %s: expected presence %t", prefix, name, present)
}

func assertNPTServiceReply(t *testing.T, gateway, upstream, downstream netns.NsHandle) {
	t.Helper()
	defer testenv.SetRuntimeNamespace(t, gateway)
	testenv.SetRuntimeNamespace(t, downstream)
	listener, err := net.ListenPacket("udp6", "[2001:db8:b01:fe::2]:53206")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	testenv.SetRuntimeNamespace(t, upstream)
	connection, err := net.DialTimeout("udp6", "[2001:db8:53::1]:53206", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write([]byte("service-request")); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, downstream)
	if err := listener.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 32)
	count, sender, err := listener.ReadFrom(buffer)
	if err != nil || string(buffer[:count]) != "service-request" {
		t.Fatalf("service provider request: count=%d data=%q error=%v", count, buffer[:count], err)
	}
	if _, err := listener.WriteTo([]byte("service-reply"), sender); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, upstream)
	count, err = connection.Read(buffer)
	testenv.SetRuntimeNamespace(t, gateway)
	if err != nil || string(buffer[:count]) != "service-reply" {
		t.Fatalf("service provider reply: count=%d data=%q error=%v", count, buffer[:count], err)
	}
}
