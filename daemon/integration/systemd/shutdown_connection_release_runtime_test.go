//go:build systemd

package systemd_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
)

func TestConnectionReleaseDaemonRuntime(t *testing.T) {
	requireSystemd(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	defer func() {
		testenv.SetRuntimeNamespace(t, gateway)
		for _, name := range []string{"enmgmt0", "enmwanbr0", "ownphys0", "service-parent"} {
			link, err := netlink.LinkByName(name)
			if err != nil {
				continue
			}
			if err := netlink.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) {
				t.Errorf("delete fixture link %s index %d: %v", name, link.Attrs().Index, err)
			}
		}
	}()
	if err := os.MkdirAll("/var/lib/mwan", 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp("/var/lib/mwan", "connection-release-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	networkDir, unitDir := filepath.Join(root, "network"), filepath.Join(root, "units")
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
				t.Error(err)
			}
		})
	}
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"release-mgmt",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	lan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"release-lan",
		[]string{"192.0.2.1/29", "2001:db8:b01:fe::3/64"},
		[]string{"192.0.2.2/29", "192.0.2.3/29", "192.0.2.4/29", "2001:db8:b01:fe::2/64"},
		"",
	)
	defer lan.Namespace.Close()
	owned := testenv.NewRuntimePeer(
		t,
		gateway,
		"ownphys0",
		"release-owned",
		nil,
		nil,
		testenv.OwnedRuntimeParentMAC,
	)
	defer owned.Namespace.Close()
	testenv.SetRuntimeNamespace(t, owned.Namespace)
	addReleasePeerVLAN(t, "release-owned", "peer397", 397, []string{"10.39.7.2/24", "fd39:7::2/64"})
	testenv.SetRuntimeNamespace(t, gateway)
	provider := testenv.NewRuntimePeer(t, gateway, "service-parent", "service-peer", nil, nil, "")
	defer provider.Namespace.Close()
	addReleasePeerVLAN(t, "service-parent", "enservice0", 53, []string{"fd53::1/64"})
	testenv.AddRuntimeDefault(t, "enservice0", "fd53::2")
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	addReleasePeerVLAN(
		t,
		"service-peer",
		"wan-vlan",
		53,
		[]string{"fd53::2/64"},
	)
	testenv.AddMappedRuntimeRoute(t, "2001:db8:53::/60", "fd53::1", "wan-vlan")
	testenv.SetRuntimeNamespace(t, lan.Namespace)
	testenv.AddMappedRuntimeRoute(t, "fd53::/64", "2001:db8:b01:fe::3", "release-lan")
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.AddMappedRuntimeRoute(t, "2001:db8:b01::/60", "", "enmwanbr0")
	forwarding, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		"/proc/sys/net/ipv6/conf/all/forwarding",
		[]byte("1\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	defer func() {
		testenv.SetRuntimeNamespace(t, gateway)
		if err := os.WriteFile(
			"/proc/sys/net/ipv6/conf/all/forwarding",
			forwarding,
			0o600,
		); err != nil {
			t.Error(err)
		}
	}()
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
	writeExternalNPTServiceProvider(t, networkDir)
	configPath := filepath.Join(root, "config.toml")
	configuration := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"100ms\"\n[daemon.modules.links]\nstate_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n",
		filepath.Join(root, "links.json"),
		filepath.Join(root, "addresses.json"),
		filepath.Join(root, "kernel.json"),
	)
	if err := os.WriteFile(configPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := testenv.ProtocolTestBinary(t)
	daemon := testenv.StartRuntimeDaemon(t, binary, configPath, root, "release-owned")
	defer testenv.KillOwnedRuntimeDaemon(t, daemon)
	defer func() {
		if t.Failed() {
			t.Log(testenv.RuntimeDaemonLog(t, daemon))
			testenv.SetRuntimeNamespace(t, gateway)
			for _, arguments := range [][]string{
				{"-4", "route", "show", "table", "all"},
				{"-4", "rule", "show"},
				{"-6", "route", "show", "table", "all"},
				{"-6", "rule", "show"},
			} {
				output, err := systemdFixtureOutput("ip", arguments...)
				t.Logf("release ip %v: %s (%v)", arguments, output, err)
			}
			output, err := systemdFixtureOutput("nft", "list", "ruleset")
			t.Logf("release ruleset: %s (%v)", output, err)
		}
	}()
	testenv.WaitStaticRuntimeAddress(t, daemon, "owned397", "10.39.7.1/24", true)
	testenv.WaitConfiguredRuntimeRoute(t, daemon, "10.39.9.0/24")
	testenv.WaitMappedRuntimeRule(
		t,
		daemon,
		"ip6",
		testenv.RuntimeNPTTable,
		"2001:db8:53::1",
		10*time.Second,
	)
	testenv.WaitRuntimeAttachedEdge(t, "enservice0", "2001:db8:53::1")
	waitReleaseNPTForwarding(t)
	assertReleaseNPTReply(t, gateway, provider.Namespace, lan.Namespace)
	receipt := releaseScopedNPTReceipt(
		t,
		filepath.Join(root, "addresses.json"),
		"2001:db8:53::1/128",
	)
	testenv.SetReleaseOwner(t, networkDir, "owned397", "external")
	assertReleaseCommand(t, binary, configPath, "owned397", "mwan", false)
	testenv.KillOwnedRuntimeDaemon(t, daemon)
	restarted := testenv.StartRuntimeDaemon(t, binary, configPath, root, "release-external")
	defer testenv.KillOwnedRuntimeDaemon(t, restarted)
	waitReleaseCommand(t, binary, configPath, "owned397", "mwan", restarted)
	testenv.WaitMappedRuntimeRule(
		t,
		restarted,
		"ip6",
		testenv.RuntimeNPTTable,
		"2001:db8:53::1",
		10*time.Second,
	)
	testenv.WaitRuntimeAttachedEdge(t, "enservice0", "2001:db8:53::1")
	waitReleaseNPTForwarding(t)
	assertReleaseNPTReply(t, gateway, provider.Namespace, lan.Namespace)
	after := releaseScopedNPTReceipt(t, filepath.Join(root, "addresses.json"), "2001:db8:53::1/128")
	if !reflect.DeepEqual(receipt, after) {
		t.Fatalf("ordinary release changed NPT receipt: before=%s after=%s", receipt, after)
	}
	testenv.KillOwnedRuntimeDaemon(t, restarted)
	linksPath := filepath.Join(root, "links.json")
	links, err := os.ReadFile(linksPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(linksPath); err != nil {
		t.Fatal(err)
	}
	outputText := assertReleaseCommand(t, binary, configPath, "owned397", "mwan", true)
	if !strings.Contains(outputText, `"links_present":false`) {
		t.Fatalf("missing journal presence was not reported: %s", outputText)
	}
	if err := os.WriteFile(linksPath, []byte("{invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertReleaseCommand(t, binary, configPath, "owned397", "mwan", false)
	if err := os.WriteFile(linksPath, links, 0o600); err != nil {
		t.Fatal(err)
	}
	addressesPath := filepath.Join(root, "addresses.json")
	addresses, err := os.ReadFile(addressesPath)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	previousBoot := strings.ReplaceAll(
		string(addresses),
		strings.TrimSpace(string(boot)),
		"00000000-0000-0000-0000-000000000000",
	)
	if previousBoot == string(addresses) {
		t.Fatal("production address journal has no current boot ID")
	}
	if err := os.WriteFile(addressesPath, []byte(previousBoot), 0o600); err != nil {
		t.Fatal(err)
	}
	outputText = assertReleaseCommand(t, binary, configPath, "service-provider", "mwan", false)
	if !strings.Contains(outputText, `"previous_boot":true`) {
		t.Fatalf("previous-boot receipt was not reported: %s", outputText)
	}
	unchanged, err := os.ReadFile(addressesPath)
	if err != nil || string(unchanged) != previousBoot {
		t.Fatalf("read-only verifier changed the previous-boot journal: %v", err)
	}
	if err := os.WriteFile(addressesPath, addresses, 0o600); err != nil {
		t.Fatal(err)
	}
	assertReleaseCommand(t, binary, configPath, "service-provider", "mwan", true)
}

func writeExternalNPTServiceProvider(t *testing.T, directory string) {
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
	var provider map[string]json.RawMessage
	if err := json.Unmarshal(
		[]byte(
			`{"name":"enservice0","type":"iana-if-type:l2vlan","enabled":true,"goodkind-mwan-steering:connection-id":"service-provider","goodkind-mwan-steering:owner":"external","ietf-ip:ipv6":{"goodkind-mwan-steering:translation":{"mode":"ietf-nat:nptv6","nptv6":{"internal-prefix":"2001:db8:b01::/60","external-source":"configured","external-prefix":"2001:db8:53::/60",`+testenv.RuntimeIPv6LocalMapping+`}}},"goodkind-mwan-steering:wan":{"name":"service","table-id":530,"fw-mark":5,"fw-mark-prio":530,"from-prio":60,"health":{"enabled":false}},"goodkind-mwan-steering:steering":{"tier":0,"weight":1}}`,
		),
		&provider,
	); err != nil {
		t.Fatal(err)
	}
	entries = append(entries, provider)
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

func releaseScopedNPTReceipt(t *testing.T, path, prefix string) json.RawMessage {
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

func waitReleaseNPTForwarding(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		filter, filterErr := systemdFixtureOutput(
			"nft",
			"list",
			"chain",
			"inet",
			"mwan_filter",
			"forward",
		)
		routes, routeErr := systemdFixtureOutput("ip", "-6", "route", "show", "table", "530")
		if filterErr == nil && routeErr == nil &&
			testenv.MappedRuntimeHasLine(
				string(filter),
				[]string{`iifname "enservice0" oifname "enmwanbr0" meta nfproto ipv6 accept`},
			) &&
			strings.Contains(string(routes), "default via fd53::2 dev enservice0") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for mwan_filter forward and table 530 default route")
}

func assertReleaseNPTReply(t *testing.T, gateway, upstream, downstream netns.NsHandle) {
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
	if err != nil || string(buffer[:count]) != "service-reply" {
		t.Fatalf("service provider reply: count=%d data=%q error=%v", count, buffer[:count], err)
	}
}

func addReleasePeerVLAN(t *testing.T, parentName, name string, id int, addresses []string) {
	t.Helper()
	parent, err := netlink.LinkByName(parentName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: name, ParentIndex: parent.Attrs().Index},
		VlanId:    id,
	}); err != nil {
		t.Fatal(err)
	}
	testenv.ConfigureRuntimeLink(t, name, addresses)
}

func assertReleaseCommand(
	t *testing.T,
	binary string,
	configPath string,
	id string,
	previous string,
	success bool,
) string {
	t.Helper()
	output, err := systemdFixtureOutput(
		binary,
		"check-release",
		id,
		previous,
		"--config",
		configPath,
	)
	t.Logf("release %s previous=%s output=%s error=%v", id, previous, output, err)
	if (err == nil) != success {
		t.Fatalf("release %s expected success=%v: %s (%v)", id, success, output, err)
	}
	return string(output)
}

func waitReleaseCommand(
	t *testing.T,
	binary string,
	configPath string,
	id string,
	previous string,
	daemon *testenv.RuntimeDaemon,
) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var output []byte
	var err error
	for time.Now().Before(deadline) {
		output, err = systemdFixtureOutput(
			binary,
			"check-release",
			id,
			previous,
			"--config",
			configPath,
		)
		if err == nil {
			t.Logf("release %s previous=%s: %s", id, previous, output)
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"release %s previous=%s did not complete: %s (%v); daemon=%s",
		id,
		previous,
		output,
		err,
		testenv.RuntimeDaemonLog(t, daemon),
	)
}
