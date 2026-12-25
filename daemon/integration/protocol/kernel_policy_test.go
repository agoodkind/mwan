//go:build protocol

package protocol_test

import (
	"encoding/json"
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

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	kernelPolicyChildEnv  = "MWAN_KERNEL_POLICY_TEST_CHILD"
	kernelPolicyBinaryEnv = "MWAN_KERNEL_POLICY_TEST_BINARY"
)

func TestKernelPolicyDaemonRuntime(t *testing.T) {
	if os.Getenv(kernelPolicyChildEnv) == "1" {
		runKernelPolicyDaemonRuntime(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^TestKernelPolicyDaemonRuntime$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), kernelPolicyChildEnv+"=1", kernelPolicyBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated kernel policy daemon: %v: %s", err, output)
	}
}

func runKernelPolicyDaemonRuntime(t *testing.T) {
	testenv.MountPrivateRuntimeDirectories(t)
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
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	testenv.BindStartupDirectory(t, schemaDir, "/usr/local/share/wanconfig/yang")
	networkdDir := filepath.Join(root, "networkd")
	if err := os.MkdirAll(networkdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	configPath := filepath.Join(root, "config.toml")
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[daemon.modules.links]\nstate_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = false\n",
		filepath.Join(root, "links.json"),
		filepath.Join(root, "addresses.json"),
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
	lan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"lan-host",
		[]string{"192.0.2.1/29"},
		[]string{"192.0.2.2/29"},
		"",
	)
	defer lan.Namespace.Close()
	source := testenv.NewRuntimePeer(
		t,
		gateway,
		"ownphys0",
		"owned-peer",
		nil,
		nil,
		testenv.OwnedRuntimeParentMAC,
	)
	defer source.Namespace.Close()
	testenv.SetRuntimeNamespace(t, source.Namespace)
	parent, err := netlink.LinkByName("owned-peer")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: "peer521", ParentIndex: parent.Attrs().Index},
		VlanId:    521,
	}); err != nil {
		t.Fatal(err)
	}
	testenv.ConfigureRuntimeLink(t, "peer521", []string{"10.52.1.2/24"})
	testenv.AddRuntimeRoute(t, gateway, source.Namespace, "192.0.2.0/29", "10.52.1.1")
	testenv.AddRuntimeRoute(t, gateway, lan.Namespace, "10.52.1.0/24", "192.0.2.1")
	testenv.SetRuntimeNamespace(t, gateway)
	binary := os.Getenv(kernelPolicyBinaryEnv)
	writeKernelPolicyNetwork(t, networkDir, nil, false)
	assertKernelPolicyStartupValidation(t, binary, networkDir, networkdDir, root, config)
	baseline := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-baseline")
	defer testenv.KillOwnedRuntimeDaemon(t, baseline)
	testenv.WaitStaticRuntimeAddress(t, baseline, "enwan0", "10.52.1.1/24", true)
	testenv.KillOwnedRuntimeDaemon(t, baseline)
	baselineState := describeKernelPolicyState(root)
	setKernelPolicyValue(t, "ipv4", "enwan0", "forwarding", "0")
	setKernelPolicyValue(t, "ipv4", "enmgmt0", "forwarding", "1")
	metric := readKernelPolicyValue(t, "ipv6", "enwan0", "ra_defrtr_metric")
	originalIPv6 := make(map[string]string)
	for _, leaf := range []string{"forwarding", "autoconf", "accept_ra_defrtr", "accept_ra"} {
		originalIPv6[leaf] = readKernelPolicyValue(t, "ipv6", "enwan0", leaf)
	}
	writeKernelPolicyNetwork(t, networkDir, new(false), true)
	first := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-disabled")
	defer testenv.KillOwnedRuntimeDaemon(t, first)
	waitKernelPolicyStartup(t, baseline, first, baselineState, root, networkDir, schemaDir)
	testenv.WaitStaticRuntimeAddress(t, first, "enwan0", "10.52.1.1/24", true)
	waitKernelPolicyFirewall(t, first)
	assertKernelPolicyPacket(t, first, gateway, source.Namespace, lan.Namespace, false)
	testenv.KillOwnedRuntimeDaemon(t, first)
	writeKernelPolicyNetwork(t, networkDir, new(true), true)
	second := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-enabled")
	defer testenv.KillOwnedRuntimeDaemon(t, second)
	waitKernelPolicyValue(t, second, "ipv4", "enwan0", "forwarding", "1")
	testenv.WaitStaticRuntimeAddress(t, second, "enwan0", "10.52.1.1/24", true)
	waitKernelPolicyFirewall(t, second)
	assertKernelPolicyPacket(t, second, gateway, source.Namespace, lan.Namespace, true)
	testenv.KillOwnedRuntimeDaemon(t, second)
	if got := readKernelPolicyValue(t, "ipv4", "enwan0", "forwarding"); got != "1" {
		t.Fatalf("daemon shutdown changed forwarding to %s", got)
	}
	third := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-restart")
	defer testenv.KillOwnedRuntimeDaemon(t, third)
	waitKernelPolicyValue(t, third, "ipv4", "enwan0", "forwarding", "1")
	testenv.WaitStaticRuntimeAddress(t, third, "enwan0", "10.52.1.1/24", true)
	waitKernelPolicyFirewall(t, third)
	assertKernelPolicyPacket(t, third, gateway, source.Namespace, lan.Namespace, true)
	testenv.KillOwnedRuntimeDaemon(t, third)
	writeKernelPolicyNetwork(t, networkDir, new(false), true)
	disabled := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-explicit-false")
	defer testenv.KillOwnedRuntimeDaemon(t, disabled)
	waitKernelPolicyValue(t, disabled, "ipv4", "enwan0", "forwarding", "0")
	testenv.WaitStaticRuntimeAddress(t, disabled, "enwan0", "10.52.1.1/24", true)
	waitKernelPolicyFirewall(t, disabled)
	assertKernelPolicyPacket(t, disabled, gateway, source.Namespace, lan.Namespace, false)
	testenv.KillOwnedRuntimeDaemon(t, disabled)
	writeKernelPolicyNetwork(t, networkDir, new(true), true)
	reenabled := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-reenabled")
	defer testenv.KillOwnedRuntimeDaemon(t, reenabled)
	waitKernelPolicyValue(t, reenabled, "ipv4", "enwan0", "forwarding", "1")
	testenv.WaitStaticRuntimeAddress(t, reenabled, "enwan0", "10.52.1.1/24", true)
	waitKernelPolicyFirewall(t, reenabled)
	assertKernelPolicyPacket(t, reenabled, gateway, source.Namespace, lan.Namespace, true)
	testenv.KillOwnedRuntimeDaemon(t, reenabled)
	setKernelPolicyValue(t, "ipv6", "enwan0", "ra_defrtr_metric", "888")
	writeKernelPolicyNetwork(t, networkDir, nil, false)
	fourth := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-removed")
	defer testenv.KillOwnedRuntimeDaemon(t, fourth)
	waitKernelPolicyValue(t, fourth, "ipv4", "enwan0", "forwarding", "0")
	testenv.WaitStaticRuntimeAddress(t, fourth, "enwan0", "10.52.1.1/24", true)
	testenv.WaitStaticRuntimeLog(t, fourth, "changed outside MWAN")
	waitKernelPolicyFirewall(t, fourth)
	assertKernelPolicyPacket(t, fourth, gateway, source.Namespace, lan.Namespace, false)
	for leaf, value := range originalIPv6 {
		waitKernelPolicyValue(t, fourth, "ipv6", "enwan0", leaf, value)
	}
	if got := readKernelPolicyValue(t, "ipv6", "enwan0", "ra_defrtr_metric"); got != "888" {
		t.Fatalf("removal overwrote external metric: got %s, original %s", got, metric)
	}
	if got := readKernelPolicyValue(t, "ipv4", "enmgmt0", "forwarding"); got != "1" {
		t.Fatalf("unrelated management forwarding changed to %s", got)
	}
	testenv.KillOwnedRuntimeDaemon(t, fourth)
	assertKernelPolicyCleanupOnly(t, binary, networkDir, configPath, root)
}

func assertKernelPolicyCleanupOnly(t *testing.T, binary, networkDir, configPath, root string) {
	t.Helper()
	journalPath := filepath.Join(root, "kernel-policy.json")
	if kernelPolicyFieldCount(t, journalPath) == 0 {
		t.Fatal("cleanup control requires the journal retained after an external metric change")
	}
	link, err := netlink.LinkByName("enwan0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(link); err != nil {
		t.Fatal(err)
	}
	testenv.WriteOwnedRuntimeNetwork(t, networkDir, false, false)
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"200ms\"\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = false\n",
		filepath.Join(root, "addresses.json"),
		journalPath,
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	daemon := testenv.StartRuntimeDaemon(t, binary, configPath, root, "kernel-cleanup-only")
	defer testenv.KillOwnedRuntimeDaemon(t, daemon)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		if kernelPolicyFieldCount(t, journalPath) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"cleanup-only daemon retained kernel journal fields: %s",
		testenv.RuntimeLogTail(t, daemon, 40),
	)
}

func kernelPolicyFieldCount(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var journal struct {
		Fields []json.RawMessage `json:"fields"`
	}
	if err := json.Unmarshal(data, &journal); err != nil {
		t.Fatal(err)
	}
	return len(journal.Fields)
}

func assertKernelPolicyStartupValidation(
	t *testing.T,
	binary string,
	networkDir string,
	networkdDir string,
	root string,
	config string,
) {
	t.Helper()
	networkPath := filepath.Join(networkDir, "network.json")
	original, err := os.ReadFile(networkPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(original, &document); err != nil {
		t.Fatal(err)
	}
	var interfaces map[string]json.RawMessage
	if err := json.Unmarshal(document["ietf-interfaces:interfaces"], &interfaces); err != nil {
		t.Fatal(err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(interfaces["interface"], &entries); err != nil {
		t.Fatal(err)
	}
	entries = append(
		entries,
		json.RawMessage(
			`{"name":"legacy-policy","type":"iana-if-type:ethernetCsmacd","goodkind-mwan-steering:owner":"external","goodkind-mwan-steering:link":{"match":{"hardware-address":"02:00:5e:00:53:ab"}},"ietf-ip:ipv4":{"address":[{"ip":"203.0.113.9","prefix-length":24}]}}`,
		),
	)
	interfaces["interface"], err = json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	document["ietf-interfaces:interfaces"], err = json.Marshal(interfaces)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(networkPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(root, "malformed-kernel-policy.json")
	if err := os.WriteFile(malformed, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct{ path, reason string }{
		{path: "relative-policy.json", reason: "absolute journal path"},
		{path: malformed, reason: "decode ownership journal"},
	} {
		invalidPath := filepath.Join(root, "invalid-kernel-config.toml")
		invalid := strings.Replace(
			config,
			fmt.Sprintf("%q", filepath.Join(root, "kernel-policy.json")),
			fmt.Sprintf("%q", check.path),
			1,
		)
		if err := os.WriteFile(invalidPath, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		command := exec.Command(binary, "run", "--role", "wan")
		command.Env = append(os.Environ(), "MWAN_CONFIG="+invalidPath)
		output, err := command.CombinedOutput()
		if err == nil || !strings.Contains(string(output), check.reason) {
			t.Fatalf("invalid kernel journal %s: %v: %s", check.path, err, output)
		}
		files, err := os.ReadDir(networkdDir)
		if err != nil || len(files) != 0 {
			t.Fatalf("invalid kernel journal wrote networkd files: %v: %v", files, err)
		}
	}
	if err := os.WriteFile(networkPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeKernelPolicyNetwork(t *testing.T, directory string, forwarding *bool, ipv6 bool) {
	t.Helper()
	testenv.WriteOwnedRuntimeNetwork(t, directory, false, false)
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
	var retained []map[string]json.RawMessage
	for _, entry := range entries {
		if string(entry["name"]) == `"enwan0"` {
			entry["enabled"] = json.RawMessage("true")
			entry["goodkind-mwan-steering:owner"] = json.RawMessage(`"mwan"`)
			entry["goodkind-mwan-steering:connection-id"] = json.RawMessage(`"isp1"`)
			entry["goodkind-mwan-steering:link"] = json.RawMessage(
				`{"vlan":{"parent":"ownphys0","id":521}}`,
			)
			entry["ietf-ip:ipv4"] = json.RawMessage(
				`{"address":[{"ip":"10.52.1.1","prefix-length":24}],"goodkind-mwan-steering:gateway":"10.52.1.2","goodkind-mwan-steering:translation":{"mode":"native"}}`,
			)
			entry["ietf-ip:ipv6"] = json.RawMessage(
				`{"goodkind-mwan-steering:translation":{"mode":"native"}}`,
			)
			if forwarding != nil {
				entry["ietf-ip:ipv4"] = json.RawMessage(
					fmt.Sprintf(
						`{"forwarding":%t,"address":[{"ip":"10.52.1.1","prefix-length":24}],"goodkind-mwan-steering:gateway":"10.52.1.2","goodkind-mwan-steering:translation":{"mode":"native"}}`,
						*forwarding,
					),
				)
			}
			if ipv6 {
				entry["ietf-ip:ipv6"] = json.RawMessage(
					`{"forwarding":true,"goodkind-mwan-steering:accept-ra":true,"goodkind-mwan-steering:route-metric":777,"goodkind-mwan-steering:translation":{"mode":"native"}}`,
				)
			}
			retained = append(retained, entry)
		} else if string(entry["name"]) == `"enmwanbr0"` || string(
			entry["name"],
		) == `"enmgmt0"` || string(entry["name"]) == `"ownphys0"` {
			retained = append(retained, entry)
		}
	}
	interfaces["interface"], err = json.Marshal(retained)
	if err != nil {
		t.Fatal(err)
	}
	var group map[string]json.RawMessage
	if err := json.Unmarshal(
		interfaces["goodkind-mwan-steering:steering-group"],
		&group,
	); err != nil {
		t.Fatal(err)
	}
	interfaces["goodkind-mwan-steering:steering-group"], err = json.Marshal(group)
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

func readKernelPolicyValue(t *testing.T, family, name, leaf string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("/proc/sys/net", family, "conf", name, leaf))
	if err != nil {
		t.Fatal(err)
	}
	return string(data[:len(data)-1])
}

func setKernelPolicyValue(t *testing.T, family, name, leaf, value string) {
	t.Helper()
	if err := os.WriteFile(
		filepath.Join("/proc/sys/net", family, "conf", name, leaf),
		[]byte(value),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
}

func waitKernelPolicyValue(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	family string,
	name string,
	leaf string,
	value string,
) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var current string
	for time.Now().Before(deadline) {
		current = readKernelPolicyValue(t, family, name, leaf)
		if current == value {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"%s/%s/%s did not become %s, last value %s: %s",
		family,
		name,
		leaf,
		value,
		current,
		testenv.RuntimeLogTail(t, daemon, 20),
	)
}

func waitKernelPolicyFirewall(t *testing.T, daemon *testenv.RuntimeDaemon) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		output, err := exec.Command(
			"nft",
			"list",
			"chain",
			"inet",
			"mwan_filter",
			"forward",
		).CombinedOutput()
		if err == nil &&
			strings.Contains(
				string(output),
				`iifname "enwan0" oifname "enmwanbr0" meta nfproto ipv4 accept`,
			) {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("daemon forwarding rule was not installed: %s", testenv.RuntimeDaemonLog(t, daemon))
}

func assertKernelPolicyPacket(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	gateway netns.NsHandle,
	source netns.NsHandle,
	destination netns.NsHandle,
	expected bool,
) {
	t.Helper()
	defer func() {
		if t.Failed() {
			logKernelPolicyPacketFailure(t, daemon, gateway, source, destination)
		}
	}()
	testenv.SetRuntimeNamespace(t, destination)
	listener, err := net.ListenPacket("udp4", "192.0.2.2:52100")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, source)
	connection, err := net.Dial("udp4", "192.0.2.2:52100")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write([]byte("kernel-policy")); err != nil {
		t.Fatal(err)
	}
	connection.Close()
	testenv.SetRuntimeNamespace(t, gateway)
	var packet [64]byte
	count, _, readErr := listener.ReadFrom(packet[:])
	if expected && (readErr != nil || string(packet[:count]) != "kernel-policy") {
		rules, rulesErr := exec.Command("nft", "list", "ruleset").CombinedOutput()
		routes, routeErr := netlink.RouteList(nil, netlink.FAMILY_V4)
		policy, policyErr := netlink.RuleList(netlink.FAMILY_V4)
		t.Fatalf(
			"forwarded packet missing: %v; forwarding=%s; rules=%s (%v); routes=%+v (%v); policy=%+v (%v); rp_filter=%s",
			readErr,
			readKernelPolicyValue(t, "ipv4", "enwan0", "forwarding"),
			rules,
			rulesErr,
			routes,
			routeErr,
			policy,
			policyErr,
			readKernelPolicyValue(t, "ipv4", "enwan0", "rp_filter"),
		)
	}
	if !expected && readErr == nil {
		t.Fatal("packet forwarded while per-link forwarding was disabled")
	}
	if !expected {
		if timeout, ok := readErr.(net.Error); !ok || !timeout.Timeout() {
			t.Fatalf("disabled forwarding returned a non-timeout error: %v", readErr)
		}
	}
}

func logKernelPolicyPacketFailure(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	gateway netns.NsHandle,
	source netns.NsHandle,
	destination netns.NsHandle,
) {
	t.Helper()
	for _, endpoint := range []struct {
		name      string
		namespace netns.NsHandle
	}{
		{"gateway", gateway},
		{"source", source},
		{"destination", destination},
	} {
		testenv.SetRuntimeNamespace(t, endpoint.namespace)
		routes, routeErr := netlink.RouteListFiltered(
			netlink.FAMILY_V4,
			&netlink.Route{Table: unix.RT_TABLE_UNSPEC},
			netlink.RT_FILTER_TABLE,
		)
		rules, ruleErr := netlink.RuleList(netlink.FAMILY_V4)
		neighbors, neighborErr := netlink.NeighList(0, netlink.FAMILY_V4)
		state, marshalErr := json.Marshal(
			struct {
				Routes    []netlink.Route
				Rules     []netlink.Rule
				Neighbors []netlink.Neigh
			}{
				routes,
				rules,
				neighbors,
			},
		)
		t.Logf(
			"%s network state: %s; routes error=%v; rules error=%v; neighbors error=%v; encoding error=%v",
			endpoint.name,
			state,
			routeErr,
			ruleErr,
			neighborErr,
			marshalErr,
		)
	}
	testenv.SetRuntimeNamespace(t, gateway)
	routes, err := netlink.RouteGetWithOptions(
		net.ParseIP("192.0.2.2"),
		&netlink.RouteGetOptions{SrcAddr: net.ParseIP("10.52.1.2"), Iif: "enwan0", Mark: 1},
	)
	state, marshalErr := json.Marshal(routes)
	t.Logf(
		"marked packet route after failure: %s; lookup error=%v; encoding error=%v",
		state,
		err,
		marshalErr,
	)
	for _, iface := range []string{"all", "enwan0", "enmwanbr0"} {
		for _, leaf := range []string{"rp_filter", "forwarding"} {
			t.Logf("ipv4 %s %s=%s", iface, leaf, readKernelPolicyValue(t, "ipv4", iface, leaf))
		}
	}
	t.Logf("complete %s daemon log: %s", daemon.LogPath, testenv.RuntimeDaemonLog(t, daemon))
}

func waitKernelPolicyStartup(
	t *testing.T,
	baseline, configured *testenv.RuntimeDaemon,
	baselineState, root, networkDir, schemaDir string,
) {
	t.Helper()
	defer func() {
		if !t.Failed() {
			return
		}
		t.Logf("baseline state after forced shutdown:\n%s", baselineState)
		t.Logf("configured startup state:\n%s", describeKernelPolicyState(root))
		t.Logf("configured startup intent: %s", describeKernelPolicyIntent(networkDir, schemaDir))
		t.Log("configured daemon owned-link apply result is unavailable: this fixture disables WANCONFIG operational publication with publish = false")
		t.Logf("baseline daemon log:\n%s", testenv.RuntimeDaemonLog(t, baseline))
		t.Logf("configured daemon log:\n%s", testenv.RuntimeDaemonLog(t, configured))
	}()
	waitKernelPolicyValue(t, configured, "ipv6", "enwan0", "ra_defrtr_metric", "777")
}

func describeKernelPolicyState(root string) string {
	var state strings.Builder
	fmt.Fprintf(&state, "observed_at=%s\n", time.Now().UTC().Format(time.RFC3339Nano))
	link, err := netlink.LinkByName("enwan0")
	if err != nil {
		fmt.Fprintf(&state, "enwan0 lookup: %v\n", err)
	} else {
		attributes := link.Attrs()
		fmt.Fprintf(
			&state,
			"enwan0 index=%d parent=%d alias=%q flags=%s operstate=%s\n",
			attributes.Index, attributes.ParentIndex, attributes.Alias, attributes.Flags, attributes.OperState,
		)
	}
	for _, leaf := range []string{
		"ipv4/conf/enwan0/arp_ignore",
		"ipv4/conf/enwan0/forwarding",
		"ipv6/conf/enwan0/forwarding",
		"ipv6/conf/enwan0/autoconf",
		"ipv6/conf/enwan0/accept_ra",
		"ipv6/conf/enwan0/accept_ra_defrtr",
		"ipv6/conf/enwan0/ra_defrtr_metric",
	} {
		data, err := os.ReadFile(filepath.Join("/proc/sys/net", leaf))
		fmt.Fprintf(&state, "%s=%q err=%v\n", leaf, strings.TrimSpace(string(data)), err)
	}
	for _, journal := range []string{"links.json", "kernel-policy.json"} {
		data, err := os.ReadFile(filepath.Join(root, journal))
		fmt.Fprintf(&state, "%s err=%v\n%s\n", journal, err, data)
	}
	return state.String()
}

func describeKernelPolicyIntent(networkDir, schemaDir string) string {
	config, err := networkload.Load(filepath.Join(networkDir, "network.json"), schemaDir)
	if err != nil {
		return err.Error()
	}
	for _, connection := range config.Connections {
		if connection.ID.String() != "isp1" || connection.IPv6 == nil {
			continue
		}
		ipv6 := connection.IPv6
		metric := "absent"
		if ipv6.RouteMetric != nil {
			metric = fmt.Sprint(*ipv6.RouteMetric)
		}
		return fmt.Sprintf("isp1 owner=%s IPv6 route metric=%s gateway=%s", connection.Owner, metric, ipv6.Gateway)
	}
	return "parsed WANCONFIG lacks IPv6 intent for isp1"
}
