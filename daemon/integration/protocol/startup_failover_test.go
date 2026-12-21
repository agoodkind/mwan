//go:build protocol

package protocol_test

import (
	"bytes"
	"context"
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

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

const (
	startupPolicyChildEnv   = "MWAN_STARTUP_POLICY_TEST_CHILD"
	startupPolicyBinaryEnv  = "MWAN_STARTUP_POLICY_TEST_BINARY"
	startupPolicyWebpassMAC = "02:00:5e:00:53:01"
	// Set an upper bound for firewall and route setup even when a provider does not answer
	// probes.
	startupPolicyBound  = 15 * time.Second
	startupPolicyGiveUp = 60 * time.Second
)

func TestStartupPolicyIgnoresUnansweredProbes(t *testing.T) {
	if os.Getenv(startupPolicyChildEnv) == "1" {
		runStartupPolicyChild(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(
		os.Args[0],
		"-test.run=^TestStartupPolicyIgnoresUnansweredProbes$",
		"-test.v",
	)
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), startupPolicyChildEnv+"=1", startupPolicyBinaryEnv+"="+binary)
	output, err := child.CombinedOutput()
	t.Logf("isolated startup policy test output: %s", output)
	if err != nil {
		t.Fatalf("The isolated startup policy test failed: %v", err)
	}
}

func runStartupPolicyChild(t *testing.T) {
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
	fixture, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
	if err != nil {
		t.Fatal(err)
	}
	fixture = bytes.ReplaceAll(
		fixture,
		[]byte(`"goodkind-mwan-steering:link-files": "rendered"`),
		[]byte(`"goodkind-mwan-steering:link-files": "hand-authored"`),
	)
	fixture = replaceStartupFixture(
		t,
		fixture,
		`"goodkind-mwan-steering:link-files": "hand-authored",
        "goodkind-mwan-steering:link": {
          "match": { "driver": "igc" }
        },`,
		`"goodkind-mwan-steering:owner": "external",
        "goodkind-mwan-steering:link": {
          "match": { "hardware-address": "`+startupPolicyWebpassMAC+`" }
        },`,
	)
	fixture = replaceStartupFixture(
		t,
		fixture,
		`"goodkind-mwan-steering:dhcp": true,
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:napt44",
            "static-mapping"`,
		`"goodkind-mwan-steering:dhcp": false,
          "goodkind-mwan-steering:translation": {
            "mode": "ietf-nat:napt44",
            "static-mapping"`,
	)
	legacyWAN := `"name": "enatt0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:link-files": "hand-authored"`
	typedWAN := `"name": "enatt0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:owner": "external",
        "goodkind-mwan-steering:link": {
          "match": { "hardware-address": "` + testenv.RuntimeWANMAC + `" }
        }`
	fixture = replaceStartupFixture(t, fixture, legacyWAN, typedWAN)
	attHealth := `"forced-dscp": 8, "health": {"enabled": true, "ping-count": 1, "success-threshold": 1, "failure-threshold": 1, "recovery-threshold": 1, "check-interval": 30, "targets-v4": ["198.51.100.2"], "targets-v6": ["2001:db8:2::2"]}`
	fixture = replaceStartupFixture(t, fixture, `"forced-dscp": 8`, attHealth)
	fixture = replaceStartupFixture(
		t,
		fixture,
		`["192.0.2.10", "192.0.2.11"]`,
		`["10.98.0.2", "10.98.0.3"]`,
	)
	fixture = replaceStartupFixture(
		t,
		fixture,
		`["2001:db8:53::1", "2001:db8:53::2"]`,
		`["2001:db8:98::2", "2001:db8:98::3"]`,
	)
	if err := os.WriteFile(filepath.Join(networkDir, "network.json"), fixture, 0o600); err != nil {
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
	configPath := filepath.Join(root, "config.toml")
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[daemon.modules.links]\nstate_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = false\n",
		filepath.Join(stateDir, "owned-links.json"),
		filepath.Join(stateDir, "owned-static.json"),
		filepath.Join(stateDir, "kernel-policy.json"),
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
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
	lan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"lan-host",
		[]string{"192.0.2.1/29", "2001:db8:b01::1/64", "2001:db8:b01:fe::1/64"},
		[]string{"192.0.2.2/29", "2001:db8:b01::2/64", "2001:db8:b01:fe::2/64"},
		"",
	)
	// Only the att peer answers. The webpass probe attempts must wait for their timeouts.
	webpass := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwebpass0",
		"webpass-host",
		[]string{"10.98.0.1/24", "2001:db8:98::1/64"},
		nil,
		startupPolicyWebpassMAC,
	)
	wan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enatt0",
		"wan-host",
		[]string{"198.51.100.1/24", "2001:db8:2::1/64"},
		[]string{"198.51.100.2/24", "2001:db8:2::2/64"},
		testenv.RuntimeWANMAC,
	)
	testenv.AddRuntimeDefault(t, "enatt0", "198.51.100.2")
	defer management.Namespace.Close()
	defer lan.Namespace.Close()
	defer webpass.Namespace.Close()
	defer wan.Namespace.Close()
	testenv.SetRuntimeNamespace(t, gateway)

	started := time.Now()
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(startupPolicyBinaryEnv),
		configPath,
		root,
		"startup-policy",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	var missing []string
	for time.Since(started) < startupPolicyGiveUp {
		missing = missingStartupPolicy(t)
		if len(missing) == 0 {
			break
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(100 * time.Millisecond)
	}
	elapsed := time.Since(started)
	t.Logf("full policy complete after %s; still missing: %v", elapsed, missing)
	if len(missing) != 0 || elapsed > startupPolicyBound {
		t.Fatalf(
			"The full firewall policy and policy routes took %s with bound %s; missing %v",
			elapsed,
			startupPolicyBound,
			missing,
		)
	}
}

func replaceStartupFixture(t *testing.T, fixture []byte, old, replacement string) []byte {
	t.Helper()
	if !bytes.Contains(fixture, []byte(old)) {
		t.Fatalf("test fixture lacks %q", old)
	}
	return bytes.ReplaceAll(fixture, []byte(old), []byte(replacement))
}

func missingStartupPolicy(t *testing.T) []string {
	t.Helper()
	var missing []string
	nat, _ := exec.Command("nft", "list", "table", "ip", "nat").CombinedOutput()
	if !strings.Contains(string(nat), "dnat to 192.0.2.2") {
		missing = append(missing, "dnat to 192.0.2.2")
	}
	filter, _ := exec.Command("nft", "list", "table", "inet", "filter").CombinedOutput()
	if !strings.Contains(string(filter), `oifname "enatt0"`) {
		missing = append(missing, `forward accept oifname "enatt0"`)
	}
	rules, err := netlink.RuleList(unix.AF_INET)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rule := range rules {
		if rule.Priority == 100 && rule.Table == 100 && rule.Mark == 1 {
			found = true
		}
	}
	if !found {
		missing = append(missing, "policy rule priority 100 table 100 mark 1")
	}
	return missing
}

const (
	failoverReadinessChildEnv  = "MWAN_FAILOVER_READINESS_CHILD"
	failoverReadinessBinaryEnv = "MWAN_FAILOVER_READINESS_BINARY"
	failoverReadinessTimeout   = 5 * time.Minute
	failoverReadinessKillDelay = 5 * time.Second
	failoverPeerIPv6           = "2001:db8:116::2/64"
	failoverPeerIPv6Address    = "2001:db8:116::2"
	failoverReadinessAgentPort = 50052
	failoverReadinessLANV4     = "192.0.2.0/29"
	failoverReadinessLANAddrV4 = "192.0.2.1/29"
)

func TestFailoverForwardingReadinessDaemonRuntime(t *testing.T) {
	testFailoverForwardingReadiness(t, false)
}

func TestFailoverForwardingReadinessIPv4OnlyDaemonRuntime(t *testing.T) {
	testFailoverForwardingReadiness(t, true)
}

func testFailoverForwardingReadiness(t *testing.T, ipv4Only bool) {
	t.Helper()
	if os.Getenv(failoverReadinessChildEnv) == "1" {
		runFailoverForwardingReadinessDaemonRuntime(t, ipv4Only)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	childContext, cancel := context.WithTimeout(context.Background(), failoverReadinessTimeout)
	defer cancel()
	child := exec.CommandContext(childContext, os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
		Setpgid:    true,
	}
	child.Cancel = func() error {
		err := syscall.Kill(-child.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}

		return err
	}
	child.WaitDelay = failoverReadinessKillDelay
	child.Env = append(
		os.Environ(),
		failoverReadinessChildEnv+"=1",
		failoverReadinessBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("exec %s: %v: %s", t.Name(), err, output)
	}
}

func runFailoverForwardingReadinessDaemonRuntime(t *testing.T, ipv4Only bool) {
	testenv.MountPrivateRuntimeDirectories(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root, networkDir, configPath := testenv.PrepareRuntimeDirectories(t)
	testenv.SetRuntimeLoopback(t)
	upstream := testenv.NewRuntimePeer(
		t,
		gateway,
		"enatt0",
		"upstream",
		[]string{"198.51.100.1/24", "2001:db8:116::1/64"},
		[]string{"198.51.100.2/24", failoverPeerIPv6},
		"",
	)
	defer upstream.Namespace.Close()
	writeForwardingWANNetwork(
		t,
		networkDir,
		"enatt0",
		"enmwanbr0",
		failoverReadinessLANV4,
		failoverReadinessLANV4,
		"198.51.100.2",
		failoverPeerIPv6Address,
		!ipv4Only,
		3,
	)
	addForwardingWANDefaults(t, "enatt0", "198.51.100.2", failoverPeerIPv6Address)
	addForwardingWANSupportLinks(t)
	testenv.AddCombinedAddress(t, "enmwanbr0", failoverReadinessLANAddrV4)
	socket := filepath.Join(root, "forwarding.sock")
	configuration := fmt.Sprintf(
		`[daemon]
role = "wan"
reconcile_interval = "200ms"
[daemon.modules.links]
state_file = %q
[daemon.modules.addresses]
state_file = %q
[daemon.modules.autoconfiguration]
state_file = %q
[daemon.modules.bgp_sessions]
state_file = %q
[api]
socket_path = %q
tcp_addr = ""
[wanconfig]
publish = true
`,
		filepath.Join(root, "links.json"),
		filepath.Join(root, "addresses.json"),
		filepath.Join(root, "autoconfiguration.json"),
		filepath.Join(root, "bgp-sessions.json"),
		socket,
	)
	if err := os.WriteFile(configPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	daemon := testenv.StartRuntimeDaemon(
		t,
		os.Getenv(failoverReadinessBinaryEnv),
		configPath,
		root,
		"wan-readiness",
	)
	defer testenv.StopRuntimeDaemon(t, daemon)
	if ipv4Only {
		testenv.WaitOwnedRoleForwarding(
			t,
			daemon,
			socket,
			forwarding.State{IPv4: true, IPv6: false},
		)
		return
	}
	testenv.WaitOwnedRoleForwarding(
		t,
		daemon,
		socket,
		forwarding.State{IPv4: true, IPv6: true},
	)

	testenv.SetRuntimeNamespace(t, upstream.Namespace)
	peerAddress, err := netlink.ParseAddr(failoverPeerIPv6)
	if err != nil {
		t.Fatal(err)
	}
	peerLink, err := netlink.LinkByName("upstream")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrDel(peerLink, peerAddress); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.WaitOwnedRoleForwarding(
		t,
		daemon,
		socket,
		forwarding.State{IPv4: true, IPv6: false},
	)

	testenv.SetRuntimeNamespace(t, upstream.Namespace)
	peerAddress.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(peerLink, peerAddress); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.WaitOwnedRoleForwarding(
		t,
		daemon,
		socket,
		forwarding.State{IPv4: true, IPv6: true},
	)
}

func addForwardingWANSupportLinks(t *testing.T) {
	t.Helper()
	for _, name := range []string{"enmwanbr0", "enmgmt0"} {
		if err := netlink.LinkAdd(&netlink.Dummy{
			LinkAttrs: netlink.LinkAttrs{Name: name},
		}); err != nil {
			t.Fatal(err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
}

func addForwardingWANDefaults(t *testing.T, iface, gatewayV4, gatewayV6 string) {
	t.Helper()
	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	for _, gateway := range []string{gatewayV4, gatewayV6} {
		if err := netlink.RouteReplace(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Gw:        net.ParseIP(gateway),
			Table:     unix.RT_TABLE_MAIN,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func writeForwardingWANNetwork(
	t *testing.T,
	directory string,
	iface string,
	internalIface string,
	internalNetV4 string,
	managementNetV4 string,
	targetV4 string,
	targetV6 string,
	ipv6Enabled bool,
	failureThreshold int,
) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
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
	var selected []map[string]json.RawMessage
	for _, entry := range entries {
		name := string(entry["name"])
		if name == `"enatt0"` {
			encodedName, err := json.Marshal(iface)
			if err != nil {
				t.Fatal(err)
			}
			entry["name"] = encodedName
			entry["goodkind-mwan-steering:owner"] = json.RawMessage(`"external"`)
			delete(entry, "goodkind-mwan-steering:link-files")
			delete(entry, "goodkind-mwan-steering:link")
			if !ipv6Enabled {
				delete(entry, "ietf-ip:ipv6")
			}
			var wan map[string]json.RawMessage
			if err := json.Unmarshal(entry["goodkind-mwan-steering:wan"], &wan); err != nil {
				t.Fatal(err)
			}
			healthConfig := forwardingWANHealth{
				Enabled:           true,
				PingCount:         1,
				SuccessThreshold:  1,
				FailureThreshold:  failureThreshold,
				RecoveryThreshold: 1,
				CheckInterval:     1,
				TargetsV4:         []string{targetV4},
				TargetsV6:         []string{},
			}
			if ipv6Enabled {
				healthConfig.TargetsV6 = []string{targetV6}
			}
			health, err := json.Marshal(healthConfig)
			if err != nil {
				t.Fatal(err)
			}
			wan["health"] = health
			wan["forced-dscp"] = json.RawMessage(fmt.Sprint(forwardingDSCP))
			entry["goodkind-mwan-steering:wan"], err = json.Marshal(wan)
			if err != nil {
				t.Fatal(err)
			}
			selected = append(selected, entry)
			continue
		}
		if name == `"enmwanbr0"` || name == `"enmgmt0"` {
			selected = append(selected, entry)
		}
	}
	if internalIface != "enmwanbr0" && internalIface != "enmgmt0" {
		encodedName, err := json.Marshal(internalIface)
		if err != nil {
			t.Fatal(err)
		}
		selected = append(
			selected,
			map[string]json.RawMessage{
				"name": encodedName,
				"type": json.RawMessage(`"iana-if-type:other"`),
			},
		)
	}
	var steeringGroup map[string]json.RawMessage
	if err := json.Unmarshal(
		interfaces["goodkind-mwan-steering:steering-group"],
		&steeringGroup,
	); err != nil {
		t.Fatal(err)
	}
	delete(steeringGroup, "policy")
	steeringGroup["health"] = json.RawMessage(`{"probe-timeout":100}`)
	var routes map[string]json.RawMessage
	if err := json.Unmarshal(steeringGroup["routes"], &routes); err != nil {
		t.Fatal(err)
	}
	routes["internal-interface"], err = json.Marshal([]string{internalIface})
	if err != nil {
		t.Fatal(err)
	}
	routes["internal-network-v4"], err = json.Marshal([]string{internalNetV4})
	if err != nil {
		t.Fatal(err)
	}
	steeringGroup["routes"], err = json.Marshal(routes)
	if err != nil {
		t.Fatal(err)
	}
	steeringGroup["firewall"] = json.RawMessage(
		fmt.Sprintf(
			`{"management-interface":%q,"management-service":[{"protocol":"tcp","port":22},{"protocol":"tcp","port":%d,"allowed-source":[%q,%q]}]}`,
			internalIface,
			failoverReadinessAgentPort,
			managementNetV4,
			forwardingTransitV4,
		),
	)
	interfaces["goodkind-mwan-steering:steering-group"], err = json.Marshal(steeringGroup)
	if err != nil {
		t.Fatal(err)
	}
	encodedEntries, err := json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	interfaces["interface"] = encodedEntries
	encodedInterfaces, err := json.Marshal(interfaces)
	if err != nil {
		t.Fatal(err)
	}
	document["ietf-interfaces:interfaces"] = encodedInterfaces
	data, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "network.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

type forwardingWANHealth struct {
	Enabled           bool     `json:"enabled"`
	PingCount         int      `json:"ping-count"`
	SuccessThreshold  int      `json:"success-threshold"`
	FailureThreshold  int      `json:"failure-threshold"`
	RecoveryThreshold int      `json:"recovery-threshold"`
	CheckInterval     int      `json:"check-interval"`
	TargetsV4         []string `json:"targets-v4"`
	TargetsV6         []string `json:"targets-v6"`
}
