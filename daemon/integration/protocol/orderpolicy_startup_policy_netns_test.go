//go:build linux && protocol

package protocol_test

import (
	"bytes"
	"fmt"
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
