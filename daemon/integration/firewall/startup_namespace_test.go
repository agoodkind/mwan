//go:build firewall

package firewall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	startupChildEnv  = "MWAN_STARTUP_TEST_CHILD"
	startupBinaryEnv = "MWAN_STARTUP_TEST_BINARY"
)

func TestWANStartupProtectsBeforeConfigValidation(t *testing.T) {
	if os.Getenv(startupChildEnv) == "1" {
		runWANStartupChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("network and mount namespaces require root")
	}
	binary := testenv.BuildTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^TestWANStartupProtectsBeforeConfigValidation$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), startupChildEnv+"=1", startupBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated WAN startup test: %v: %s", err, output)
	}
}

func runWANStartupChild(t *testing.T) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatalf("make mount namespace private: %v", err)
	}
	root := t.TempDir()
	networkDir := filepath.Join(root, "mwan")
	if err := os.MkdirAll(networkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
	if err != nil {
		t.Fatal(err)
	}
	networkPath := filepath.Join(networkDir, "network.json")
	if err := os.WriteFile(networkPath, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	networkdDir := filepath.Join(root, "networkd")
	if err := os.MkdirAll(networkdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	configPath := filepath.Join(root, "invalid.toml")
	if err := os.WriteFile(
		configPath,
		[]byte("[bgp]\ndynamic_neighbors = [\"not-a-prefix\"]\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MWAN_CONFIG", configPath)

	binary := os.Getenv(startupBinaryEnv)
	output, err := exec.Command(binary, "run", "--role", "wan").CombinedOutput()
	if err == nil || !strings.Contains(string(output), "dynamic_neighbors") {
		t.Fatalf("invalid TOML did not fail after baseline installation: %v: %s", err, output)
	}
	input, err := exec.Command("nft", "list", "chain", "inet", "filter", "input").CombinedOutput()
	if err != nil {
		t.Fatalf("read protective input chain: %v: %s", err, input)
	}
	if !bytes.Contains(input, []byte("policy drop")) || !bytes.Contains(input, []byte("enmgmt0")) ||
		!bytes.Contains(input, []byte("dport 22")) {
		t.Fatalf("protective management policy missing: %s", input)
	}
	schema := filepath.Join("..", "..", "yangpub", "schema")
	loaded, err := networkload.Load(networkPath, schema)
	if err != nil {
		t.Fatalf("load full firewall policy: %v", err)
	}
	desired, err := firewall.Compile(loaded.Firewall)
	if err != nil {
		t.Fatalf("compile full firewall policy: %v", err)
	}
	if err := firewall.Apply(context.Background(), desired); err != nil {
		t.Fatalf("install full firewall policy: %v", err)
	}
	beforeInspect := startupRuleset(t)
	inspect := exec.Command(binary, "inspect-firewall", networkPath, schema)
	output, err = inspect.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("inet filter input")) {
		t.Fatalf("live firewall inspection failed: %v: %s", err, output)
	}
	afterInspect := startupRuleset(t)
	if !bytes.Equal(beforeInspect, afterInspect) {
		t.Fatal("live firewall inspection modified the kernel rules")
	}
	deleteRule := exec.Command("nft", "flush", "chain", "inet", "filter", "input")
	if output, err := deleteRule.CombinedOutput(); err != nil {
		t.Fatalf("flush inet filter input chain for negative control: %v: %s", err, output)
	}
	inspect = exec.Command(binary, "inspect-firewall", networkPath, schema)
	if output, err := inspect.CombinedOutput(); err == nil {
		t.Fatalf("inspect-firewall exited zero after flushing inet filter input chain: %s", output)
	}
	if output, err := exec.Command(binary, "run", "--role", "wan").CombinedOutput(); err == nil ||
		!strings.Contains(string(output), "dynamic_neighbors") {
		t.Fatalf("invalid TOML did not fail after restoring the baseline: %v: %s", err, output)
	}
	entries, err := os.ReadDir(networkdDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("network files were written before full validation: %v", entries)
	}
	before := startupRuleset(t)
	invalid := bytes.Replace(fixture, []byte(`"port": 22`), []byte(`"port": 0`), 1)
	if bytes.Equal(invalid, fixture) {
		t.Fatal("invalid baseline mutation did not match the fixture")
	}
	if err := os.WriteFile(networkPath, invalid, 0o600); err != nil {
		t.Fatal(err)
	}
	output, err = exec.Command(binary, "run", "--role", "wan").CombinedOutput()
	if err == nil || !strings.Contains(string(output), "invalid management service") {
		t.Fatalf("invalid baseline did not stop startup: %v: %s", err, output)
	}
	after := startupRuleset(t)
	if !bytes.Equal(before, after) {
		t.Fatal("invalid baseline replaced the prior kernel rules")
	}
	missing := fixtureWithoutFirewall(t, fixture)
	if err := os.WriteFile(networkPath, missing, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("[daemon]\nrole = \"wan\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before = startupRuleset(t)
	commandContext, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	output, err = exec.CommandContext(
		commandContext,
		binary,
		"run",
		"--role",
		"wan",
	).CombinedOutput()
	if commandContext.Err() != nil {
		t.Fatalf("The WAN startup command timed out without a firewall policy: %s", output)
	}
	if err == nil || !strings.Contains(string(output), "WAN firewall policy is absent") {
		t.Fatalf("The WAN daemon did not reject the absent firewall policy: %v: %s", err, output)
	}
	after = startupRuleset(t)
	if !bytes.Equal(before, after) {
		t.Fatal("WAN startup changed kernel rules despite the absent firewall policy")
	}
	entries, err = os.ReadDir(networkdDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("WAN startup wrote network files despite the absent firewall policy: %v", entries)
	}
}

func fixtureWithoutFirewall(t *testing.T, fixture []byte) []byte {
	t.Helper()
	decode := func(raw []byte) map[string]json.RawMessage {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		return fields
	}
	document := decode(fixture)
	interfaces := decode(document["ietf-interfaces:interfaces"])
	group := decode(interfaces["goodkind-mwan-steering:steering-group"])
	if _, exists := group["firewall"]; !exists {
		t.Fatal("the fixture has no firewall section")
	}
	delete(group, "firewall")
	groupJSON, err := json.Marshal(group)
	if err != nil {
		t.Fatal(err)
	}
	interfaces["goodkind-mwan-steering:steering-group"] = groupJSON
	interfacesJSON, err := json.Marshal(interfaces)
	if err != nil {
		t.Fatal(err)
	}
	document["ietf-interfaces:interfaces"] = interfacesJSON
	result, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func startupRuleset(t *testing.T) []byte {
	t.Helper()
	output, err := exec.Command("nft", "-j", "list", "ruleset").CombinedOutput()
	if err != nil {
		t.Fatalf("read nftables ruleset: %v: %s", err, output)
	}
	return output
}

type packetLAN struct {
	name, network4, gateway4, client4 string
	internal, gateway6, client6       string
}

type packetISP struct {
	name, external, gateway4, peer4, gateway6, peer6 string
	table, mark                                      int
}

var packetLANs = [...]packetLAN{
	{"lan-a", "192.0.2.0/29", "192.0.2.1", "192.0.2.2", "fd00:10::/48", "fd00:10:0:1::1", "fd00:10:0:1::2"},
	{"lan-b", "192.0.2.8/29", "192.0.2.9", "192.0.2.10", "fd00:20::/48", "fd00:20:0:2::1", "fd00:20:0:2::2"},
}

var packetISPs = [...]packetISP{
	{"isp-a", "2001:db8:100::/48", "198.51.100.1", "198.51.100.2", "2001:db8:1::1", "2001:db8:1::2", 100, 1},
	{"isp-b", "2001:db8:200::/48", "198.51.100.5", "198.51.100.6", "2001:db8:2::1", "2001:db8:2::2", 200, 2},
}

const (
	policyOriginal    = "203.0.113.41"
	policyReplacement = "203.0.113.42"
)

type policyPacketTopology struct {
	clients   [2]netns.NsHandle
	providers [2]netns.NsHandle
}

func setupPolicyPacketNetwork(t *testing.T, run *testenv.BgpRuntimeRun) policyPacketTopology {
	t.Helper()
	var topology policyPacketTopology
	management := testenv.NewRuntimePeer(t, run.Gateway, "enmgmt0", "mgmt-host", []string{"192.0.2.65/29"}, []string{"192.0.2.66/29"}, "")
	t.Cleanup(func() { _ = management.Namespace.Close() })
	for i, lan := range packetLANs {
		peer := testenv.NewRuntimePeer(t, run.Gateway, lan.name, "client", []string{lan.gateway4 + "/29", lan.gateway6 + "/64"}, []string{lan.client4 + "/29", lan.client6 + "/64"}, "")
		t.Cleanup(func() { _ = peer.Namespace.Close() })
		topology.clients[i] = peer.Namespace
		disableMappingPacketOffloads(t, lan.name)
		testenv.SetRuntimeNamespace(t, peer.Namespace)
		disableMappingPacketOffloads(t, "client")
		testenv.AddRuntimeDefault(t, "client", lan.gateway4)
		testenv.AddRuntimeDefault(t, "client", lan.gateway6)
		testenv.SetRuntimeNamespace(t, run.Gateway)
	}
	for i, isp := range packetISPs {
		peer := testenv.NewRuntimePeer(t, run.Gateway, isp.name, "upstream", []string{isp.gateway4 + "/30", isp.gateway6 + "/64"}, []string{isp.peer4 + "/30", isp.peer6 + "/64"}, "")
		t.Cleanup(func() { _ = peer.Namespace.Close() })
		topology.providers[i] = peer.Namespace
		disableMappingPacketOffloads(t, isp.name)
		device, err := netlink.LinkByName(isp.name)
		if err != nil {
			t.Fatal(err)
		}
		for _, nextHop := range []string{isp.peer4, isp.peer6} {
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: device.Attrs().Index, Gw: net.ParseIP(nextHop), Priority: isp.table, Table: unix.RT_TABLE_MAIN}); err != nil {
				t.Fatal(err)
			}
		}
		testenv.SetRuntimeNamespace(t, peer.Namespace)
		disableMappingPacketOffloads(t, "upstream")
		testenv.ConfigureRuntimeLink(t, "lo", []string{policyOriginal + "/32", policyReplacement + "/32"})
		testenv.AddMappedRuntimeRoute(t, isp.external, isp.gateway6, "upstream")
		testenv.SetRuntimeNamespace(t, run.Gateway)
	}
	testenv.WriteTunnelRuntimeSetting(t, "/proc/sys/net/ipv4/ip_forward", "1")
	testenv.WriteTunnelRuntimeSetting(t, "/proc/sys/net/ipv6/conf/all/forwarding", "1")
	for i, isp := range packetISPs {
		testenv.WaitAutoconfigurationLinkLocal(t, isp.name)
		testenv.WaitAutoconfigurationLinkLocal(t, packetLANs[i].name)
		testenv.SetRuntimeNamespace(t, topology.providers[i])
		testenv.WaitAutoconfigurationLinkLocal(t, "upstream")
		testenv.SetRuntimeNamespace(t, topology.clients[i])
		testenv.WaitAutoconfigurationLinkLocal(t, "client")
		testenv.SetRuntimeNamespace(t, run.Gateway)
	}
	return topology
}

func writePolicyPacketNetwork(t *testing.T, run *testenv.BgpRuntimeRun, policies []string) {
	t.Helper()
	var entries, interfaces, networks []string
	for i, lan := range packetLANs {
		isp := packetISPs[i]
		entries = append(entries, fmt.Sprintf(`{"name":%q,"type":"iana-if-type:other"}`, lan.name))
		interfaces = append(interfaces, fmt.Sprintf("%q", lan.name))
		networks = append(networks, fmt.Sprintf("%q", lan.network4))
		entries = append(entries, fmt.Sprintf(`{"name":%q,"type":"iana-if-type:other","goodkind-mwan-steering:owner":"external","goodkind-mwan-steering:connection-id":%q,
			"ietf-ip:ipv4":{"address":[{"ip":%q,"prefix-length":30}],"goodkind-mwan-steering:gateway":%q,"goodkind-mwan-steering:translation":{"mode":"ietf-nat:napt44"}},
			"ietf-ip:ipv6":{"address":[{"ip":%q,"prefix-length":64}],"goodkind-mwan-steering:gateway":%q,"goodkind-mwan-steering:translation":{"mode":"ietf-nat:nptv6","nptv6":{"internal-prefix":%q,"external-source":"configured","external-prefix":%q}}},
			"goodkind-mwan-steering:wan":{"name":%q,"table-id":%d,"fw-mark":%d,"fw-mark-prio":%d,"from-prio":%d,"health":{"enabled":false}},
			"goodkind-mwan-steering:steering":{"tier":0,"weight":1}}`, isp.name, isp.name, isp.gateway4, isp.peer4, isp.gateway6, isp.peer6, lan.internal, isp.external, isp.name, isp.table, isp.mark, isp.table, 55+i))
	}
	entries = append(entries, `{"name":"enmgmt0","type":"iana-if-type:other"}`)
	policy := ""
	if len(policies) != 0 {
		policy = `"policy":[` + strings.Join(policies, ",") + "],"
	}
	document := fmt.Sprintf(`{"ietf-interfaces:interfaces":{"interface":[%s],"goodkind-mwan-steering:steering-group":{
		"hash-mode":"random","routes":{"internal-interface":[%s],"internal-network-v4":[%s]},%s
		"firewall":{"management-interface":"enmgmt0","management-service":[{"protocol":"tcp","port":22}]},"health":{"probe-timeout":500}}}}`,
		strings.Join(entries, ","), strings.Join(interfaces, ","), strings.Join(networks, ","), policy)
	if err := os.WriteFile(filepath.Join(run.NetworkDir, "network.json"), []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInternalInterfacesReturnTranslatedTraffic(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, func(t *testing.T, run *testenv.BgpRuntimeRun) {
		topology := setupPolicyPacketNetwork(t, run)
		// Send requests from lan-a to isp-a and from lan-b to isp-b. Select
		// each provider table by destination. Mwan installs return routes
		// and firewall rules for replies.
		for _, isp := range packetISPs {
			for _, destination := range []string{isp.peer4 + "/32", isp.peer6 + "/128"} {
				_, network, err := net.ParseCIDR(destination)
				if err != nil {
					t.Fatal(err)
				}
				rule := netlink.NewRule()
				rule.Dst = network
				rule.Table = isp.table
				rule.Priority = 40
				if err := netlink.RuleAdd(rule); err != nil {
					t.Fatal(err)
				}
			}
		}
		writePolicyPacketNetwork(t, run, nil)
		daemon := run.Start(t, "two-internal-interfaces")
		for i, isp := range packetISPs {
			testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, isp.name, "ipv6", "ready", "ready", 10*time.Second)
			testenv.WaitTunnelRuntimeFamily(t, daemon, run.Read, isp.name, "ipv4", "ready", "ready", 10*time.Second)
			testenv.WaitMappedRuntimeRule(t, daemon, "inet", "mwan_steer", "ip6 saddr "+packetLANs[i].internal, 10*time.Second)
		}
		for i, lan := range packetLANs {
			isp := packetISPs[i]
			pair := nptpolicy.PrefixPair{ID: 1, Internal: netip.MustParsePrefix(lan.internal), External: netip.MustParsePrefix(isp.external)}
			expected, err := nptpolicy.TranslateAddress(pair, netip.MustParseAddr(lan.client6), true)
			if err != nil {
				t.Fatal(err)
			}
			for _, test := range []struct{ network, source, target, translated string }{
				{"udp6", lan.client6, isp.peer6, expected.String()}, {"udp4", lan.client4, isp.peer4, isp.gateway4},
			} {
				testenv.SetRuntimeNamespace(t, topology.providers[i])
				server, err := net.ListenUDP(test.network, &net.UDPAddr{IP: net.ParseIP(test.target)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = server.Close() })
				testenv.SetRuntimeNamespace(t, topology.clients[i])
				client, err := net.DialUDP(test.network, &net.UDPAddr{IP: net.ParseIP(test.source)}, server.LocalAddr().(*net.UDPAddr))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = client.Close() })
				testenv.SetRuntimeNamespace(t, run.Gateway)
				exchangeMappingUDP(t, client, server, test.translated)
			}
		}
	})
}

const (
	exitCheckUsage              = 64
	forcedDSCPReadbackChildEnv  = "MWAN_FORCED_DSCP_READBACK_TEST_CHILD"
	forcedDSCPReadbackBinaryEnv = "MWAN_FORCED_DSCP_READBACK_TEST_BINARY"
	forcedDSCPFixtureLeaf       = `"forced-dscp": 8`
	// Check both DSCP forms. nft formats named codes differently from unnamed values.
	forcedDSCPUnnamed = 35
	forcedDSCPNamed   = 8
)

// Apply the policy in a separate namespace. Compare the caller's rules before and after
// the command.
func TestCheckFirewallIsolatedKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("network namespace test requires root")
	}
	before, err := exec.Command("nft", "-j", "list", "ruleset").Output()
	if err != nil {
		t.Fatalf("read caller rules: %v", err)
	}
	binary := testenv.BuildTestBinary(t)
	fixture := filepath.Join("..", "..", "yang", "instances", "network-min.json")
	schema := filepath.Join("..", "..", "yangpub", "schema")
	check := exec.Command(binary, "check-firewall", fixture, schema)
	output, err := check.CombinedOutput()
	if err != nil {
		t.Fatalf("public firewall check: %v: %s", err, output)
	}
	for _, expected := range []string{
		"inet filter input",
		"ip nat postrouting",
		"inet mangle prerouting",
		"mwan_policy_att_v4",
	} {
		if !strings.Contains(string(output), expected) {
			t.Errorf("readback omits %q: %s", expected, output)
		}
	}
	after, err := exec.Command("nft", "-j", "list", "ruleset").Output()
	if err != nil {
		t.Fatalf("read caller rules after check: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("public firewall check changed caller nftables rules")
	}
	invalid := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(
		invalid,
		[]byte(`{"ietf-interfaces:interfaces":{}}`),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	badCheck := exec.Command(binary, "check-firewall", invalid, schema)
	if output, err := badCheck.CombinedOutput(); err == nil {
		t.Fatalf("invalid document was accepted: %s", output)
	}
	for _, mode := range []string{"check-firewall", "inspect-firewall"} {
		command := exec.Command(binary, mode)
		output, err := command.CombinedOutput()
		if err == nil {
			t.Fatalf("%s accepted missing arguments: %s", mode, output)
		}
		failure, ok := err.(*exec.ExitError)
		if !ok || failure.ExitCode() != exitCheckUsage {
			t.Fatalf("%s returned %v for missing arguments: %s", mode, err, output)
		}
	}
}

func TestCheckFirewallForcedDSCPReadback(t *testing.T) {
	if os.Getenv(forcedDSCPReadbackChildEnv) == "1" {
		runForcedDSCPMismatchChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("network namespace test requires root")
	}
	binary := testenv.BuildTestBinary(t)
	schema := filepath.Join("..", "..", "yangpub", "schema")
	for _, dscp := range []int{forcedDSCPUnnamed, forcedDSCPNamed} {
		fixture := forcedDSCPFixture(t, dscp)
		output, err := exec.Command(
			binary,
			"check-firewall",
			fixture,
			schema,
		).CombinedOutput()
		if err != nil {
			t.Errorf("public firewall check rejected forced-dscp %d: %v: %s", dscp, err, output)
		}
	}
	child := exec.Command(os.Args[0], "-test.run=^TestCheckFirewallForcedDSCPReadback$")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(
		os.Environ(),
		forcedDSCPReadbackChildEnv+"=1",
		forcedDSCPReadbackBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("the isolated forced DSCP mismatch test failed: %v: %s", err, output)
	}
}

func runForcedDSCPMismatchChild(t *testing.T) {
	schema := filepath.Join("..", "..", "yangpub", "schema")
	loaded, err := networkload.Load(forcedDSCPFixture(t, forcedDSCPUnnamed), schema)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := firewall.Compile(loaded.Firewall)
	if err != nil {
		t.Fatal(err)
	}
	if err := firewall.Apply(t.Context(), applied); err != nil {
		t.Fatal(err)
	}
	expected := forcedDSCPFixture(t, forcedDSCPNamed)
	binary := os.Getenv(forcedDSCPReadbackBinaryEnv)
	output, err := exec.Command(
		binary,
		"inspect-firewall",
		expected,
		schema,
	).CombinedOutput()
	if err == nil {
		t.Fatalf(
			"firewall readback accepted applied forced-dscp %d against expected %d: %s",
			forcedDSCPUnnamed,
			forcedDSCPNamed,
			output,
		)
	}
	appliedDSCP := "ip dscp 0x" + strconv.FormatInt(forcedDSCPUnnamed, 16) + " "
	expectedDSCP := "ip dscp " + strconv.Itoa(forcedDSCPNamed) + " "
	for line := range strings.SplitSeq(string(output), "\n") {
		got, want, paired := strings.Cut(line, `", expected "`)
		if strings.HasPrefix(line, "chain rule differs: inet mangle prerouting rule ") &&
			paired &&
			strings.Contains(got, appliedDSCP) && strings.Contains(want, expectedDSCP) {
			return
		}
	}
	t.Fatalf(
		"firewall readback did not report the forced DSCP rule as the difference: %v: %s",
		err,
		output,
	)
}

func forcedDSCPFixture(t *testing.T, dscp int) string {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(fixture, []byte(forcedDSCPFixtureLeaf)) {
		t.Fatal("test fixture has no forced-dscp leaf")
	}
	leaf := `"forced-dscp": ` + strconv.Itoa(dscp)
	fixture = bytes.Replace(fixture, []byte(forcedDSCPFixtureLeaf), []byte(leaf), 1)
	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckFirewallUsesConfiguredServices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("network namespace test requires root")
	}
	before, err := exec.Command("nft", "-j", "list", "ruleset").Output()
	if err != nil {
		t.Fatalf("read caller rules: %v", err)
	}
	binary := testenv.BuildTestBinary(t)
	fixture := filepath.Join("..", "..", "yang", "instances", "network-lxc.json")
	schema := filepath.Join("..", "..", "yangpub", "schema")
	output, err := exec.Command(binary, "check-firewall", fixture, schema).CombinedOutput()
	if err != nil {
		t.Fatalf("public firewall check: %v: %s", err, output)
	}
	readback := string(output) + " "
	if !strings.Contains(readback, "inet filter input") {
		t.Errorf("readback omits the input chain: %s", output)
	}
	if !strings.Contains(readback, "dport 22 ") {
		t.Errorf("readback omits the configured management service: %s", output)
	}
	if strings.Contains(readback, "dport 50052 ") {
		t.Errorf("readback includes an unconfigured management service: %s", output)
	}
	for _, port := range []string{"dport 179 ", "dport 3784 ", "dport 3785 "} {
		if !strings.Contains(readback, port) {
			t.Errorf("readback omits the routing session port %q: %s", port, output)
		}
	}
	after, err := exec.Command("nft", "-j", "list", "ruleset").Output()
	if err != nil {
		t.Fatalf("read caller rules after check: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("public firewall check changed caller nftables rules")
	}
}
