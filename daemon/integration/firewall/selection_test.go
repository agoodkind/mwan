//go:build firewall

package firewall_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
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
	"goodkind.io/mwan/core/forwarding"
	yangpub "goodkind.io/mwan/daemon/internal/backends/sysrepo"
)

const selectionRuntimeChildEnv = "MWAN_SELECTION_RUNTIME_CHILD"

func TestSelectionExclusionDaemonRuntime(t *testing.T) {
	if os.Getenv(selectionRuntimeChildEnv) == "1" {
		runSelectionExclusionDaemonRuntime(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^TestSelectionExclusionDaemonRuntime$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(
		os.Environ(),
		selectionRuntimeChildEnv+"=1",
		testenv.MappedRuntimeBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated selection test: %v: %s", err, output)
	}
}

func runSelectionExclusionDaemonRuntime(t *testing.T) {
	testenv.MountPrivateRuntimeDirectories(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root := t.TempDir()
	networkDir := filepath.Join(root, "network")
	networkdDir := filepath.Join(root, "networkd")
	for _, directory := range []string{networkDir, networkdDir} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	testenv.BindStartupDirectory(t, schemaDir, "/usr/local/share/wanconfig/yang")
	configPath := filepath.Join(root, "config.toml")
	configuration := "[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = true\n"
	if err := os.WriteFile(configPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"management",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	lan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"downstream",
		[]string{"192.0.2.1/29", "2001:db8:b01:fe::3/64"},
		[]string{"192.0.2.2/29", "2001:db8:b01:fe::2/64"},
		"",
	)
	defer lan.Namespace.Close()
	primary := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwebpass0",
		"primary",
		[]string{"10.50.1.1/24", "fd50:1::1/64"},
		[]string{"10.50.1.2/24", "fd50:1::2/64", "10.50.9.2/32", "fd50:9::2/128"},
		"",
	)
	defer primary.Namespace.Close()
	backup := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwan0",
		"backup",
		[]string{"10.50.2.1/24", "fd50:2::1/64"},
		[]string{"10.50.2.2/24", "fd50:2::2/64", "10.50.9.2/32", "fd50:9::2/128"},
		"",
	)
	defer backup.Namespace.Close()
	for index, peer := range []testenv.RuntimePeer{primary, backup} {
		testenv.SetRuntimeNamespace(t, peer.Namespace)
		name := []string{"primary", "backup"}[index]
		testenv.AddMappedRuntimeRoute(t, "192.0.2.0/29", fmt.Sprintf("10.50.%d.1", index+1), name)
		testenv.AddMappedRuntimeRoute(
			t,
			"2001:db8:b01::/60",
			fmt.Sprintf("fd50:%d::1", index+1),
			name,
		)
		testenv.WaitAutoconfigurationLinkLocal(t, name)
	}
	testenv.SetRuntimeNamespace(t, lan.Namespace)
	testenv.AddRuntimeDefault(t, "downstream", "192.0.2.1")
	testenv.AddRuntimeDefault(t, "downstream", "2001:db8:b01:fe::3")
	testenv.WaitAutoconfigurationLinkLocal(t, "downstream")
	testenv.SetRuntimeNamespace(t, gateway)
	for _, name := range []string{"enmwanbr0", "enwebpass0", "enwan0"} {
		testenv.WaitAutoconfigurationLinkLocal(t, name)
	}
	defer func() {
		if !t.Failed() {
			return
		}
		testenv.SetRuntimeNamespace(t, gateway)
		routes, routeErr := netlink.RouteList(nil, netlink.FAMILY_V6)
		rules, ruleErr := netlink.RuleList(netlink.FAMILY_V6)
		t.Logf("gateway IPv6 main routes: %v: %v; rules: %v: %v", routes, routeErr, rules, ruleErr)
		for _, table := range []int{100, 200} {
			routes, err := netlink.RouteListFiltered(
				netlink.FAMILY_V6,
				&netlink.Route{Table: table},
				netlink.RT_FILTER_TABLE,
			)
			t.Logf("gateway IPv6 table %d: %v: %v", table, routes, err)
		}
		testenv.SetRuntimeNamespace(t, lan.Namespace)
		routes, routeErr = netlink.RouteGet(net.ParseIP("fd50:9::2"))
		t.Logf("downstream IPv6 destination lookup: %v: %v", routes, routeErr)
		testenv.SetRuntimeNamespace(t, gateway)
		for _, arguments := range [][]string{
			{"nft", "list", "ruleset"},
			{"ip", "-6", "route", "show", "table", "all"},
			{"ip", "-6", "rule"},
		} {
			output, err := exec.Command(arguments[0], arguments[1:]...).CombinedOutput()
			t.Logf("%v: %v: %s", arguments, err, output)
		}
	}()
	var mainDefaults []netlink.Route
	for index, name := range []string{"enwebpass0", "enwan0"} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, gatewayAddress := range []string{
			fmt.Sprintf("10.50.%d.2", index+1),
			fmt.Sprintf("fd50:%d::2", index+1),
		} {
			route := netlink.Route{
				LinkIndex: link.Attrs().Index,
				Gw:        net.ParseIP(gatewayAddress),
				Priority:  100 + index,
				Table:     unix.RT_TABLE_MAIN,
			}
			if err := netlink.RouteAdd(&route); err != nil {
				t.Fatal(err)
			}
			mainDefaults = append(mainDefaults, route)
		}
	}
	for _, path := range []string{
		"/proc/sys/net/ipv4/ip_forward",
		"/proc/sys/net/ipv6/conf/all/forwarding",
	} {
		if err := os.WriteFile(path, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	testenv.WithPrivateRepository(
		t,
		ctx,
		slog.Default(),
		filepath.Join(root, "repository"),
		func(reader yangpub.Publisher) {
			read := func() string {
				data, found, err := reader.ExportJSON(
					ctx,
					yangpub.DatastoreOperational,
					"/ietf-interfaces:*",
				)
				if err != nil || !found {
					return ""
				}
				return data
			}
			writeSelectionRuntimeNetwork(t, networkDir, true)
			first := testenv.StartRuntimeDaemon(
				t,
				os.Getenv(testenv.MappedRuntimeBinaryEnv),
				configPath,
				root,
				"selection-default",
			)
			defer testenv.KillOwnedRuntimeDaemon(t, first)
			defer func() {
				if t.Failed() {
					t.Logf("initial daemon: %s", testenv.RuntimeLogTail(t, first, 150))
				}
			}()
			waitSelectionRuntimeMark(t, first, 2)
			waitSelectionRuntimeState(t, first, read, "enwebpass0", true, true)
			testenv.AssertStaticRuntimePacket(
				t,
				lan.Namespace,
				primary.Namespace,
				"udp4",
				"10.50.9.2:50101",
			)
			testenv.AssertStaticRuntimePacket(
				t,
				lan.Namespace,
				primary.Namespace,
				"udp6",
				"[fd50:9::2]:50102",
			)
			testenv.SetRuntimeNamespace(t, gateway)
			for _, route := range mainDefaults {
				if err := netlink.RouteDel(&route); err != nil {
					t.Fatal(err)
				}
			}
			waitSelectionRuntimeMark(t, first, 0)
			assertConfiguredRuntimePacketAbsent(
				t,
				gateway,
				lan.Namespace,
				primary.Namespace,
				"udp4",
				"10.50.9.2:50107",
			)
			assertConfiguredRuntimePacketAbsent(
				t,
				gateway,
				lan.Namespace,
				primary.Namespace,
				"udp6",
				"[fd50:9::2]:50108",
			)
			testenv.SetRuntimeNamespace(t, gateway)
			for _, route := range mainDefaults {
				if err := netlink.RouteAdd(&route); err != nil {
					t.Fatal(err)
				}
			}
			waitSelectionRuntimeMark(t, first, 2)
			waitSelectionRuntimeState(t, first, read, "enwebpass0", true, true)
			testenv.AssertStaticRuntimePacket(
				t,
				lan.Namespace,
				primary.Namespace,
				"udp4",
				"10.50.9.2:50109",
			)
			testenv.AssertStaticRuntimePacket(
				t,
				lan.Namespace,
				primary.Namespace,
				"udp6",
				"[fd50:9::2]:50110",
			)
			testenv.SetRuntimeNamespace(t, gateway)
			testenv.KillOwnedRuntimeDaemon(t, first)
			writeSelectionRuntimeNetwork(t, networkDir, false)
			excluded := testenv.StartRuntimeDaemon(
				t,
				os.Getenv(testenv.MappedRuntimeBinaryEnv),
				configPath,
				root,
				"selection-excluded",
			)
			defer testenv.KillOwnedRuntimeDaemon(t, excluded)
			waitSelectionRuntimeMark(t, excluded, 1)
			waitSelectionRuntimeState(t, excluded, read, "enwebpass0", false, false)
			waitSelectionRuntimeState(t, excluded, read, "enwan0", true, true)
			assertSelectionRuntimeFallback(t, "10.50.9.2", "192.0.2.2")
			assertSelectionRuntimeFallback(t, "fd50:9::2", "2001:db8:b01:fe::2")
			testenv.AssertStaticRuntimePacket(
				t,
				lan.Namespace,
				backup.Namespace,
				"udp4",
				"10.50.9.2:50103",
			)
			testenv.AssertStaticRuntimePacket(
				t,
				lan.Namespace,
				backup.Namespace,
				"udp6",
				"[fd50:9::2]:50104",
			)
			testenv.SetRuntimeNamespace(t, gateway)
			link, err := netlink.LinkByName("enwan0")
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetDown(link); err != nil {
				t.Fatal(err)
			}
			waitSelectionRuntimeMark(t, excluded, 0)
			assertConfiguredRuntimePacketAbsent(
				t,
				gateway,
				lan.Namespace,
				primary.Namespace,
				"udp4",
				"10.50.9.2:50105",
			)
			assertConfiguredRuntimePacketAbsent(
				t,
				gateway,
				lan.Namespace,
				primary.Namespace,
				"udp6",
				"[fd50:9::2]:50106",
			)
		},
	)
}

func waitSelectionRuntimeState(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	read func() string,
	name string,
	enabled bool,
	carrying bool,
) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var document struct {
			Interfaces struct {
				Entries []struct {
					Name     string `json:"name"`
					Steering struct {
						State struct {
							Enabled  *bool `json:"administratively-enabled"`
							Carrying bool  `json:"carrying"`
						} `json:"state"`
					} `json:"goodkind-mwan-steering:steering"`
					V4 selectionRuntimeFamily `json:"ietf-ip:ipv4"`
					V6 selectionRuntimeFamily `json:"ietf-ip:ipv6"`
				} `json:"interface"`
			} `json:"ietf-interfaces:interfaces"`
		}
		if json.Unmarshal([]byte(read()), &document) == nil {
			for _, entry := range document.Interfaces.Entries {
				if entry.Name == name && entry.Steering.State.Enabled != nil &&
					*entry.Steering.State.Enabled == enabled &&
					entry.Steering.State.Carrying == carrying &&
					entry.V4.Ownership.Routing == "ready" &&
					entry.V6.Ownership.Routing == "ready" &&
					entry.V4.Translation.State.Ready &&
					entry.V6.Translation.State.Ready &&
					entry.V4.Ownership.Protection == "ready" &&
					entry.V6.Ownership.Protection == "ready" {
					return
				}
			}
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"provider %s administratively enabled=%t carrying=%t with routing, translation, and firewall protection ready did not appear: %s; daemon=%s",
		name,
		enabled,
		carrying,
		read(),
		testenv.RuntimeLogTail(t, daemon, 100),
	)
}

type selectionRuntimeFamily struct {
	Ownership struct {
		Routing    string `json:"routing"`
		Protection string `json:"firewall-protection"`
		Readiness  string `json:"readiness"`
	} `json:"goodkind-mwan-steering:ownership-family-state"`
	Translation struct {
		State struct {
			Ready bool `json:"ready"`
		} `json:"state"`
	} `json:"goodkind-mwan-steering:translation"`
}

func writeSelectionRuntimeNetwork(t *testing.T, directory string, enabled bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	interfaces := document["ietf-interfaces:interfaces"]
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(interfaces["interface"], &entries); err != nil {
		t.Fatal(err)
	}
	var selected []map[string]json.RawMessage
	for _, entry := range entries {
		name := string(entry["name"])
		if name == `"enmbrains0"` {
			if enabled {
				continue
			}
			entry["goodkind-mwan-steering:steering"] = json.RawMessage(`{"tier":0,"weight":1}`)
			entry["goodkind-mwan-steering:wan"] = json.RawMessage(
				`{"name":"monkeybrains","table-id":300,"fw-mark":3,"fw-mark-prio":300,"from-prio":57,"health":{"enabled":false}}`,
			)
		}
		if name == `"enwebpass0"` || name == `"enwan0"` || name == `"enmbrains0"` {
			entry["goodkind-mwan-steering:owner"] = json.RawMessage(`"external"`)
			delete(entry, "goodkind-mwan-steering:link-files")
			delete(entry, "goodkind-mwan-steering:link")
			entry["ietf-ip:ipv4"] = json.RawMessage(
				`{"goodkind-mwan-steering:translation":{"mode":"native"}}`,
			)
			entry["ietf-ip:ipv6"] = json.RawMessage(
				`{"goodkind-mwan-steering:translation":{"mode":"native"}}`,
			)
			if name == `"enwebpass0"` {
				entry["goodkind-mwan-steering:wan"] = json.RawMessage(
					`{"name":"webpass","table-id":200,"fw-mark":2,"fw-mark-prio":200,"from-prio":56,"health":{"enabled":false}}`,
				)
				if !enabled {
					entry["goodkind-mwan-steering:steering"] = json.RawMessage(
						`{"enabled":false,"tier":1,"weight":1}`,
					)
				}
			}
		}
		selected = append(selected, entry)
	}
	interfaces["interface"], err = json.Marshal(selected)
	if err != nil {
		t.Fatal(err)
	}
	data, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "network.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertSelectionRuntimeFallback(t *testing.T, destination, source string) {
	t.Helper()
	link, err := netlink.LinkByName("enmwanbr0")
	if err != nil {
		t.Fatal(err)
	}
	routes, err := netlink.RouteGetWithOptions(
		net.ParseIP(destination),
		&netlink.RouteGetOptions{
			SrcAddr:  net.ParseIP(source),
			IifIndex: link.Attrs().Index,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Table != 100 {
		t.Fatalf("unmarked ingress fallback for %s: %v", destination, routes)
	}
}

func waitSelectionRuntimeMark(t *testing.T, daemon *testenv.RuntimeDaemon, mark int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var output []byte
	for time.Now().Before(deadline) {
		var err error
		output, err = exec.Command(
			"nft",
			"list",
			"chain",
			"inet",
			"mwan_steer",
			"prerouting",
		).CombinedOutput()
		if err == nil {
			if mark == 0 {
				onlyZeroAssignments := true
				for _, line := range strings.Split(string(output), "\n") {
					_, assignment, found := strings.Cut(line, "meta mark set")
					if found && strings.TrimSpace(assignment) != "0x00000000" {
						onlyZeroAssignments = false
						break
					}
				}
				if onlyZeroAssignments {
					return
				}
			}
			if mark != 0 && selectionRuntimeFamilyMarks(string(output), mark) &&
				!strings.Contains(string(output), fmt.Sprintf("meta mark set 0x%08x", 3-mark)) {
				return
			}
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"selection mark %d absent: %s; daemon=%s",
		mark,
		output,
		testenv.RuntimeLogTail(t, daemon, 100),
	)
}

func selectionRuntimeFamilyMarks(output string, mark int) bool {
	v4, v6 := false, false
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, fmt.Sprintf("meta mark set 0x%08x", mark)) {
			continue
		}
		v4 = v4 || strings.Contains(line, "ip saddr")
		v6 = v6 || strings.Contains(line, "ip6 saddr")
	}
	return v4 && v6
}

const selectionReadinessChildEnv = "MWAN_SELECTION_READINESS_CHILD"

func TestSelectionExcludedReadinessDaemonRuntime(t *testing.T) {
	if os.Getenv(selectionReadinessChildEnv) == "1" {
		runSelectionExcludedReadinessDaemonRuntime(t)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^TestSelectionExcludedReadinessDaemonRuntime$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(
		os.Environ(),
		selectionReadinessChildEnv+"=1",
		testenv.MappedRuntimeBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated selection readiness test: %v: %s", err, output)
	}
}

func runSelectionExcludedReadinessDaemonRuntime(t *testing.T) {
	testenv.MountPrivateRuntimeDirectories(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root := t.TempDir()
	networkDir := filepath.Join(root, "network")
	networkdDir := filepath.Join(root, "networkd")
	for _, directory := range []string{networkDir, networkdDir} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	testenv.BindStartupDirectory(t, schemaDir, "/usr/local/share/wanconfig/yang")
	socket := filepath.Join(root, "forwarding.sock")
	configPath := filepath.Join(root, "config.toml")
	configuration := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[api]\nsocket_path = %q\ntcp_addr = \"\"\n[wanconfig]\npublish = true\n",
		socket,
	)
	if err := os.WriteFile(configPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"management",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	lan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"downstream",
		[]string{"192.0.2.1/29", "2001:db8:b01:fe::3/64"},
		[]string{"192.0.2.2/29", "2001:db8:b01:fe::2/64"},
		"",
	)
	defer lan.Namespace.Close()
	excludedPeer := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwebpass0",
		"excluded",
		[]string{"10.50.1.1/24", "fd50:1::1/64"},
		[]string{"10.50.1.2/24", "fd50:1::2/64"},
		"",
	)
	defer excludedPeer.Namespace.Close()
	selectablePeer := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwan0",
		"selectable",
		[]string{"10.50.2.1/24", "fd50:2::1/64"},
		[]string{"10.50.2.2/24", "fd50:2::2/64"},
		"",
	)
	defer selectablePeer.Namespace.Close()
	testenv.SetRuntimeNamespace(t, gateway)
	for _, name := range []string{"enmwanbr0", "enwebpass0", "enwan0"} {
		testenv.WaitAutoconfigurationLinkLocal(t, name)
	}
	for _, path := range []string{
		"/proc/sys/net/ipv4/ip_forward",
		"/proc/sys/net/ipv6/conf/all/forwarding",
	} {
		if err := os.WriteFile(path, []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Start the excluded provider with a usable path. Its readiness must not count toward
	// gateway readiness.
	addSelectionReadinessDefaults(t, "enwebpass0", "10.50.1.2", "fd50:1::2", 100)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	testenv.WithPrivateRepository(
		t,
		ctx,
		slog.Default(),
		filepath.Join(root, "repository"),
		func(reader yangpub.Publisher) {
			read := func() string {
				data, found, err := reader.ExportJSON(
					ctx,
					yangpub.DatastoreOperational,
					"/ietf-interfaces:*",
				)
				if err != nil || !found {
					return ""
				}
				return data
			}
			writeSelectionRuntimeNetwork(t, networkDir, false)
			daemon := testenv.StartRuntimeDaemon(
				t,
				os.Getenv(testenv.MappedRuntimeBinaryEnv),
				configPath,
				root,
				"selection-readiness",
			)
			defer testenv.KillOwnedRuntimeDaemon(t, daemon)
			waitSelectionReadinessRouting(
				t,
				daemon,
				read,
				map[string]string{"enwebpass0": "ready", "enwan0": "not-ready"},
			)
			testenv.WaitOwnedRoleForwarding(t, daemon, socket, forwarding.State{})
			addSelectionReadinessDefaults(t, "enwan0", "10.50.2.2", "fd50:2::2", 101)
			waitSelectionReadinessRouting(
				t,
				daemon,
				read,
				map[string]string{"enwebpass0": "ready", "enwan0": "ready"},
			)
			testenv.WaitOwnedRoleForwarding(
				t,
				daemon,
				socket,
				forwarding.State{IPv4: true, IPv6: true},
			)
		},
	)
}

func addSelectionReadinessDefaults(t *testing.T, name, gatewayV4, gatewayV6 string, priority int) {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, gatewayAddress := range []string{gatewayV4, gatewayV6} {
		route := netlink.Route{
			LinkIndex: link.Attrs().Index,
			Gw:        net.ParseIP(gatewayAddress),
			Priority:  priority,
			Table:     unix.RT_TABLE_MAIN,
		}
		if err := netlink.RouteAdd(&route); err != nil {
			t.Fatal(err)
		}
	}
}

func waitSelectionReadinessRouting(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	read func() string,
	wanted map[string]string,
) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var document struct {
			Interfaces struct {
				Entries []struct {
					Name string                 `json:"name"`
					V4   selectionRuntimeFamily `json:"ietf-ip:ipv4"`
					V6   selectionRuntimeFamily `json:"ietf-ip:ipv6"`
				} `json:"interface"`
			} `json:"ietf-interfaces:interfaces"`
		}
		if json.Unmarshal([]byte(read()), &document) == nil {
			matched := 0
			for _, entry := range document.Interfaces.Entries {
				routing, found := wanted[entry.Name]
				if found && entry.V4.Ownership.Routing == routing &&
					entry.V6.Ownership.Routing == routing {
					matched++
				}
			}
			if matched == len(wanted) {
				return
			}
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"provider routing %v absent: %s; daemon=%s",
		wanted,
		read(),
		testenv.RuntimeLogTail(t, daemon, 100),
	)
}
