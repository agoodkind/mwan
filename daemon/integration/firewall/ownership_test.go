//go:build firewall

package firewall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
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
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	yangpub "goodkind.io/mwan/daemon/internal/backends/sysrepo"
)

const (
	bgpTableOwnerInternalReturn = "2001:db8:b01:10::/60"
	bgpTableOwnerStaleCopy      = "2001:db8:a:98::/64"
	bgpTableOwnerInternalDevice = "enmwanbr0"
	bgpTableOwnerHoldWindow     = 3 * time.Second
)

// Each provider table needs a return route for internal clients.
func TestBGPTableKeepsInternalReturnRoutesDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, runBGPTableOwnerDaemonRuntime)
}

func runBGPTableOwnerDaemonRuntime(t *testing.T, run *testenv.BgpRuntimeRun) {
	provider := testenv.BgpRuntimeDirectProvider(
		testenv.BgpRuntimeLocalASN,
		testenv.BgpRuntimeRemoteASN,
		"2001:db8:a:99::/64",
	)
	run.Topology = testenv.BuildBGPRuntimeTopology(t, run.Gateway, provider)
	testenv.WriteBGPRuntimeNetwork(t, run.NetworkDir, provider)
	daemon := run.Start(t, "bgp-table-owner")
	testenv.WaitRuntimeTable(t, daemon, "inet", "mwan_filter", 10*time.Second)

	internal := netip.MustParsePrefix(bgpTableOwnerInternalReturn)
	internalGateway := netip.MustParseAddr(testenv.TunnelRuntimeClientV6)
	stale := netip.MustParsePrefix(bgpTableOwnerStaleCopy)
	addBGPTableOwnerRoute(
		t,
		provider.Table,
		internal,
		internalGateway,
		bgpTableOwnerInternalDevice,
		0,
	)
	addBGPTableOwnerRoute(
		t,
		provider.Table,
		stale,
		provider.Peer(),
		provider.Device,
		provider.Metric,
	)
	// Trigger reconciliation with a route event on the internal link.
	addBGPTableOwnerRoute(
		t,
		unix.RT_TABLE_MAIN,
		internal,
		internalGateway,
		bgpTableOwnerInternalDevice,
		0,
	)

	testenv.WaitBGPRuntime(
		t,
		daemon,
		run.Read,
		"removal of the stale copy "+stale.String(),
		testenv.TunnelRuntimeRecoverWindow,
		func() bool {
			return !bgpTableOwnerRoutePresent(t, provider.Table, stale, provider.Device)
		},
	)
	deadline := time.Now().Add(bgpTableOwnerHoldWindow)
	for time.Now().Before(deadline) {
		if !bgpTableOwnerRoutePresent(t, provider.Table, internal, bgpTableOwnerInternalDevice) {
			t.Fatalf(
				"table %d lost the internal return route %s on %s; daemon=%s",
				provider.Table,
				internal,
				bgpTableOwnerInternalDevice,
				testenv.TunnelRuntimeLog(t, daemon),
			)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func addBGPTableOwnerRoute(
	t *testing.T,
	table int,
	prefix netip.Prefix,
	gateway netip.Addr,
	device string,
	metric int,
) {
	t.Helper()
	link, err := netlink.LinkByName(device)
	if err != nil {
		t.Fatal(err)
	}
	route := &netlink.Route{
		Family:    netlink.FAMILY_V6,
		Table:     table,
		Protocol:  netstate.EBGPRouteProtocol,
		Priority:  metric,
		Dst:       &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), 128)},
		Gw:        gateway.AsSlice(),
		LinkIndex: link.Attrs().Index,
	}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("add %s via %s on %s to table %d: %v", prefix, gateway, device, table, err)
	}
}

func bgpTableOwnerRoutePresent(t *testing.T, table int, prefix netip.Prefix, device string) bool {
	t.Helper()
	filter := &netlink.Route{Table: table, Protocol: netstate.EBGPRouteProtocol}
	routes, err := netlink.RouteListFiltered(
		netlink.FAMILY_V6,
		filter,
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL,
	)
	if err != nil {
		t.Fatalf("list table %d BGP routes: %v", table, err)
	}
	link, err := netlink.LinkByName(device)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if route.Dst != nil && route.Dst.String() == prefix.String() &&
			route.LinkIndex == link.Attrs().Index {
			return true
		}
	}
	return false
}

const (
	ownershipRuntimeChildEnv  = "MWAN_OWNERSHIP_RUNTIME_CHILD"
	ownershipRuntimeBinaryEnv = "MWAN_OWNERSHIP_RUNTIME_BINARY"
)

func TestWANOwnershipRuntimeOperational(t *testing.T) {
	if os.Getenv(ownershipRuntimeChildEnv) == "1" {
		runWANOwnershipRuntimeChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("network and mount namespaces require root")
	}
	binary := testenv.BuildTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^TestWANOwnershipRuntimeOperational$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(
		os.Environ(),
		ownershipRuntimeChildEnv+"=1",
		ownershipRuntimeBinaryEnv+"="+binary,
	)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated daemon operational read: %v: %s", err, output)
	}
}

func runWANOwnershipRuntimeChild(t *testing.T) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gatewayNamespace, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gatewayNamespace.Close()
	root := t.TempDir()
	networkDir := filepath.Join(root, "mwan")
	if err := os.MkdirAll(networkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := []byte(
		`"name": "enwan0",
        "type": "iana-if-type:other"`,
	)
	typed := []byte(
		`"name": "enwan0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:owner": "external",
        "goodkind-mwan-steering:link": {
          "match": { "hardware-address": "` + testenv.RuntimeWANMAC + `" }
        }`,
	)
	if !bytes.Contains(fixture, legacy) {
		t.Fatal("provider fixture changed")
	}
	fixture = bytes.Replace(fixture, legacy, typed, 1)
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
	jsonLogPath := filepath.Join(root, "mwan-daemon.jsonl")
	config := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\njson_log_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = true\n",
		jsonLogPath,
		filepath.Join(root, "addresses.json"),
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gatewayNamespace,
		"enmgmt0",
		"mgmt-host",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	lan := testenv.NewRuntimePeer(
		t,
		gatewayNamespace,
		"enmwanbr0",
		"lan-host",
		[]string{"192.0.2.1/29"},
		[]string{"192.0.2.2/29"},
		"",
	)
	defer management.Namespace.Close()
	defer lan.Namespace.Close()
	testenv.SetRuntimeNamespace(t, gatewayNamespace)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	log := slog.Default()
	testenv.WithPrivateRepository(
		t,
		ctx,
		log,
		filepath.Join(root, "repository"),
		func(reader yangpub.Publisher) {
			binary := os.Getenv(ownershipRuntimeBinaryEnv)
			first := testenv.StartRuntimeDaemon(t, binary, configPath, root, "ownership-first")
			defer testenv.StopRuntimeDaemon(t, first)
			read := func() string {
				t.Helper()
				value, found, readErr := reader.ExportJSON(
					ctx,
					yangpub.DatastoreOperational,
					"/ietf-interfaces:*",
				)
				if readErr != nil || !found {
					return ""
				}
				var compact bytes.Buffer
				if err := json.Compact(&compact, []byte(value)); err != nil {
					t.Fatal(err)
				}
				return compact.String()
			}
			testenv.WaitRuntimeOwnershipRead(t, first, read, `"connection-id":"isp1"`)
			testenv.WaitRuntimeOwnershipRead(t, first, read, `"actual-name":"enmgmt0"`)
			testenv.WaitRuntimeOwnershipRead(t, first, read, `"actual-name":"enmwanbr0"`)
			wan := testenv.NewRuntimePeer(
				t,
				gatewayNamespace,
				"enwan0",
				"wan-host",
				[]string{"198.51.100.1/24"},
				[]string{"198.51.100.2/24"},
				testenv.RuntimeWANMAC,
			)
			defer wan.Namespace.Close()
			testenv.SetRuntimeNamespace(t, gatewayNamespace)
			link, err := netlink.LinkByName("enwan0")
			if err != nil {
				t.Fatal(err)
			}
			oldIndex := link.Attrs().Index
			testenv.WaitRuntimeOwnershipRead(
				t,
				first,
				read,
				fmt.Sprintf(`"actual-index":%d`, oldIndex),
			)
			observed := read()
			if !strings.Contains(observed, `"acquisition":"unknown"`) ||
				strings.Contains(observed, `"assignment":[`) {
				t.Fatalf("kernel state claimed a lease: %s", observed)
			}
			if err := netlink.LinkDel(link); err != nil {
				t.Fatal(err)
			}
			testenv.WaitRuntimeOwnershipRead(t, first, read, `"link-state":"absent"`)
			wan = testenv.NewRuntimePeer(
				t,
				gatewayNamespace,
				"enwan0",
				"wan-new",
				[]string{"198.51.100.1/24"},
				[]string{"198.51.100.2/24"},
				testenv.RuntimeWANMAC,
			)
			defer wan.Namespace.Close()
			testenv.SetRuntimeNamespace(t, gatewayNamespace)
			replacement, err := netlink.LinkByName("enwan0")
			if err != nil {
				t.Fatal(err)
			}
			if replacement.Attrs().Index == oldIndex {
				t.Fatal("replacement reused old index")
			}
			testenv.WaitRuntimeOwnershipRead(
				t,
				first,
				read,
				fmt.Sprintf(`"actual-index":%d`, replacement.Attrs().Index),
			)
			current := read()
			if !strings.Contains(current, `"observed-at":"`) ||
				!strings.Contains(current, `"recent-transition":[`) {
				t.Fatalf(
					"operational read lacks observation time or transition history: %s",
					current,
				)
			}
			testenv.StopRuntimeDaemon(t, first)
			firstHistory, err := os.ReadFile(jsonLogPath)
			if err != nil {
				t.Fatal(err)
			}
			if transitions := isp1LinkTransitions(t, firstHistory); len(transitions) == 0 {
				t.Fatal("persistent log did not record a link transition for isp1")
			}
			second := testenv.StartRuntimeDaemon(t, binary, configPath, root, "ownership-second")
			defer testenv.StopRuntimeDaemon(t, second)
			testenv.WaitRuntimeOwnershipRead(
				t,
				second,
				read,
				fmt.Sprintf(`"actual-index":%d`, replacement.Attrs().Index),
			)
			testenv.WaitRuntimeOwnershipRead(t, second, read, `"firewall-protection":"ready"`)
			testenv.StopRuntimeDaemon(t, second)
			secondHistory, err := os.ReadFile(jsonLogPath)
			if err != nil {
				t.Fatal(err)
			}
			restartHistory, ok := bytes.CutPrefix(secondHistory, firstHistory)
			if !ok {
				t.Fatal("restart did not preserve the first daemon's log")
			}
			if transitions := isp1LinkTransitions(t, restartHistory); len(transitions) != 0 {
				t.Fatalf("restart recorded link transitions for the unchanged isp1 interface: %q", transitions)
			}
		},
	)
}

func isp1LinkTransitions(t *testing.T, history []byte) []string {
	t.Helper()
	var transitions []string
	for line := range bytes.Lines(history) {
		var record struct {
			Message      string          `json:"msg"`
			ConnectionID string          `json:"connection_id"`
			Transition   json.RawMessage `json:"transition"`
		}
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("decode daemon log record: %v: %q", err, line)
		}
		if record.Message != "controller: interface transition" || record.ConnectionID != "isp1" {
			continue
		}
		var transition struct {
			Operation string
		}
		if err := json.Unmarshal(record.Transition, &transition); err != nil {
			t.Fatalf("decode isp1 interface transition: %v: %q", err, line)
		}
		if transition.Operation == "observe-link" {
			transitions = append(transitions, string(bytes.TrimSpace(line)))
		}
	}
	return transitions
}

const (
	ownedRuntimeChildEnv  = "MWAN_OWNED_RUNTIME_TEST_CHILD"
	ownedRuntimeBinaryEnv = "MWAN_OWNED_RUNTIME_TEST_BINARY"
)

func TestOwnedLinksDaemonRuntime(t *testing.T) {
	if os.Getenv(ownedRuntimeChildEnv) == "1" {
		runOwnedLinksDaemonRuntime(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("network and mount namespaces require root")
	}
	t.Parallel()
	binary := testenv.BuildTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^TestOwnedLinksDaemonRuntime$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), ownedRuntimeChildEnv+"=1", ownedRuntimeBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated owned-link daemon test: %v: %s", err, output)
	}
}

func runOwnedLinksDaemonRuntime(t *testing.T) {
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
		filepath.Join(root, "owned-links.json"),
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
	parentPeer := testenv.NewRuntimePeer(
		t,
		gateway,
		"ownphys0",
		"owned-peer",
		nil,
		nil,
		testenv.OwnedRuntimeParentMAC,
	)
	defer parentPeer.Namespace.Close()
	testenv.SetRuntimeNamespace(t, gateway)
	if err := netlink.LinkAdd(&netlink.Bridge{
		LinkAttrs: netlink.LinkAttrs{Name: "foreign-br"},
	}); err != nil {
		t.Fatal(err)
	}
	testenv.WriteOwnedRuntimeNetwork(t, networkDir, true, true)
	binary := os.Getenv(ownedRuntimeBinaryEnv)
	invalidConfigPath := filepath.Join(root, "invalid-config.toml")
	invalidConfig := "[daemon]\nrole = \"wan\"\n[wanconfig]\npublish = false\n"
	if err := os.WriteFile(invalidConfigPath, []byte(invalidConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	rejected := exec.Command(binary, "run", "--role", "wan")
	rejected.Env = append(os.Environ(), "MWAN_CONFIG="+invalidConfigPath)
	output, err := rejected.CombinedOutput()
	if err == nil || !bytes.Contains(output, []byte("state_file")) {
		t.Fatalf("missing owned-link state_file was not rejected: error=%v output=%s", err, output)
	}
	for _, name := range []string{"owned-br", "owned397", "owned398"} {
		if _, err := netlink.LinkByName(name); err == nil {
			t.Fatalf("startup rejection created %s", name)
		}
	}
	files, err := os.ReadDir(networkdDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("startup rejection wrote networkd files: %v", files)
	}
	first := testenv.StartRuntimeDaemon(t, binary, configPath, root, "owned-first")
	defer testenv.KillOwnedRuntimeDaemon(t, first)
	testenv.WaitRuntimeTable(t, first, "inet", "mwan_filter", 10*time.Second)
	bridge := testenv.WaitOwnedRuntimeLink(t, first, "owned-br", 10*time.Second)
	vlan := testenv.WaitOwnedRuntimeLink(t, first, "owned397", 10*time.Second)
	removable := testenv.WaitOwnedRuntimeLink(t, first, "owned398", 10*time.Second)
	parent, err := netlink.LinkByName("ownphys0")
	if err != nil {
		t.Fatal(err)
	}
	if bridge.Type() != "bridge" || vlan.Type() != "vlan" ||
		vlan.Attrs().ParentIndex != parent.Attrs().Index ||
		removable.Type() != "vlan" {
		t.Fatalf(
			"owned links have wrong topology: bridge=%+v vlan=%+v removable=%+v",
			bridge,
			vlan,
			removable,
		)
	}
	bridgeIndex, vlanIndex := bridge.Attrs().Index, vlan.Attrs().Index
	testenv.AssertOwnedRuntimeVLANPacket(t, gateway, parentPeer.Namespace, vlan)
	if err := netlink.LinkSetDown(vlan); err != nil {
		t.Fatal(err)
	}
	testenv.WaitOwnedRuntimeLink(t, first, "owned397", 10*time.Second)
	foreign, err := netlink.LinkByName("foreign-br")
	if err != nil {
		t.Fatal(err)
	}
	if foreign.Attrs().Flags&net.FlagUp != 0 {
		t.Fatal("owned reconciliation enabled the foreign bridge")
	}
	testenv.AssertRuntimeDaemonRunning(t, first)
	testenv.KillOwnedRuntimeDaemon(t, first)
	second := startOwnedRuntimeWithPendingReload(t, binary, root, []byte(config))
	defer testenv.KillOwnedRuntimeDaemon(t, second)
	testenv.WaitRuntimeTable(t, second, "inet", "mwan_filter", 10*time.Second)
	if got := testenv.WaitOwnedRuntimeLink(
		t,
		second,
		"owned-br",
		10*time.Second,
	); got.Attrs().Index != bridgeIndex {
		t.Fatalf("restart recreated bridge: index %d, want %d", got.Attrs().Index, bridgeIndex)
	}
	if got := testenv.WaitOwnedRuntimeLink(
		t,
		second,
		"owned397",
		10*time.Second,
	); got.Attrs().Index != vlanIndex {
		t.Fatalf("restart recreated VLAN: index %d, want %d", got.Attrs().Index, vlanIndex)
	}
	pid := second.Command.Process.Pid
	testenv.WaitStaticRuntimeLog(t, second, "controller: entering main loop")
	testenv.WriteOwnedRuntimeNetwork(t, networkDir, false, true)
	reloadRuntimeNetwork(t, second)
	testenv.WaitOwnedRuntimeAbsent(t, second, "owned398", 10*time.Second)
	for _, name := range []string{
		"owned-br",
		"owned397",
		"ownphys0",
		"foreign-br",
		"enmgmt0",
		"enmwanbr0",
	} {
		if _, err := netlink.LinkByName(name); err != nil {
			t.Fatalf("removing one child changed %s: %v", name, err)
		}
	}
	latePeer := testenv.NewRuntimePeer(
		t,
		gateway,
		"latephys0",
		"late-peer",
		nil,
		nil,
		testenv.OwnedRuntimeLateMAC,
	)
	defer latePeer.Namespace.Close()
	testenv.SetRuntimeNamespace(t, gateway)
	lateParent := testenv.WaitOwnedRuntimeLink(t, second, "latephys0", 10*time.Second)
	lateVLAN := testenv.WaitOwnedRuntimeLink(t, second, "late397", 10*time.Second)
	if lateVLAN.Attrs().ParentIndex != lateParent.Attrs().Index {
		t.Fatalf(
			"late VLAN parent index %d, want %d",
			lateVLAN.Attrs().ParentIndex,
			lateParent.Attrs().Index,
		)
	}
	testenv.WriteOwnedRuntimeNetwork(t, networkDir, true, true)
	reloadRuntimeNetwork(t, second)
	testenv.WaitOwnedRuntimeLink(t, second, "owned398", 10*time.Second)

	testenv.WriteOwnedRuntimeNetwork(t, networkDir, false, false)
	reloadRuntimeNetwork(t, second)
	for _, name := range []string{"owned-br", "owned397", "owned398", "late397"} {
		testenv.WaitOwnedRuntimeAbsent(t, second, name, 10*time.Second)
	}
	assertRuntimeDaemonPID(t, second, pid)
	for _, name := range []string{"ownphys0", "latephys0", "foreign-br", "enmgmt0", "enmwanbr0"} {
		if _, err := netlink.LinkByName(name); err != nil {
			t.Fatalf("removing final owned link changed %s: %v", name, err)
		}
	}
}

func startOwnedRuntimeWithPendingReload(t *testing.T, binary, root string, config []byte) *testenv.RuntimeDaemon {
	t.Helper()
	path := filepath.Join(root, "startup-config")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	daemon := testenv.StartRuntimeDaemon(t, binary, path, root, "owned-second")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENXIO) {
			testenv.AssertRuntimeDaemonRunning(t, daemon)
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}

		writer := os.NewFile(uintptr(fd), path)
		defer writer.Close()

		// Queue a reload while mwan-daemon waits to read its startup configuration.
		reloadRuntimeNetwork(t, daemon)
		if _, err := writer.Write(config); err != nil {
			t.Fatal(err)
		}

		return daemon
	}

	t.Fatalf("mwan did not open its startup configuration: %s", testenv.RuntimeLogTail(t, daemon, 30))
	return nil
}

func TestCombinedPathsDaemonRuntime(t *testing.T) {
	testenv.RunBGPRuntimeIsolated(t, runCombinedPathsDaemonRuntime)
}

func runCombinedPathsDaemonRuntime(t *testing.T, run *testenv.BgpRuntimeRun) {
	provider := testenv.CombinedDirectProvider()
	combined := &testenv.CombinedRun{
		Run:      run,
		Topology: testenv.BuildCombinedTopology(t, run, provider),
		Provider: provider,
	}
	combined.Network = testenv.WriteCombinedNetwork(t, run.NetworkDir, provider)
	testenv.CountCombinedConnectionAttempts(t, combined)
	started := time.Now()
	combined.Daemon = run.Start(t, "combined-first")
	testenv.WaitRuntimeTable(t, combined.Daemon, "inet", "mwan_filter", 10*time.Second)
	testenv.CombinedStartsWithoutPeers(t, combined, started)
	testenv.CombinedPeersStart(t, combined)
	testenv.CombinedRouteWithdrawal(t, combined)
	testenv.CombinedSessionLoss(t, combined)
	testenv.CombinedTunnelLoss(t, combined)
	testenv.CombinedUnderlayLoss(t, combined)
	testenv.CombinedSinglePaths(t, combined)
	testenv.CombinedOrdinaryFamilyLoss(t, combined)
	testenv.CombinedRestart(t, combined)
}
