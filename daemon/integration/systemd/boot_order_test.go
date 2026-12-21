//go:build systemd

package systemd_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/networkd"
	"goodkind.io/mwan/install"
)

func TestNetworkdOrderedDaemonStartup(t *testing.T) {
	requireSystemd(t)
	requireSystemdOutput(t, "systemctl", "start", "dbus", "systemd-udevd", "systemd-resolved")
	// Stop the activation socket before stopping networkd. Queued link events can restart it.
	requireSystemdOutput(t, "systemctl", "stop", "systemd-networkd.socket")
	requireSystemdOutput(t, "systemctl", "stop", "systemd-networkd")
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root, err := os.MkdirTemp("/run", "mwan-startup-")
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
	if err := os.RemoveAll("/var/lib/mwan"); err != nil {
		t.Fatal(err)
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
	testenv.SetRuntimeLoopback(t)
	management := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmgmt0",
		"startup-mgmt",
		[]string{"203.0.113.1/24"},
		[]string{"203.0.113.2/24"},
		"",
	)
	defer management.Namespace.Close()
	lan := testenv.NewRuntimePeer(
		t,
		gateway,
		"enmwanbr0",
		"startup-lan",
		[]string{"192.0.2.1/29"},
		[]string{"192.0.2.2/29"},
		"",
	)
	defer lan.Namespace.Close()
	provider := testenv.NewRuntimePeer(
		t,
		gateway,
		"enwebpass0",
		"startup-dns",
		nil,
		[]string{"10.52.1.2/24", "fd52:1::2/64"},
		"02:00:5e:52:10:01",
	)
	defer provider.Namespace.Close()
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	queries := startNetworkdResolverAuthority(t)
	testenv.SetRuntimeNamespace(t, gateway)
	binary := testenv.ProtocolTestBinary(t)
	if binary == "/usr/local/bin/mwan-daemon" {
		t.Fatal("selected executable must differ from the isolated service installation path")
	}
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
	configPath := filepath.Join(root, "config.toml")
	configuration := fmt.Sprintf(
		"[daemon]\nrole = \"wan\"\nreconcile_interval = \"1h\"\n[daemon.modules.links]\nstate_file = %q\n[daemon.modules.addresses]\nstate_file = %q\n[daemon.modules.autoconfiguration]\nstate_file = %q\n[api]\nsocket_path = \"\"\ntcp_addr = \"\"\n[wanconfig]\npublish = false\n",
		filepath.Join(root, "links.json"),
		filepath.Join(root, "addresses.json"),
		filepath.Join(root, "kernel.json"),
	)
	if err := os.WriteFile(configPath, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}
	installStartupDaemonUnit(t, configPath)
	t.Cleanup(func() {
		requireSystemdOutput(t, "systemctl", "stop", "systemd-networkd.socket")
		requireSystemdOutput(
			t,
			"systemctl",
			"stop",
			"mwan-daemon.service",
			"mwan-link-setup.service",
			"systemd-networkd",
		)
		for _, path := range []string{
			"/etc/systemd/system/mwan-link-setup.service",
			"/etc/systemd/system/mwan-daemon.service",
			"/etc/systemd/system/mwan-daemon.service.d",
			"/usr/local/bin/mwan-daemon",
		} {
			if err := os.RemoveAll(path); err != nil {
				t.Errorf("remove test dependency %s: %v", path, err)
			}
		}
		requireSystemdOutput(t, "systemctl", "daemon-reload")
	})
	defer func() {
		if t.Failed() {
			t.Log(
				requireSystemdOutput(
					t,
					"journalctl",
					"-u",
					"mwan-link-setup",
					"-u",
					"mwan-daemon",
					"-u",
					"systemd-networkd",
					"--no-pager",
					"-n",
					"80",
				),
			)
		}
	}()
	writeNetworkdResolverFixture(t, networkDir, "")
	// Render the files before any D-Bus activation of networkd.
	startLinkSetupUnit(t, unitDir)
	startOrderedDaemon(t, "start")
	stateDirectory, err := os.Stat("/var/lib/mwan")
	if err != nil {
		t.Fatal(err)
	}
	if !stateDirectory.IsDir() || stateDirectory.Mode().Perm() != 0o755 {
		t.Fatal(stateDirectory.Mode())
	}
	state := requireSystemdOutput(
		t,
		"systemctl",
		"show",
		"systemd-networkd",
		"--property=ActiveState",
		"--value",
	)
	if strings.TrimSpace(state) != "inactive" {
		t.Fatalf("cold startup activated networkd: %s", state)
	}
	assertStartupFirewall(t)
	requireSystemdOutput(t, "systemctl", "stop", "mwan-daemon")
	requireSystemdOutput(t, "systemctl", "start", "systemd-networkd")
	for index, address := range []string{"10.52.1.3", "10.52.1.4"} {
		writeStartupProviderAddress(t, networkDir, address)
		operation := "start"
		if index > 0 {
			operation = "restart"
		}
		startOrderedDaemon(t, operation)
		waitStartupProviderApplied(t, address)
		assertStartupFirewall(t)
		selected := requireSystemdOutput(t, "networkctl", "status", "enwebpass0", "--no-pager")
		if !strings.Contains(selected, "/etc/systemd/network/20-enwebpass0.network") {
			t.Fatalf("generated unit was not selected: %s", selected)
		}
		output := requireSystemdOutput(
			t,
			"resolvectl",
			"query",
			"--cache=no",
			"--interface=enwebpass0",
			"sensor",
		)
		if !strings.Contains(output, "10.52.1.99") || queries.Load() == 0 {
			t.Fatalf("real DNS query failed: %s; queries=%d", output, queries.Load())
		}
	}
	assertStartupNamingTransfer(t, networkDir, unitDir)
}

func assertStartupNamingTransfer(t *testing.T, networkDir, unitDir string) {
	t.Helper()
	foreign := filepath.Join(unitDir, "05-competing.link")
	content := "[Match]\nPermanentMACAddress=02:00:5e:52:20:01\n[Link]\nName=competing0\n"
	for _, competitor := range []string{"none", "foreign", "retained", "symlink"} {
		t.Run(
			"naming-"+competitor,
			func(t *testing.T) {
				writeStartupNamingConnection(t, networkDir, "networkd", competitor == "retained")
				startOrderedDaemon(t, "restart")
				// Reset the unit start counter between rejection cases.
				requireSystemdOutput(t, "systemctl", "reset-failed", "mwan-daemon")
				legacy := filepath.Join(unitDir, "20-ownedboot0.link")
				if _, err := os.Stat(legacy); err != nil {
					t.Fatalf("networkd naming file absent: %v", err)
				}
				if competitor == "foreign" {
					if err := os.WriteFile(foreign, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				if competitor == "symlink" {
					target := filepath.Join(networkDir, "marked-target.link")
					if err := os.WriteFile(
						target,
						[]byte(networkd.Marker+"\n"+content),
						0o644,
					); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(target, foreign); err != nil {
						t.Fatal(err)
					}
				}
				writeStartupNamingConnection(t, networkDir, "mwan", competitor == "retained")
				before := testenv.CheckedUnitDirectory(t, unitDir)
				if competitor != "none" {
					ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
					defer cancel()
					output, err := exec.CommandContext(
						ctx,
						"systemctl",
						"restart",
						"mwan-daemon",
					).CombinedOutput()
					if err == nil {
						t.Fatalf("competing naming file accepted: %s", output)
					}
					requireSystemdOutput(t, "systemctl", "stop", "mwan-daemon")
					if after := testenv.CheckedUnitDirectory(
						t,
						unitDir,
					); !reflect.DeepEqual(before, after) {
						t.Fatalf(
							"rejected naming transition changed unit files: before=%+v after=%+v",
							before,
							after,
						)
					}
					if competitor == "foreign" || competitor == "symlink" {
						if err := os.Remove(foreign); err != nil {
							t.Fatal(err)
						}
					}
					return
				}
				startOrderedDaemon(t, "restart")
				if _, err := os.Stat(legacy); !os.IsNotExist(err) {
					t.Fatalf("obsolete naming file remains: %v", err)
				}
				after := testenv.CheckedUnitDirectory(t, unitDir)
				ownedNames := 0
				for path, state := range after {
					if strings.HasPrefix(filepath.Base(path), "10-mwan-") &&
						strings.Contains(state.Content, "Name=ownedboot0\n") {
						ownedNames++
					}
				}
				if ownedNames != 1 {
					t.Fatalf("owned physical naming files=%d, want one", ownedNames)
				}
				for path, state := range before {
					if filepath.Base(path) == "20-ownedboot0.link" ||
						filepath.Base(path) == "20-ownedboot0.network" ||
						path == unitDir {
						continue
					}
					if after[path] != state {
						t.Fatalf("naming transfer changed unrelated file %s", path)
					}
				}
			},
		)
	}
}

func writeStartupNamingConnection(t *testing.T, directory, owner string, retained bool) {
	t.Helper()
	writeNetworkdResolverFixture(t, directory, "")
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
	var entries []json.RawMessage
	if err := json.Unmarshal(interfaces["interface"], &entries); err != nil {
		t.Fatal(err)
	}
	linkFiles := ""
	if owner == "networkd" {
		linkFiles = `,"goodkind-mwan-steering:link-files":"rendered"`
	}
	entries = append(
		entries,
		json.RawMessage(
			fmt.Sprintf(
				`{"name":"ownedboot0","type":"iana-if-type:other","goodkind-mwan-steering:connection-id":"ownedboot0","goodkind-mwan-steering:owner":%q,"goodkind-mwan-steering:link":{"match":{"hardware-address":"02:00:5e:52:20:01"}}%s}`,
				owner,
				linkFiles,
			),
		),
	)
	if retained {
		entries = append(
			entries,
			json.RawMessage(
				`{"name":"retainedboot0","type":"iana-if-type:other","goodkind-mwan-steering:owner":"networkd","goodkind-mwan-steering:link-files":"rendered","goodkind-mwan-steering:link":{"match":{"driver":"virtio_net"}}}`,
			),
		)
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

func installStartupDaemonUnit(t *testing.T, configPath string) {
	t.Helper()
	for _, file := range []struct{ source, destination string }{
		{"mwan-link-setup.service", "/etc/systemd/system/mwan-link-setup.service"},
		{"mwan-daemon.service", "/etc/systemd/system/mwan-daemon.service"},
	} {
		data, err := install.Read(file.source)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(file.destination), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file.destination, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Use a short fixture deadline to detect a startup deadlock.
	startupDropIn := fmt.Sprintf(
		"[Service]\nEnvironment=MWAN_CONFIG=%s\nTimeoutStartSec=8s\n",
		configPath,
	)
	dropInPath := "/etc/systemd/system/mwan-daemon.service.d/test.conf"
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, []byte(startupDropIn), 0o644); err != nil {
		t.Fatal(err)
	}
	requireSystemdOutput(t, "systemctl", "daemon-reload")
}

func parseSystemdProperties(output string) map[string]string {
	properties := make(map[string]string)
	for line := range strings.SplitSeq(output, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}

		properties[key] = value
	}

	return properties
}

func startLinkSetupUnit(t *testing.T, unitDir string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	output, err := exec.CommandContext(
		ctx,
		"systemctl",
		"start",
		"mwan-link-setup.service",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("mwan-link-setup.service startup failed: %v: %s", err, output)
	}

	raw := requireSystemdOutput(
		t,
		"systemctl",
		"show",
		"mwan-link-setup.service",
		"--property=ActiveState",
		"--property=SubState",
		"--property=Before",
	)
	properties := parseSystemdProperties(raw)
	beforeUnits := strings.Fields(properties["Before"])
	if properties["ActiveState"] != "active" ||
		properties["SubState"] != "exited" ||
		!slices.Contains(beforeUnits, "systemd-udev-trigger.service") ||
		!slices.Contains(beforeUnits, "systemd-networkd.service") {
		t.Fatalf("mwan-link-setup.service contract failed: %s", raw)
	}

	rendered := filepath.Join(unitDir, "20-enwebpass0.network")
	if _, err := os.Stat(rendered); err != nil {
		t.Fatalf("mwan-link-setup.service did not render %s: %v", rendered, err)
	}

	networkdState := requireSystemdOutput(
		t,
		"systemctl",
		"show",
		"systemd-networkd",
		"--property=ActiveState",
		"--value",
	)
	if strings.TrimSpace(networkdState) != "inactive" {
		t.Fatalf("mwan-link-setup.service activated systemd-networkd: %s", networkdState)
	}
}

func startOrderedDaemon(t *testing.T, operation string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	output, err := exec.CommandContext(
		ctx,
		"systemctl",
		operation,
		"mwan-daemon",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("ordered daemon startup failed: %v: %s", err, output)
	}

	raw := requireSystemdOutput(
		t,
		"systemctl",
		"show",
		"mwan-daemon",
		"--property=ActiveState",
		"--property=NRestarts",
		"--property=Type",
		"--property=After",
		"--property=Before",
	)
	properties := parseSystemdProperties(raw)
	afterUnits := strings.Fields(properties["After"])
	beforeUnits := strings.Fields(properties["Before"])
	if properties["ActiveState"] != "active" ||
		properties["NRestarts"] != "0" ||
		properties["Type"] != "notify" ||
		!slices.Contains(afterUnits, "mwan-link-setup.service") ||
		!slices.Contains(afterUnits, "ovs-vswitchd.service") ||
		!slices.Contains(beforeUnits, "systemd-networkd.service") ||
		slices.Contains(beforeUnits, "systemd-udev-trigger.service") {
		t.Fatalf("production daemon startup contract failed: %s", raw)
	}
}

func assertStartupFirewall(t *testing.T) {
	t.Helper()
	input := requireSystemdOutput(t, "nft", "list", "chain", "inet", "filter", "input")
	if !strings.Contains(input, "policy drop") || !strings.Contains(input, "enmgmt0") ||
		!strings.Contains(input, "dport 22") {
		t.Fatalf("protective management firewall absent: %s", input)
	}
}

func writeStartupProviderAddress(t *testing.T, directory, address string) {
	t.Helper()
	writeNetworkdResolverFixture(t, directory, "")
	path := filepath.Join(directory, "network.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = []byte(strings.ReplaceAll(string(data), `"10.52.1.1"`, fmt.Sprintf("%q", address)))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitStartupProviderApplied(t *testing.T, address string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		link, err := netlink.LinkByName("enwebpass0")
		if err != nil {
			t.Fatal(err)
		}
		addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, candidate := range addresses {
			found = found || candidate.IP.Equal(net.ParseIP(address))
		}
		servers, serverErr := systemdFixtureOutput("resolvectl", "dns", "enwebpass0")
		domains, domainErr := systemdFixtureOutput("resolvectl", "domain", "enwebpass0")
		if found && serverErr == nil && domainErr == nil &&
			strings.Contains(string(servers), "10.52.1.2 fd52:1::2") &&
			strings.Contains(string(domains), "networkd.test other.test") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("networkd did not apply address %s and typed DNS", address)
}

const (
	systemdImageMarker      = "/etc/mwan-systemd-test-image"
	systemdCommandTimeout   = 15 * time.Second
	systemdCommandWaitDelay = 2 * time.Second
)

func requireSystemd(t *testing.T) {
	t.Helper()
	marker, err := os.Lstat(systemdImageMarker)
	if err != nil {
		t.Fatalf("systemd tests require the dedicated image marker %s: %v", systemdImageMarker, err)
	}
	if !marker.Mode().IsRegular() {
		t.Fatalf("systemd test image marker %s must be a regular file", systemdImageMarker)
	}

	if os.Geteuid() != 0 {
		t.Fatal("systemd tests require root in the dedicated systemd test container")
	}

	initName, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		t.Fatalf("read systemd test container PID 1: %v", err)
	}
	if strings.TrimSpace(string(initName)) != "systemd" {
		t.Fatalf(
			"systemd tests require systemd as PID 1 in the dedicated test container, found %q",
			strings.TrimSpace(string(initName)),
		)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "systemctl", "show", "--property=Version", "--value")
	command.WaitDelay = systemdCommandWaitDelay
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("connect to systemd in the test container: %v: %s", err, output)
	}
}

func systemdFixtureOutput(name string, arguments ...string) ([]byte, error) {
	// Cleanup may run after the test context ends.
	ctx, cancel := context.WithTimeout(context.Background(), systemdCommandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, name, arguments...)
	command.WaitDelay = systemdCommandWaitDelay
	output, err := command.CombinedOutput()
	if ctx.Err() != nil {
		return output, fmt.Errorf("%s: %w", name, ctx.Err())
	}

	return output, err
}

func requireSystemdOutput(t *testing.T, name string, arguments ...string) string {
	t.Helper()
	output, err := systemdFixtureOutput(name, arguments...)
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, arguments, err, output)
	}

	return string(output)
}

func removeSystemdPeerLinks(t *testing.T, namespace netns.NsHandle, names []string) {
	t.Helper()
	handle, err := netlink.NewHandleAt(namespace)
	if err != nil {
		t.Errorf("open fixture network namespace for cleanup: %v", err)
		return
	}
	defer handle.Close()

	for _, name := range names {
		link, err := handle.LinkByName(name)
		if _, gone := errors.AsType[netlink.LinkNotFoundError](err); gone {
			continue
		}
		if err != nil {
			t.Errorf("find fixture link %s for cleanup: %v", name, err)
			continue
		}
		if err := handle.LinkDel(link); err != nil && !errors.Is(err, unix.ENODEV) {
			t.Errorf("remove fixture link %s: %v", name, err)
		}
	}
}
