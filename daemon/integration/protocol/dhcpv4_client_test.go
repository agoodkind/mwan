//go:build protocol

package protocol_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

// These tests verify end-to-end DHCPv4 acquisition, classless static routes,
// T2 rebinding, NAK recovery, lease expiry, and rejected lease recovery inside
// isolated network namespaces with Kea DHCPv4 servers.
//
// For example, TestOwnedDHCPv4RebindDaemonRuntime acquires a 1-hour lease from
// 198.51.100.2, stops that server, starts a second Kea server on 198.51.100.3,
// and advances the fake clock to T1 and T2 to verify rebinding before expiry.

const (
	dhcpv4RuntimeChildEnv  = "MWAN_DHCPV4_RUNTIME_TEST_CHILD"
	dhcpv4RuntimeBinaryEnv = "MWAN_DHCPV4_RUNTIME_TEST_BINARY"
)

func TestOwnedDHCPv4DaemonRuntime(t *testing.T) {
	testOwnedDHCPv4DaemonRuntime(t, false, false, false, false)
}

func TestOwnedDHCPv4ClasslessDaemonRuntime(t *testing.T) {
	testOwnedDHCPv4DaemonRuntime(t, true, false, false, false)
}

func TestOwnedDHCPv4RebindDaemonRuntime(t *testing.T) {
	testOwnedDHCPv4DaemonRuntime(t, true, true, false, false)
}

func TestOwnedDHCPv4NAKDaemonRuntime(t *testing.T) {
	testOwnedDHCPv4DaemonRuntime(t, true, true, true, false)
}

func TestOwnedDHCPv4RejectedRecoveryRuntime(t *testing.T) {
	testOwnedDHCPv4DaemonRuntime(t, false, false, false, true)
}

func testOwnedDHCPv4DaemonRuntime(
	t *testing.T,
	classless bool,
	recoverAtT2 bool,
	replaceAddress bool,
	rejectedRecovery bool,
) {
	t.Helper()
	if configPath := os.Getenv(dhcpFakeClockDaemonConfigEnv); configPath != "" {
		runDHCPFakeClockDaemon(t, configPath)
		return
	}
	if os.Getenv(dhcpv4RuntimeChildEnv) == "1" {
		runOwnedDHCPv4DaemonRuntime(t, classless, recoverAtT2, replaceAddress, rejectedRecovery)
		return
	}
	t.Parallel()
	binary := testenv.ProtocolTestBinary(t)
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: uintptr(unix.CLONE_NEWNET | unix.CLONE_NEWNS),
	}
	child.Env = append(os.Environ(), dhcpv4RuntimeChildEnv+"=1", dhcpv4RuntimeBinaryEnv+"="+binary)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated DHCPv4 daemon test: %v: %s", err, output)
	}
}

func runOwnedDHCPv4DaemonRuntime(
	t *testing.T,
	classless bool,
	recoverAtT2 bool,
	replaceAddress bool,
	rejectedRecovery bool,
) {
	testenv.MountPrivateRuntimeDirectories(t)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	gateway, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	root := t.TempDir()
	configPath := prepareDHCPv4WAN(t, root, true, true)
	leaseDirectory := filepath.Join(root, "leases")
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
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
		[]string{"192.0.2.1/29"},
		[]string{"192.0.2.2/29"},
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
	testenv.ConfigureRuntimeLink(t, "wan-vlan", []string{"198.51.100.2/24"})
	leaseSeconds := 3600
	timers := testenv.DHCPv4KeaTimers{RenewSeconds: 1800, RebindSeconds: 3150}
	if rejectedRecovery {
		leaseSeconds = 40
		timers = testenv.DHCPv4KeaTimers{RenewSeconds: 0, RebindSeconds: 0}
	}
	service := testenv.StartDHCPv4RuntimeKeaWithTimers(
		t,
		root,
		classless,
		leaseSeconds,
		timers,
		"198.51.100.2",
		"198.51.100.100",
		true,
	)
	serviceRunning := true
	defer func() {
		if serviceRunning {
			testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
		}
	}()
	testenv.SetRuntimeNamespace(t, gateway)
	testenv.AddRuntimeRoute(t, gateway, downstream.Namespace, "198.51.100.0/24", "192.0.2.1")
	testenv.AddRuntimeRoute(t, gateway, provider.Namespace, "192.0.2.0/29", "198.51.100.100")
	runTimeout := 45 * time.Second
	if rejectedRecovery {
		runTimeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	testenv.WithPrivateRepository(
		t,
		ctx,
		slog.Default(),
		filepath.Join(root, "repository"),
		func(reader yangpub.Publisher) {
			read := func() string {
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
			var (
				daemon    *testenv.RuntimeDaemon
				fakeClock *fakeClockClient
			)
			if rejectedRecovery {
				daemon = testenv.StartRuntimeDaemon(
					t,
					os.Getenv(dhcpv4RuntimeBinaryEnv),
					configPath,
					root,
					"dhcpv4",
				)
			} else {
				daemon, fakeClock = startDHCPFakeClockDaemon(t, root, configPath, 0)
			}
			defer func() { testenv.StopRuntimeDaemon(t, daemon) }()
			prefix := "198.51.100.100/24"
			if classless {
				prefix = "198.51.100.100/32"
			}
			testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", prefix, true)
			testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", "198.51.100.2", 20, true)
			if classless {
				waitDHCPv4RuntimeOnLinkRoute(t, daemon, "198.51.100.2", true)
			}
			testenv.WaitRuntimeOwnershipRead(t, daemon, read, `"kind":"dhcpv4"`)
			testenv.WaitRuntimeOwnershipRead(t, daemon, read, `"valid-until":`)
			if rejectedRecovery {
				wanLeaseDirectory := filepath.Join(leaseDirectory, "wan")
				waitDHCPRecoveryRecord(t, daemon, wanLeaseDirectory, leaseSeconds)
				testenv.StopRuntimeDaemon(t, daemon)
				entries, err := os.ReadDir(wanLeaseDirectory)
				if err != nil || len(entries) != 1 {
					t.Fatalf("saved WAN lease count: entries=%v err=%v", entries, err)
				}
				if err := os.WriteFile(
					filepath.Join(wanLeaseDirectory, entries[0].Name()),
					[]byte("corrupt saved lease"),
					0o600,
				); err != nil {
					t.Fatal(err)
				}
				testenv.SetRuntimeNamespace(t, provider.Namespace)
				testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
				serviceRunning = false
				testenv.SetRuntimeNamespace(t, gateway)
				daemon = testenv.StartRuntimeDaemon(
					t,
					os.Getenv(dhcpv4RuntimeBinaryEnv),
					configPath,
					root,
					"dhcpv4-rejected",
				)
				testenv.WaitRuntimeOwnershipRead(
					t,
					daemon,
					read,
					`"acquisition":"recovery-rejected"`,
				)
				testenv.WaitRuntimeOwnershipRead(t, daemon, read, `"lease-persistence":"rejected"`)
				testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", prefix, false)
				testenv.SetRuntimeNamespace(t, provider.Namespace)
				service = testenv.StartDHCPv4RuntimeKea(
					t,
					root,
					false,
					leaseSeconds,
					"198.51.100.2",
					"198.51.100.100",
					false,
				)
				serviceRunning = true
				testenv.SetRuntimeNamespace(t, gateway)
				deadline := time.Now().Add(30 * time.Second)
				for time.Now().Before(deadline) {
					link, err := netlink.LinkByName("enatt0")
					if err != nil {
						t.Fatal(err)
					}
					addresses, err := netlink.AddrList(link, unix.AF_INET)
					if err != nil {
						t.Fatal(err)
					}
					if slices.ContainsFunc(
						addresses,
						func(address netlink.Addr) bool { return address.IPNet.String() == prefix },
					) {
						break
					}
					testenv.AssertRuntimeDaemonRunning(t, daemon)
					time.Sleep(50 * time.Millisecond)
				}
				testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", prefix, true)
				testenv.WaitRuntimeOwnershipRead(t, daemon, read, `"lease-persistence":"saved"`)
				testenv.WaitRuntimeOwnershipRead(t, daemon, read, `"acquisition":"bound"`)
				return
			}
			served := read()
			index := strings.Index(served, `"valid-until":"`)
			if index < 0 {
				t.Fatal("DHCPv4 assignment has no valid-until timestamp")
			}
			validUntil, found := strings.CutPrefix(served[index:], `"valid-until":"`)
			if !found {
				t.Fatal("DHCPv4 assignment has no valid-until timestamp")
			}
			value, _, found := strings.Cut(validUntil, `"`)
			if !found {
				t.Fatal("DHCPv4 valid-until timestamp is unterminated")
			}
			initialExpiry, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				t.Fatal(err)
			}
			testenv.WaitRuntimeTCP(
				t,
				daemon,
				gateway,
				provider.Namespace,
				downstream.Namespace,
				"tcp4",
				"198.51.100.2:30522",
				"192.0.2.2:0",
				time.Now().Add(15*time.Second),
			)
			testenv.SetRuntimeNamespace(t, provider.Namespace)
			testenv.StopProtocolServices(t, []testenv.ProtocolService{service})
			serviceRunning = false
			testenv.SetRuntimeNamespace(t, gateway)

			fakeClock.WaitForTimer(t, 10*time.Second)
			t1Deadline := initialExpiry.Add(-30 * time.Minute)
			fakeClock.Set(t, t1Deadline)
			waitDHCPv4RuntimeState(t, daemon, "state=RENEWING", 10*time.Second)
			t2Deadline := initialExpiry.Add(-450 * time.Second)

			if recoverAtT2 {
				testenv.SetRuntimeNamespace(t, provider.Namespace)
				link, err := netlink.LinkByName("wan-vlan")
				if err != nil {
					t.Fatal(err)
				}
				address, err := netlink.ParseAddr("198.51.100.3/24")
				if err != nil {
					t.Fatal(err)
				}
				if err := netlink.AddrAdd(link, address); err != nil {
					t.Fatal(err)
				}
				reserved := "198.51.100.100"
				if replaceAddress {
					reserved = "198.51.100.101"
				}
				initialKeaLog := filepath.Join(root, "kea-dhcp4-initial.log")
				if err := os.Rename(service.LogPath, initialKeaLog); err != nil {
					t.Fatalf("preserve initial Kea log: %v", err)
				}
				service = testenv.StartDHCPv4RuntimeKea(
					t,
					root,
					classless,
					leaseSeconds,
					"198.51.100.3",
					reserved,
					false,
				)
				serviceRunning = true
				testenv.SetRuntimeNamespace(t, gateway)
				defer logDHCPv4RebindFailure(t, daemon, service, gateway, root, initialKeaLog, initialExpiry)
				fakeClock.Set(t, t2Deadline)
				if replaceAddress {
					waitDHCPv4RuntimeState(t, daemon, `"type":"NAK"`, 10*time.Second)
					testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", prefix, false)
					if !fakeClock.Now(t).Before(initialExpiry) {
						t.Fatal("DHCPv4 NAK withdrew the old lease only after expiry")
					}
					prefix = "198.51.100.101/32"
					testenv.SetRuntimeNamespace(t, provider.Namespace)
					_, destination, err := net.ParseCIDR("192.0.2.0/29")
					if err != nil {
						t.Fatal(err)
					}
					if err := netlink.RouteReplace(&netlink.Route{
						Dst: destination,
						Gw:  net.ParseIP("198.51.100.101"),
					}); err != nil {
						t.Fatal(err)
					}
					testenv.SetRuntimeNamespace(t, gateway)
					testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", prefix, true)
					testenv.WaitRuntimeOwnershipRead(t, daemon, read, "198.51.100.101/32")
				}
				testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", "198.51.100.3", 20, true)
				waitDHCPv4RuntimeState(t, daemon, "state=REBINDING", 10*time.Second)
				if !fakeClock.Now(t).Before(initialExpiry) {
					t.Fatalf("changed DHCPv4 route appeared after the original lease expired at %s", initialExpiry)
				}
				testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", "198.51.100.2", 20, false)
				waitDHCPv4RuntimeOnLinkRoute(t, daemon, "198.51.100.3", true)
				waitDHCPv4RuntimeOnLinkRoute(t, daemon, "198.51.100.2", false)
				testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", prefix, true)
				testenv.WaitRuntimeTCP(
					t,
					daemon,
					gateway,
					provider.Namespace,
					downstream.Namespace,
					"tcp4",
					"198.51.100.2:30524",
					"192.0.2.2:0",
					time.Now().Add(15*time.Second),
				)
				return
			}
			fakeClock.Set(t, t2Deadline)
			waitDHCPv4RuntimeState(t, daemon, "state=REBINDING", 10*time.Second)
			fakeClock.Set(t, initialExpiry)
			waitDHCPv4RuntimeState(t, daemon, "state=EXPIRED", 10*time.Second)
			testenv.WaitStaticRuntimeAddress(t, daemon, "enatt0", prefix, false)
			testenv.WaitStaticRuntimeRoute(t, daemon, "ipv4", "198.51.100.2", 20, false)
			if classless {
				waitDHCPv4RuntimeOnLinkRoute(t, daemon, "198.51.100.2", false)
			}
			logContent := testenv.RuntimeDaemonLog(t, daemon)
			for _, state := range []string{"state=RENEWING", "state=REBINDING", "state=EXPIRED"} {
				if !strings.Contains(logContent, state) {
					t.Fatalf(
						"DHCPv4 %s transition absent: %s",
						state,
						testenv.RuntimeLogTail(t, daemon, 30),
					)
				}
			}
			testenv.AssertRuntimeTCP(
				t,
				provider.Namespace,
				downstream.Namespace,
				"tcp4",
				"198.51.100.2:30523",
				"192.0.2.2:0",
				false,
			)
			testenv.SetRuntimeNamespace(t, gateway)
			testenv.AssertRuntimeDaemonRunning(t, daemon)
		},
	)
}

func writeDHCPv4RuntimeNetwork(t *testing.T, directory string) {
	t.Helper()
	writeDHCPv4WANNetwork(t, directory, true)
}

func writeDHCPv4WANNetwork(t *testing.T, directory string, enabled bool) {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("..", "..", "yang", "instances", "network-min.json"))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(fixture, &document); err != nil {
		t.Fatal(err)
	}
	var interfaces map[string]json.RawMessage
	if err := json.Unmarshal(document["ietf-interfaces:interfaces"], &interfaces); err != nil {
		t.Fatal(err)
	}
	testenv.RemoveRuntimeSteeringPolicies(t, interfaces)
	dhcpOptions := ""
	if enabled {
		dhcpOptions = `,"goodkind-mwan-steering:route-metric":20,"goodkind-mwan-steering:dhcpv4":{"client-id":"hex:01aabb","use-dns":false,"use-routes":true}`
	}

	owned := fmt.Sprintf(
		`{"name":"enatt0","type":"iana-if-type:l2vlan","enabled":true,"goodkind-mwan-steering:connection-id":"att","goodkind-mwan-steering:owner":"mwan","goodkind-mwan-steering:link":{"vlan":{"parent":"wan-under","id":101}},"ietf-ip:ipv4":{"goodkind-mwan-steering:dhcp":%t%s,"goodkind-mwan-steering:translation":{"mode":"native"}},"goodkind-mwan-steering:wan":{"name":"att","table-id":100,"fw-mark":1,"fw-mark-prio":100,"from-prio":55},"goodkind-mwan-steering:steering":{"tier":0,"weight":1}}`,
		enabled,
		dhcpOptions,
	)
	interfaces["interface"] = json.RawMessage(
		`[` + owned + `,{"name":"wan-under","type":"iana-if-type:ethernetCsmacd"},{"name":"enmwanbr0","type":"iana-if-type:other"},{"name":"enmgmt0","type":"iana-if-type:other"}]`,
	)
	document["ietf-interfaces:interfaces"], err = json.Marshal(interfaces)
	if err != nil {
		t.Fatal(err)
	}
	output, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "network.json"), output, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitDHCPv4RuntimeOnLinkRoute(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	gateway string,
	present bool,
) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		routes, err := netlink.RouteListFiltered(
			unix.AF_INET,
			&netlink.Route{Table: unix.RT_TABLE_MAIN},
			netlink.RT_FILTER_TABLE,
		)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, route := range routes {
			if route.Dst != nil && route.Dst.String() == gateway+"/32" && route.Priority == 20 &&
				route.Protocol == netif.OwnedStaticRouteProtocol && (route.Gw == nil || route.Gw.Equal(
				net.IPv4zero,
			)) {
				found = true
			}
		}
		if found == present {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf(
		"on-link route present=%t not observed: %s",
		present,
		testenv.RuntimeLogTail(t, daemon, 40),
	)
}

func waitDHCPv4RuntimeState(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	state string,
	timeout time.Duration,
) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(testenv.RuntimeDaemonLog(t, daemon), state) {
			return
		}
		testenv.AssertRuntimeDaemonRunning(t, daemon)
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("DHCPv4 %s transition absent: %s", state, testenv.RuntimeLogTail(t, daemon, 30))
}

func prepareDHCPv4WAN(t *testing.T, root string, enabled, publish bool) string {
	t.Helper()
	networkDir := filepath.Join(root, "mwan")
	networkdDir := filepath.Join(root, "networkd")
	stateDir := filepath.Join(root, "mwan-state")
	leaseDir := filepath.Join(root, "leases")
	for _, directory := range []string{networkDir, networkdDir, stateDir, leaseDir} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	schemaDir, err := filepath.Abs(filepath.Join("..", "..", "yangpub", "schema"))
	if err != nil {
		t.Fatal(err)
	}
	testenv.BindStartupDirectory(t, networkDir, "/etc/mwan")
	testenv.BindStartupDirectory(t, networkdDir, "/etc/systemd/network")
	testenv.BindStartupDirectory(t, stateDir, "/var/lib/mwan")
	testenv.BindStartupDirectory(t, schemaDir, "/usr/local/share/wanconfig/yang")
	writeDHCPv4WANNetwork(t, networkDir, enabled)
	configPath := filepath.Join(root, "config.toml")
	config := fmt.Sprintf(
		`[daemon]
role = "wan"
reconcile_interval = "1h"
lease_directory = %q
[daemon.modules.links]
state_file = %q
[daemon.modules.addresses]
state_file = %q
[daemon.modules.autoconfiguration]
state_file = %q
[api]
socket_path = ""
tcp_addr = ""
[wanconfig]
publish = %t
`,
		leaseDir,
		filepath.Join(root, "owned-links.json"),
		filepath.Join(root, "owned-addresses.json"),
		filepath.Join(root, "kernel-policy.json"),
		publish,
	)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

func newDHCPv4WANProvider(
	t *testing.T,
	gateway netns.NsHandle,
	address string,
) testenv.RuntimePeer {
	t.Helper()
	provider := testenv.NewRuntimePeer(t, gateway, "wan-under", "wan-host", nil, nil, "")
	testenv.SetRuntimeNamespace(t, provider.Namespace)
	parent, err := netlink.LinkByName("wan-host")
	if err != nil {
		t.Fatal(err)
	}
	dhcpOwnedAddLink(
		t,
		&netlink.Vlan{
			LinkAttrs: netlink.LinkAttrs{Name: "wan-vlan", ParentIndex: parent.Attrs().Index},
			VlanId:    101,
		},
	)
	testenv.ConfigureRuntimeLink(t, "wan-vlan", []string{address})
	testenv.SetRuntimeNamespace(t, gateway)
	return provider
}

func TestOwnedDHCPv4UnrelatedBridgePortFlapDoesNotVerifyLease(t *testing.T) {
	if !dhcpAcquireBackoffIsolated(t) {
		return
	}

	gateway := dhcpReconnectGateway(t)
	reconnect := startDHCPOwnedRuntime(t, gateway)
	guest := testenv.NewRuntimePeer(t, reconnect.bridge, "guest0", "guest-peer", nil, nil, "")
	t.Cleanup(func() { _ = guest.Namespace.Close() })
	bridge, err := netlink.LinkByName("br0")
	if err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetHardwareAddr(bridge, bridge.Attrs().HardwareAddr); err != nil {
		t.Fatal(err)
	}

	port, err := netlink.LinkByName("guest0")
	if err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetMaster(port, bridge); err != nil {
		t.Fatal(err)
	}

	waitDHCPv4RuntimeState(t, reconnect.daemon, `"to":"healthy"`, dhcpReconnectVerifyWait)
	time.Sleep(2 * time.Second)
	packetsBefore := len(reconnect.snapshot())
	if err := netlink.LinkSetDown(port); err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetUp(port); err != nil {
		t.Fatal(err)
	}

	testenv.SetRuntimeNamespace(t, gateway)
	time.Sleep(3 * time.Second)
	testenv.AssertRuntimeDaemonRunning(t, reconnect.daemon)
	packetsAfter := reconnect.snapshot()
	if unexpected := packetsAfter[packetsBefore:]; len(unexpected) != 0 {
		var relevant []string
		for line := range strings.SplitSeq(testenv.RuntimeDaemonLog(t, reconnect.daemon), "\n") {
			if strings.Contains(line, "dhcp:") ||
				strings.Contains(line, "monitor:") ||
				strings.Contains(line, "links:") {
				relevant = append(relevant, line)
			}
		}

		t.Fatalf(
			"Guest bridge port flap caused the client to send %d DHCP packets: %+v\n"+
				"Relevant daemon log:\n%s\nDaemon log tail:\n%s",
			len(unexpected),
			unexpected,
			strings.Join(relevant, "\n"),
			testenv.RuntimeLogTail(t, reconnect.daemon, 30),
		)
	}
}

func logDHCPv4RebindFailure(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	service testenv.ProtocolService,
	gateway netns.NsHandle,
	root string,
	initialKeaLog string,
	initialExpiry time.Time,
) {
	t.Helper()
	if !t.Failed() {
		return
	}
	t.Logf("DHCPv4 failure state observed_at=%s original_lease_expiry=%s",
		time.Now().UTC().Format(time.RFC3339Nano), initialExpiry.UTC().Format(time.RFC3339Nano))
	if err := netns.Set(gateway); err != nil {
		t.Logf("inspect gateway network namespace: %v", err)
	} else {
		logDHCPv4RebindKernelState(t)
	}
	leaseDirectory := filepath.Join(root, "leases", "wan")
	entries, err := os.ReadDir(leaseDirectory)
	t.Logf("WAN lease directory entries=%v err=%v", entries, err)
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".json" {
			logDHCPv4RebindFile(t, filepath.Join(leaseDirectory, entry.Name()))
		}
	}
	for _, journal := range []string{"owned-links.json", "owned-addresses.json", "kernel-policy.json"} {
		logDHCPv4RebindFile(t, filepath.Join(root, journal))
	}
	logDHCPv4RebindFile(t, "/var/lib/kea/leases4.csv")
	logDHCPv4RebindFile(t, initialKeaLog)
	logDHCPv4RebindFile(t, service.LogPath)
	logDHCPv4RebindFile(t, daemon.LogPath)
}

func logDHCPv4RebindKernelState(t *testing.T) {
	t.Helper()
	link, err := netlink.LinkByName("enatt0")
	if err != nil {
		t.Logf("enatt0 lookup: %v", err)
	} else {
		attributes := link.Attrs()
		addresses, err := netlink.AddrList(link, netlink.FAMILY_ALL)
		t.Logf("enatt0 index=%d alias=%q flags=%s addresses=%v err=%v",
			attributes.Index, attributes.Alias, attributes.Flags, addresses, err)
	}
	for _, table := range []int{unix.RT_TABLE_MAIN, 100} {
		routes, err := netlink.RouteListFiltered(
			netlink.FAMILY_V4, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE,
		)
		t.Logf("IPv4 table %d routes=%v err=%v", table, routes, err)
		for _, route := range routes {
			t.Logf("IPv4 table %d route destination=%v gateway=%v index=%d metric=%d scope=%d protocol=%d",
				table, route.Dst, route.Gw, route.LinkIndex, route.Priority, route.Scope, route.Protocol)
		}
	}
}

func logDHCPv4RebindFile(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	t.Logf("%s read error=%v\n%s", path, err, data)
}
