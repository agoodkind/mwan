//go:build netns

package runtime_test

import (
	"bytes"
	"context"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/integration/internal/testenv"
	"goodkind.io/mwan/daemon/internal/ovsreport"
	"goodkind.io/mwan/daemon/internal/ovstest"
	"goodkind.io/mwan/daemon/networkload"
)

// Raw packet sockets on virtual Ethernet peers observe what a software OVS
// bridge forwards after mwan reloads the network document.
//
// IPv4 initially uses A. IPv6 initially uses B.
// A valid edit swaps the ports. A rejected bundle preserves that choice.
//
// Other assertions check software forwarding counters, the host firewall, and
// an independent flow that refers to the updated group.

const (
	ovsPacketRetry    = 25
	ovsReconcileWait  = 8 * time.Second
	ovsCommandTimeout = 10 * time.Second
	ovsTestBinaryEnv  = "MWAN_OVS_TEST_BINARY"
)

func runOVSTestCommand(t *testing.T, name string, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ovsCommandTimeout)
	defer cancel()

	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func runOVSPacketTest(t *testing.T, body func(*testing.T, *ovstest.Switch)) {
	t.Helper()

	if os.Getenv(ovsTestBinaryEnv) == "" {
		t.Setenv(ovsTestBinaryEnv, testenv.BuildTestBinary(t))
	}

	ovstest.Run(t, body)
}

func ovsMwanBinary(t *testing.T) string {
	t.Helper()

	if binary := os.Getenv(ovsTestBinaryEnv); binary != "" {
		return binary
	}

	return testenv.BuildTestBinary(t)
}

func TestOVSRuleUpdateMovesPackets(t *testing.T) {
	runOVSPacketTest(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			input := ovsPacketLink(t, "mwan-of-in", "mwan-peer-in")
			first := ovsPacketLink(t, "mwan-of-a", "mwan-peer-a")
			second := ovsPacketLink(t, "mwan-of-b", "mwan-peer-b")
			document, err := os.ReadFile("../../../networkload/testdata/ovs-openflow.json")
			if err != nil {
				t.Fatal(err)
			}

			configuration := strings.ReplaceAll(string(document), "/run/openvswitch/", ovs.Dir+"/")
			path := filepath.Join(t.TempDir(), "network.json")
			writeOVSPacketDocument(t, path, configuration)
			service := startOVSPacketService(t, path, 100*time.Millisecond)
			startPID := service.pid
			checkOVSIPPacket(t, input, first, second, layers.EthernetTypeIPv4, "initial IPv4")
			checkOVSIPPacket(t, input, second, first, layers.EthernetTypeIPv6, "initial IPv6")
			bridge := "unix:" + ovs.ManagementSocket("br-mwan-of")
			checkWeightedISPGroup(t, bridge)
			foreign := "cookie=0x4321,table=11,priority=10,actions=group:0x6d770011"
			if output, err := runOVSTestCommand(
				t,
				"ovs-ofctl",
				"-O",
				"OpenFlow15",
				"add-flow",
				bridge,
				foreign,
			); err != nil {
				t.Fatalf("add independent flow referencing mwan's group: %v: %s", err, output)
			}
			checkSoftwareRuleCounters(t, ovs, path)

			updated := updateOVSOutputAction(
				t,
				configuration,
				`flow.#(name=="forward-ipv4").action.#(id==1)`,
				"mwan-of-b",
			)
			updated = updateOVSOutputAction(
				t,
				updated,
				`group.#(id==17).bucket.#(id==0).action.#(id==1)`,
				"mwan-of-a",
			)
			writeOVSPacketDocument(t, path, updated)
			service.reload(t)
			checkOVSIPPacket(t, input, second, first, layers.EthernetTypeIPv4, "updated IPv4")
			checkOVSIPPacket(t, input, first, second, layers.EthernetTypeIPv6, "updated IPv6")
			output, err := runOVSTestCommand(
				t,
				"ovs-ofctl",
				"-O",
				"OpenFlow15",
				"dump-flows",
				bridge,
				"cookie=0x4321/-1,table=11",
			)
			if err != nil || !bytes.Contains(output, []byte("cookie=0x4321,")) {
				t.Fatalf(
					"group change removed an independently installed flow: %v: %s",
					err,
					output,
				)
			}
			checkOVSHostFirewall(t)

			// OVS rejects a group action when its group does not exist.
			rejected := strings.Replace(
				configuration,
				`"flow": [`,
				`"flow": [{
			"name": "missing-group", "priority": 1,
			"action": [{"id": 1, "name": "group", "argument": "65535"}]
		},`,
				1,
			)
			writeOVSPacketDocument(t, path, rejected)
			service.reload(t)
			waitForOVSBundleRejection(t, service.logs)
			checkOVSIPPacket(t, input, second, first, layers.EthernetTypeIPv4, "retained IPv4")
			checkOVSIPPacket(t, input, first, second, layers.EthernetTypeIPv6, "retained IPv6")

			writeOVSPacketDocument(t, path, configuration)
			service.reload(t)
			checkOVSIPPacket(t, input, first, second, layers.EthernetTypeIPv4, "restored IPv4")
			checkOVSIPPacket(t, input, second, first, layers.EthernetTypeIPv6, "restored IPv6")

			// Invalid OVS document on reload keeps installed rules and raises network_reload.
			invalid := strings.Replace(
				configuration,
				`"flow": [`,
				`"flow": [{
			"name": "unknown-wan-rule", "priority": 1, "connection": "unknown-wan",
			"action": [{"id": 1, "name": "output", "argument": "mwan-of-a"}]
		},`,
				1,
			)
			writeOVSPacketDocument(t, path, invalid)
			service.reload(t)
			waitForOVSLog(t, service.logs, "network_reload", "unknown WAN connection")
			checkOVSIPPacket(
				t,
				input,
				first,
				second,
				layers.EthernetTypeIPv4,
				"invalid reload IPv4",
			)
			checkOVSIPPacket(
				t,
				input,
				second,
				first,
				layers.EthernetTypeIPv6,
				"invalid reload IPv6",
			)

			// Removing the ovs container on reload fails with the restart error and keeps rules.
			kernelDoc, err := os.ReadFile("../../../yang/instances/network-min.json")
			if err != nil {
				t.Fatal(err)
			}
			writeOVSPacketDocument(t, path, string(kernelDoc))
			service.reload(t)
			waitForOVSLog(
				t,
				service.logs,
				"network_reload",
				"a dataplane change requires a restart of mwan-daemon",
			)
			checkOVSIPPacket(
				t,
				input,
				first,
				second,
				layers.EthernetTypeIPv4,
				"dataplane reload IPv4",
			)
			checkOVSIPPacket(
				t,
				input,
				second,
				first,
				layers.EthernetTypeIPv6,
				"dataplane reload IPv6",
			)

			// Reloading a valid port swap and restarting ovs-vswitchd restores the reloaded rules.
			writeOVSPacketDocument(t, path, updated)
			service.reload(t)
			checkOVSIPPacket(t, input, second, first, layers.EthernetTypeIPv4, "pre-restart IPv4")
			checkOVSIPPacket(t, input, first, second, layers.EthernetTypeIPv6, "pre-restart IPv6")
			ovs.StopSwitch(t)
			ovs.StartSwitch(t)
			checkOVSIPPacket(t, input, second, first, layers.EthernetTypeIPv4, "post-restart IPv4")
			checkOVSIPPacket(t, input, first, second, layers.EthernetTypeIPv6, "post-restart IPv6")

			if service.pid != startPID {
				t.Fatalf("mwan-daemon PID changed from %d to %d", startPID, service.pid)
			}
			if err := syscall.Kill(service.pid, 0); err != nil {
				t.Fatalf(
					"mwan-daemon PID %d is no longer running after reloads: %v",
					service.pid,
					err,
				)
			}
		},
	)
}

func updateOVSOutputAction(t *testing.T, document, selector, port string) string {
	t.Helper()
	const prefix = "ietf-interfaces:interfaces.goodkind-mwan-steering:ovs.openflow."
	action := gjson.Get(document, prefix+selector)
	if !action.Exists() || action.Get("name").String() != "output" {
		t.Fatalf("OVS fixture does not contain output action %s", selector)
	}

	path := action.Path(document)
	if path == "" {
		t.Fatalf("cannot locate OVS output action %s in fixture", selector)
	}

	updated, err := sjson.Set(document, path+".argument", port)
	if err != nil {
		t.Fatal(err)
	}

	return updated
}

func checkSoftwareRuleCounters(t *testing.T, ovs *ovstest.Switch, network string) {
	t.Helper()
	pid, err := os.ReadFile(filepath.Join(ovs.Dir, "ovs-vswitchd.pid"))
	if err != nil {
		t.Fatal(err)
	}
	control := filepath.Join(ovs.Dir, "ovs-vswitchd."+strings.TrimSpace(string(pid))+".ctl")
	ctx, cancel := context.WithTimeout(t.Context(), ovsCommandTimeout)
	defer cancel()
	settings, err := networkload.LoadOVS(network, "../../../yangpub/schema")
	if err != nil {
		t.Fatalf("load OVS settings: %v", err)
	}
	rules, err := ovsreport.Read(ctx, control, settings)
	if err != nil {
		t.Fatalf("read per-rule forwarding counters: %v", err)
	}
	expected := map[string]bool{
		"forward-ipv4":                 true,
		"forward-ipv6":                 true,
		"set-ipv4-source-and-continue": true,
	}
	for _, rule := range rules {
		if !expected[rule.Name] || rule.Forwarding != "software" {
			t.Fatalf("unexpected rule evidence: %+v", rules)
		}
		delete(expected, rule.Name)
	}
	if len(expected) > 0 {
		t.Fatalf("missing rule evidence: %v", expected)
	}
}

func checkWeightedISPGroup(t *testing.T, bridge string) {
	t.Helper()
	output, err := runOVSTestCommand(
		t,
		"ovs-ofctl",
		"-O",
		"OpenFlow15",
		"dump-groups",
		bridge,
		"1836515346",
	)
	if err != nil {
		t.Fatalf("read ISP select group: %v: %s", err, output)
	}
	group := string(output)
	if !strings.Contains(group, "type=select") || !strings.Contains(group, "weight:200,") ||
		!strings.Contains(group, "weight:100,") || strings.Contains(group, "selection_method") {
		t.Fatalf("unexpected ISP select group: %s", group)
	}
}

func checkOVSHostFirewall(t *testing.T) {
	t.Helper()
	output, err := runOVSTestCommand(t, "nft", "-n", "list", "chain", "inet", "filter", "input")
	if err != nil {
		t.Fatalf("read host firewall: %v: %s", err, output)
	}

	if !strings.Contains(string(output), "policy drop") {
		t.Fatalf("host input chain lacks a drop policy: %s", output)
	}
	for rule := range strings.Lines(string(output)) {
		if strings.Contains(rule, `iifname "mwan-of-b"`) &&
			strings.Contains(rule, "tcp dport 22 accept") {
			return
		}
	}
	t.Fatalf("host firewall lacks its configured management rule: %s", output)
}

func checkOVSIPPacket(
	t *testing.T,
	input int,
	selected int,
	other int,
	family layers.EthernetType,
	label string,
) {
	t.Helper()
	receiver := ovsPacketSocket(t, selected, uint16(family))
	sender := ovsPacketSocket(t, input, uint16(family))
	address := &unix.SockaddrLinklayer{
		Ifindex:  input,
		Protocol: bits.ReverseBytes16(uint16(family)),
	}
	marker := gopacket.Payload("mwan OVS " + label)
	packet := ovsIPFrame(t, family, 4444, marker)
	deadline := time.Now().Add(ovsReconcileWait)
	for time.Now().Before(deadline) {
		if err := unix.Sendto(sender, packet, 0, address); err != nil {
			t.Fatal(err)
		}
		if received := ovsPacketWithMarker(t, receiver, marker, ovsPacketRetry); received != nil {
			if network, ok := received.NetworkLayer().(*layers.IPv4); ok &&
				!network.SrcIP.Equal(net.IPv4(203, 0, 113, 45)) {
				t.Fatalf("OVS set IPv4 source to %s, want 203.0.113.45", network.SrcIP)
			}
			unselected := ovsPacketSocket(t, other, uint16(family))
			if err := unix.Sendto(sender, packet, 0, address); err != nil {
				t.Fatal(err)
			}
			if ovsPacketWithMarker(t, unselected, marker, ovsPacketRetry) != nil {
				t.Fatalf("%q packet arrived on both output ports", label)
			}
			return
		}
	}
	t.Fatalf("%q packet did not arrive on its configured output port", label)
}

func ovsPacketWithMarker(t *testing.T, receiver int, marker []byte, timeout int) gopacket.Packet {
	t.Helper()
	receive := []unix.PollFd{{Fd: int32(receiver), Events: unix.POLLIN}}
	var frame [1500]byte
	deadline := time.Now().Add(time.Duration(timeout) * time.Millisecond)
	for time.Now().Before(deadline) && pollOVSPackets(t, receive, timeout) != 0 {
		length, _, err := unix.Recvfrom(receiver, frame[:], 0)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(frame[:length], marker) {
			packet := gopacket.NewPacket(frame[:length], layers.LayerTypeEthernet, gopacket.Default)
			if err := packet.ErrorLayer(); err != nil {
				t.Fatalf("decode forwarded test packet: %v", err.Error())
			}
			return packet
		}
	}
	return nil
}

func ovsIPFrame(
	t *testing.T,
	family layers.EthernetType,
	sourcePort layers.UDPPort,
	marker gopacket.Payload,
) []byte {
	t.Helper()
	ethernet := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{2, 0, 0, 0, 0, 2},
		DstMAC:       net.HardwareAddr{2, 0, 0, 0, 0, 1},
		EthernetType: family,
	}
	// Give each UDP flow a different source address for OVS symmetric hashing.
	host := byte(sourcePort%126) + 1
	var ip interface {
		gopacket.NetworkLayer
		gopacket.SerializableLayer
	} = &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.IPv4(192, 0, 2, host),
		DstIP:    net.IPv4(192, 0, 2, 128),
	}
	if family == layers.EthernetTypeIPv6 {
		source := net.ParseIP("2001:db8:b01::")
		source[len(source)-1] = host
		ip = &layers.IPv6{
			Version:    6,
			HopLimit:   64,
			NextHeader: layers.IPProtocolUDP,
			SrcIP:      source,
			DstIP:      net.ParseIP("2001:db8:ffff::1"),
		}
	}
	udp := &layers.UDP{SrcPort: sourcePort, DstPort: 5555}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	packet := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(packet, options, ethernet, ip, udp, marker); err != nil {
		t.Fatal(err)
	}
	return packet.Bytes()
}

func waitForOVSBundleRejection(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(ovsReconcileWait)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte("OpenFlow bundle")) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("mwan-daemon did not report an OpenFlow bundle rejection")
}

func waitForOVSLog(t *testing.T, path string, want ...string) {
	t.Helper()
	deadline := time.NewTimer(ovsReconcileWait)
	defer deadline.Stop()
	poll := time.NewTicker(15 * time.Millisecond)
	defer poll.Stop()

	for {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		matched := true
		for _, fragment := range want {
			if !bytes.Contains(data, []byte(fragment)) {
				matched = false

				break
			}
		}

		if matched {
			return
		}

		select {
		case <-deadline.C:
			t.Fatalf("mwan-daemon log did not contain %q:\n%s", want, data)
		case <-poll.C:
		}
	}
}

func writeOVSPacketDocument(t *testing.T, path, configuration string) {
	t.Helper()

	pending := path + ".new"
	if err := os.WriteFile(pending, []byte(configuration), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Rename(pending, path); err != nil {
		t.Fatal(err)
	}
}

type ovsPacketService struct {
	pid    int
	config string
	logs   string
	reload func(*testing.T)
	stop   func()
}

func startOVSPacketService(
	t *testing.T,
	networkPath string,
	interval time.Duration,
) ovsPacketService {
	t.Helper()

	return launchOVSPacketService(t, networkPath, writeOVSPacketConfig(t, interval, ""))
}

func writeOVSPacketConfig(t *testing.T, interval time.Duration, extra string) string {
	t.Helper()
	root := t.TempDir()
	configPath := filepath.Join(root, "config.toml")
	configuration := fmt.Sprintf(
		`[daemon]
reconcile_interval = %q
lease_directory = %q
[daemon.modules.links]
state_file = %q
[daemon.modules.addresses]
state_file = %q
[daemon.modules.autoconfiguration]
state_file = %q
[daemon.modules.health]
state_file = %q
`,
		interval.String(),
		root,
		filepath.Join(root, "links.json"),
		filepath.Join(root, "addresses.json"),
		filepath.Join(root, "policy.json"),
		filepath.Join(root, "health.state"),
	)
	if !strings.Contains(extra, "[api]") {
		configuration += fmt.Sprintf(
			"[api]\nsocket_path = %q\ntcp_addr = \"\"\n",
			filepath.Join(root, "daemon.sock"),
		)
	}
	if err := os.WriteFile(configPath, []byte(configuration+extra), 0o600); err != nil {
		t.Fatal(err)
	}

	return configPath
}

func launchOVSPacketService(t *testing.T, networkPath, configPath string) ovsPacketService {
	t.Helper()
	logs, err := os.CreateTemp(t.TempDir(), "mwan-daemon.log")
	if err != nil {
		t.Fatal(err)
	}

	command := exec.CommandContext(
		t.Context(),
		ovsMwanBinary(t),
		"run",
		"--role",
		"wan",
		"--config",
		configPath,
		"--network",
		networkPath,
		"--schema-dir",
		"../../../yangpub/schema",
	)
	command.Stdout, command.Stderr = logs, logs
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}

	reload := func(reloadTest *testing.T) {
		reloadTest.Helper()
		if err := command.Process.Signal(syscall.SIGHUP); err != nil {
			reloadTest.Fatalf("send SIGHUP to mwan-daemon: %v", err)
		}
	}

	stop := sync.OnceFunc(func() {
		_ = command.Process.Signal(unix.SIGTERM)
		_ = command.Wait()
		_ = logs.Close()
	})
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			data, err := os.ReadFile(logs.Name())
			if err != nil {
				t.Error(err)
			} else {
				t.Logf("interface manager log:\n%s", data)
			}
		}
	})

	return ovsPacketService{
		pid:    command.Process.Pid,
		config: configPath,
		logs:   logs.Name(),
		reload: reload,
		stop:   stop,
	}
}

func ovsPacketLink(t *testing.T, iface, peerName string) int {
	t.Helper()

	link := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: iface}, PeerName: peerName}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatalf("create test port %s: %v", iface, err)
	}

	t.Cleanup(func() {
		if err := netlink.LinkDel(link); err != nil {
			t.Errorf("remove test port %s: %v", iface, err)
		}
	})

	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}

	for _, device := range []netlink.Link{link, peer} {
		if err := netlink.LinkSetUp(device); err != nil {
			t.Fatal(err)
		}
	}

	return peer.Attrs().Index
}

func ovsPacketSocket(t *testing.T, interfaceIndex int, etherType uint16) int {
	t.Helper()

	protocol := bits.ReverseBytes16(etherType)
	socket, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK, int(protocol))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := unix.Close(socket); err != nil {
			t.Error(err)
		}
	})

	if err := unix.Bind(
		socket,
		&unix.SockaddrLinklayer{Ifindex: interfaceIndex, Protocol: protocol},
	); err != nil {
		t.Fatal(err)
	}

	return socket
}

func pollOVSPackets(t *testing.T, pending []unix.PollFd, timeout int) int {
	t.Helper()

	for {
		ready, err := unix.Poll(pending, timeout)
		switch err {
		case unix.EINTR:
			continue
		case nil:
			return ready
		default:
			t.Fatal(err)
		}
	}
}

// These UDP exchanges check when OVS remembers the WAN that received a
// request. An IPv4 request from WAN B normally receives its reply on WAN A.
// If WAN A is down when the request arrives, later replies for that connection
// use WAN B after recovery.

func checkIncomingOVSMemory(
	t *testing.T,
	bridge string,
	lan int,
	wans [2]int,
) {
	t.Helper()
	probeTargets := [2]string{firstTarget, secondTarget}
	for _, tc := range []struct {
		name   string
		client string
		server string
		wan    int
	}{
		{"IPv4 request on WAN B", "203.0.113.33", "192.0.2.44:8053", 1},
		{"IPv6 request on WAN A", "2001:db8:3::33", "[2001:db8:4::44]:8053", 0},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				client := netip.MustParseAddr(tc.client)
				server := netip.MustParseAddrPort(tc.server)
				family := layers.EthernetTypeIPv6
				if client.Is4() {
					family = layers.EthernetTypeIPv4
				}
				checkPacket := func(sender, receiver int, tuple packetTuple, label string) {
					t.Helper()
					if got := sendReceiveUDP(t, sender, receiver, tuple, label); got != tuple {
						t.Fatalf("%s: received %v, want %v", label, got, tuple)
					}
				}
				request := func(port uint16, label string) packetTuple {
					t.Helper()
					tuple := packetTuple{netip.AddrPortFrom(client, port), server}
					checkPacket(wans[tc.wan], lan, tuple, label)
					return tuple.reply()
				}
				reply := func(selected int, tuple packetTuple, label string) {
					t.Helper()
					unselected := ovsPacketSocket(t, wans[1-selected], uint16(family))
					checkPacket(lan, wans[selected], tuple, label)
					if ovsPacketWithMarker(t, unselected, []byte(label), ovsPacketRetry) != nil {
						t.Fatalf("%s also appeared on the other WAN", label)
					}
				}

				// Unmarked replies use the other WAN in this configuration. A reply
				// on the incoming WAN therefore demonstrates a saved connection mark.
				other := 1 - tc.wan
				before := request(34001, "incoming before outage")
				reply(other, before, "reply before outage")

				changeOVSBlockedProbe(t, "add", probeTargets[other])
				remembered := func() packetTuple {
					defer changeOVSBlockedProbe(t, "delete", probeTargets[other])
					var active [2]bool
					active[tc.wan] = true
					waitForOVSHealth(t, bridge, active)
					tuple := request(34002, "incoming during outage")
					reply(tc.wan, tuple, "reply during outage")
					return tuple
				}()
				waitForOVSHealth(t, bridge, [2]bool{true, true})
				reply(tc.wan, remembered, "reply after recovery")
				fresh := request(34003, "incoming after recovery")
				reply(other, fresh, "new reply after recovery")
			},
		)
	}
}

// These UDP exchanges check the egress WAN for connections that start on the
// LAN. When WAN A recovers, an existing connection keeps using WAN B and a
// new connection to the same server uses WAN A.

func checkOutgoingOVSMemory(t *testing.T, bridge string, lan int, wans [2]int) {
	t.Helper()
	for _, test := range []struct {
		name   string
		client string
		server string
	}{
		{"IPv4", "192.0.2.54", "203.0.113.53:8054"},
		{"IPv6", "2001:db8:4::54", "[2001:db8:3::53]:8054"},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				client := netip.MustParseAddr(test.client)
				server := netip.MustParseAddrPort(test.server)
				original := packetTuple{netip.AddrPortFrom(client, 35001), server}
				changeOVSBlockedProbe(t, "add", firstTarget)
				func() {
					defer changeOVSBlockedProbe(t, "delete", firstTarget)
					waitForOVSHealth(t, bridge, [2]bool{false, true})
					checkOVSUDPEgress(t, lan, wans, 1, original, "LAN request during outage")
					reply := original.reply()
					if got := sendReceiveUDP(
						t,
						wans[1],
						lan,
						reply,
						"WAN reply during outage",
					); got != reply {
						t.Fatalf("LAN received %v, want reply %v", got, reply)
					}
				}()

				waitForOVSHealth(t, bridge, [2]bool{true, true})
				checkOVSUDPEgress(
					t,
					lan,
					wans,
					1,
					original,
					"established LAN request after recovery",
				)
				fresh := packetTuple{netip.AddrPortFrom(client, 35002), server}
				checkOVSUDPEgress(t, lan, wans, 0, fresh, "new LAN request after recovery")
			},
		)
	}
}

func checkOVSUDPEgress(
	t *testing.T,
	lan int,
	wans [2]int,
	selected int,
	tuple packetTuple,
	label string,
) {
	t.Helper()
	var receivers [2]unix.PollFd
	family := uint16(tuple.ethernetType())
	for index, output := range wans {
		socket := ovsPacketSocket(t, output, family)
		receivers[index] = unix.PollFd{Fd: int32(socket), Events: unix.POLLIN}
	}
	sendOVSUDP(t, lan, tuple, label)

	marker := []byte(label)
	var received, expected [2]int
	expected[selected] = 1
	deadline := time.Now().Add(2 * time.Second)
	for remaining := time.Until(deadline); remaining > 0; remaining = time.Until(deadline) {
		if pollOVSPackets(t, receivers[:], int(remaining.Milliseconds())+1) == 0 {
			break
		}
		for index, receiver := range receivers {
			if receiver.Revents&unix.POLLIN == 0 {
				continue
			}
			got, ok := readOVSUDPTuple(t, int(receiver.Fd), marker)
			if !ok {
				continue
			}
			if got != tuple {
				t.Fatalf("%s on WAN %d: received %v, want %v", label, index+1, got, tuple)
			}
			received[index]++
			if received[index] > expected[index] {
				t.Fatalf(
					"%s: received %v packets on WAN A and WAN B, want %v",
					label,
					received,
					expected,
				)
			}
			deadline = time.Now().Add(time.Duration(ovsPacketRetry) * time.Millisecond)
		}
	}
	if received != expected {
		t.Fatalf("%s: received %v packets on WAN A and WAN B, want %v", label, received, expected)
	}
}
