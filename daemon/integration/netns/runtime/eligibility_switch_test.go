//go:build netns

package runtime_test

import (
	"bytes"
	"context"
	"fmt"
	"math/bits"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/ovstest"
	"goodkind.io/mwan/daemon/networkload"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Two virtual WANs share a software OVS bridge with a LAN input.
//
//	hc-client -> br-hc -> hc-peer-a or hc-peer-b
//
// An nftables filter blocks individual probes to change WAN health. Test cases
// check switch rules and receive IPv4 and IPv6 packets after failure and
// recovery. A separate scenario samples IPv6 delivery while mwan restarts.

const (
	firstTarget  = "198.51.100.1"
	secondTarget = "203.0.113.1"
)

func prepareOVSHealthNetwork(t *testing.T) (int, [2]int, string) {
	t.Helper()
	input := ovsPacketLink(t, "hc-in", "hc-client")
	outputs := [2]int{ovsPacketLink(t, "hc-a", "hc-peer-a"), ovsPacketLink(t, "hc-b", "hc-peer-b")}
	addOVSProbeAddress(t, "hc-a", firstTarget)
	addOVSProbeAddress(t, "hc-b", secondTarget)
	ovsProbeFilter(t, "-f", "testdata/ovs-health.nft")
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if output, err := exec.CommandContext(
			cleanupCtx,
			"nft",
			"delete",
			"table",
			"ip",
			"ovs_health_test",
		).CombinedOutput(); err != nil {
			t.Errorf("remove probe filter: %v: %s", err, output)
		}
	})
	document, err := os.ReadFile("testdata/ovs-health.json")
	if err != nil {
		t.Fatal(err)
	}
	return input, outputs, string(document)
}

func TestOVSHealthConditions(t *testing.T) {
	runOVSPacketTest(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			input, outputs, document := prepareOVSHealthNetwork(t)
			config := strings.ReplaceAll(document, "/run/openvswitch/", ovs.Dir+"/")
			path := filepath.Join(t.TempDir(), "network.json")
			writeOVSPacketDocument(t, path, config)
			service := startOVSPacketService(t, path, time.Hour)
			bridge := "unix:" + ovs.ManagementSocket("br-hc")
			t.Run(
				"incoming connection memory",
				func(t *testing.T) {
					waitForOVSHealth(t, bridge, [2]bool{true, true})
					checkIncomingOVSMemory(t, bridge, input, outputs)
				},
			)
			t.Run(
				"LAN connection memory",
				func(t *testing.T) {
					checkOutgoingOVSMemory(t, bridge, input, outputs)
				},
			)
			scenarios := []struct {
				name   string
				change string
				target string
				active [2]bool
			}{
				{"both healthy", "", "", [2]bool{true, true}},
				{"first failed", "add", firstTarget, [2]bool{false, true}},
				{"both failed", "add", secondTarget, [2]bool{false, false}},
				{"first recovered", "delete", firstTarget, [2]bool{true, false}},
				{"both recovered", "delete", secondTarget, [2]bool{true, true}},
			}
			for index, scenario := range scenarios {
				if scenario.change != "" {
					changeOVSBlockedProbe(t, scenario.change, scenario.target)
				}
				waitForOVSHealth(t, bridge, scenario.active)
				firstPort := layers.UDPPort(20000 + 256*index)
				checkOVSHealthPackets(
					t,
					input,
					outputs,
					layers.EthernetTypeIPv4,
					firstPort,
					scenario.active,
					scenario.name,
				)
				checkOVSHealthPackets(
					t,
					input,
					outputs,
					layers.EthernetTypeIPv6,
					firstPort,
					scenario.active,
					scenario.name,
				)
			}

			changeOVSBlockedProbe(t, "add", secondTarget)
			waitForOVSHealth(t, bridge, [2]bool{true, false})
			stream := startOVSRestartTraffic(t, input, outputs[0])
			started := stream.sample(t)
			service.stop()
			stoppedAt := stream.received.Load()
			whileStopped := stream.sample(t) - stoppedAt
			changeOVSBlockedProbe(t, "add", firstTarget)
			config = strings.ReplaceAll(config, `"failure-threshold": 1`, `"failure-threshold": 6`)
			config = strings.Replace(
				config,
				`"flow": [`,
				`"flow": [
          {"name":"restart-witness","priority":321,
           "match":[{"field":"eth_type","value":"34997"}],
           "action":[{"id":1,"name":"output","argument":"hc-b"}]},`,
				1,
			)
			writeOVSPacketDocument(t, path, config)
			launchOVSPacketService(t, path, service.config)
			waitForOVSRestartFlow(t, bridge)
			statePath := filepath.Join(filepath.Dir(service.config), "health.state")
			checkOVSProbeState(t, statePath, "unknown", "unknown")
			waitForOVSHealth(t, bridge, [2]bool{true, false})
			unknownAt := stream.received.Load()
			startedUnknown := time.Now()
			whileUnknown := stream.sample(t) - unknownAt
			checkOVSProbeState(t, statePath, "unknown", "unknown")
			unknownDuration := time.Since(startedUnknown)
			changeOVSBlockedProbe(t, "delete", firstTarget)
			checkOVSProbeState(t, statePath, "healthy", "unhealthy")
			waitForOVSHealth(t, bridge, [2]bool{true, false})
			stream.stop()
			t.Logf(
				"restart: sent %d IPv6 packets, received %d on hc-a, %d before shutdown, %d while stopped, %d in %s of confirmed unknown health",
				stream.sent,
				stream.received.Load(),
				started,
				whileStopped,
				whileUnknown,
				unknownDuration,
			)
		},
	)
}

func ovsProbeFilter(t *testing.T, args ...string) {
	t.Helper()
	if output, err := runOVSTestCommand(t, "nft", args...); err != nil {
		t.Fatalf("nft %v: %v: %s", args, err, output)
	}
}

func changeOVSBlockedProbe(t *testing.T, change, target string) {
	t.Helper()
	ovsProbeFilter(t, change, "element", "ip", "ovs_health_test", "blocked", "{", target, "}")
}

func addOVSProbeAddress(t *testing.T, name, ip string) {
	t.Helper()
	device, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	address, err := netlink.ParseAddr(ip + "/32")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(device, address); err != nil {
		t.Fatal(err)
	}
}

func waitForOVSHealth(t *testing.T, bridge string, active [2]bool) {
	t.Helper()
	query := func(args ...string) (string, error) {
		output, err := runOVSTestCommand(
			t,
			"ovs-ofctl",
			append([]string{"-O", "OpenFlow15"}, args...)...,
		)
		return string(output), err
	}
	var groups, flows string
	deadline := time.Now().Add(ovsReconcileWait)
	for time.Now().Before(deadline) {
		var err error
		groups, err = query("dump-groups", bridge)
		if err == nil && strings.Contains(groups, "type=select") &&
			strings.Contains(groups, "bucket_id:1,") == active[0] &&
			strings.Contains(groups, "bucket_id:2,") == active[1] &&
			strings.Contains(groups, "bucket_id:4,") == active[0] &&
			strings.Contains(groups, "bucket_id:5,") == !active[0] {
			flows, err = query("dump-flows", bridge, "table=0,ipv6")
			if err == nil && strings.Contains(flows, "priority=100,") == active[0] &&
				strings.Contains(flows, "priority=90,") == !active[0] {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("OVS did not apply health %v: groups=%s flows=%s", active, groups, flows)
}

func checkOVSHealthPackets(
	t *testing.T,
	input int,
	outputs [2]int,
	family layers.EthernetType,
	firstPort layers.UDPPort,
	active [2]bool,
	label string,
) {
	t.Helper()
	const count = 64
	var receivers []unix.PollFd
	for _, output := range outputs {
		socket := ovsPacketSocket(t, output, uint16(family))
		receivers = append(receivers, unix.PollFd{Fd: int32(socket), Events: unix.POLLIN})
	}
	sender := ovsPacketSocket(t, input, uint16(family))
	destination := &unix.SockaddrLinklayer{
		Ifindex:  input,
		Protocol: bits.ReverseBytes16(uint16(family)),
	}
	marker := gopacket.Payload(fmt.Sprintf("mwan: %s %s", family, label))
	for index := range count {
		frame := ovsIPFrame(t, family, firstPort+layers.UDPPort(index), marker)
		if err := unix.Sendto(sender, frame, 0, destination); err != nil {
			t.Fatal(err)
		}
	}

	var seen [count]bool
	var received [2]int
	var frame [1500]byte
	deadline := time.Now().Add(2 * time.Second)
	pollMillis := 50
	for time.Now().Before(deadline) {
		if (active[0] || active[1]) && received[0]+received[1] == count {
			break
		}

		ready := pollOVSPackets(t, receivers, pollMillis)
		if ready == 0 {
			if (!active[0] && !active[1]) || received[0]+received[1] == count {
				break
			}
			continue
		}
		for index, socket := range receivers {
			if socket.Revents&unix.POLLIN == 0 {
				continue
			}
			length, _, err := unix.Recvfrom(int(socket.Fd), frame[:], 0)
			if err != nil {
				t.Fatal(err)
			}
			packet := gopacket.NewPacket(frame[:length], layers.LayerTypeEthernet, gopacket.Default)
			udp, ok := packet.TransportLayer().(*layers.UDP)
			if !ok || !bytes.Equal(udp.Payload, marker) {
				continue
			}
			sequence := int(udp.SrcPort) - int(firstPort)
			if sequence < 0 || sequence >= count || seen[sequence] {
				t.Fatalf(
					"%s %s received duplicate or unexpected flow on UDP source port %d",
					label,
					family,
					udp.SrcPort,
				)
			}
			seen[sequence] = true
			received[index]++
		}
	}
	for index, enabled := range active {
		if (received[index] > 0) != enabled {
			t.Fatalf("%s %s: active outputs %v, packet counts %v", label, family, active, received)
		}
	}
	if (active[0] || active[1]) && received[0]+received[1] != count {
		t.Fatalf("%s %s forwarded %v of %d flows", label, family, received, count)
	}
	t.Logf(
		"%s %s: sent %d flows, received %d on hc-a and %d on hc-b",
		label,
		family,
		count,
		received[0],
		received[1],
	)
}

// The client and server exchange packets directly over OVS. OVS sends oversized
// packets to the Linux router. Its route uses ptb0, a dummy link
// with the configured tunnel MTU. Only the router can send an MTU error.

func TestOVSPathMTU(t *testing.T) {
	for _, limit := range []int{1450, 1500} {
		t.Run(
			strconv.Itoa(limit),
			func(t *testing.T) {
				ovstest.Run(
					t,
					func(t *testing.T, sw *ovstest.Switch) {
						checkPathMTU(t, sw, limit)
					},
				)
			},
		)
	}
}

func checkPathMTU(t *testing.T, sw *ovstest.Switch, limit int) {
	t.Helper()
	ip := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	for _, ns := range []string{"mtu-client", "mtu-server"} {
		ip("netns", "add", ns)
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if out, err := exec.CommandContext(
				cleanupCtx,
				"ip",
				"netns",
				"delete",
				ns,
			).CombinedOutput(); err != nil {
				t.Errorf("remove %s: %v: %s", ns, err, out)
			}
		})
	}
	ovsPacketLink(t, "lan", "client")
	ovsPacketLink(t, "wan", "server")
	ip("link", "set", "client", "netns", "mtu-client")
	ip("link", "set", "server", "netns", "mtu-server")
	ip("link", "add", "ptb0", "type", "dummy")
	ip("link", "set", "ptb0", "mtu", strconv.Itoa(limit), "up")

	fixture, err := os.ReadFile("testdata/ovs-path-mtu.json")
	if err != nil {
		t.Fatal(err)
	}
	config := strings.NewReplacer(
		"/run/openvswitch/",
		sw.Dir+"/",
		"1450",
		strconv.Itoa(limit),
	).Replace(
		string(fixture),
	)
	path := filepath.Join(t.TempDir(), "network.json")
	writeOVSPacketDocument(t, path, config)
	settings, err := networkload.LoadOVS(path, "../../../yangpub/schema")
	if err != nil {
		t.Fatal(err)
	}
	if err := ovs.Setup(t.Context(), settings, nil); err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{"ipv4/ip_forward", "ipv6/conf/all/forwarding"} {
		if err := os.WriteFile("/proc/sys/net/"+key, []byte("1"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const clientMAC = "02:00:00:00:01:01"
	const serverMAC = "02:00:00:00:01:02"
	ip("link", "set", "router", "address", "02:00:00:00:01:03", "up")
	ip("-n", "mtu-client", "link", "set", "client", "address", clientMAC, "up")
	ip("-n", "mtu-server", "link", "set", "server", "address", serverMAC, "up")

	for _, target := range []struct {
		client, server, gateway, prefix string
		headers                         int
		diagnostic                      string
	}{
		{"192.0.2.1", "192.0.2.2", "192.0.2.3", "/24", 28, "Frag needed and DF set (mtu = "},
		{"2001:db8::1", "2001:db8::2", "2001:db8::3", "/64", 48, "Packet too big: mtu="},
	} {
		ip("-n", "mtu-client", "addr", "add", target.client+target.prefix, "dev", "client", "nodad")
		ip("-n", "mtu-server", "addr", "add", target.server+target.prefix, "dev", "server", "nodad")
		ip("addr", "add", target.gateway+target.prefix, "dev", "router", "nodad")
		ip("route", "add", target.server, "dev", "ptb0")
		ip(
			"-n",
			"mtu-client",
			"neigh",
			"replace",
			target.server,
			"lladdr",
			serverMAC,
			"nud",
			"permanent",
			"dev",
			"client",
		)
		ip(
			"-n",
			"mtu-server",
			"neigh",
			"replace",
			target.client,
			"lladdr",
			clientMAC,
			"nud",
			"permanent",
			"dev",
			"server",
		)
		ip(
			"neigh",
			"replace",
			target.client,
			"lladdr",
			clientMAC,
			"nud",
			"permanent",
			"dev",
			"router",
		)

		ping := func(size int) (string, error) {
			out, err := runOVSTestCommand(
				t,
				"ip",
				"netns",
				"exec",
				"mtu-client",
				"ping",
				"-n",
				"-c",
				"1",
				"-W",
				"2",
				"-M",
				"do",
				"-s",
				strconv.Itoa(size-target.headers),
				target.server,
			)
			return string(out), err
		}
		if limit < 1500 {
			output, err := ping(limit + 1)
			if err == nil || !strings.Contains(output, "From "+target.gateway) ||
				!strings.Contains(output, target.diagnostic+strconv.Itoa(limit)) {
				t.Fatalf("expected MTU %d from %s: %v: %s", limit, target.gateway, err, output)
			}
		}
		if output, err := ping(limit); err != nil ||
			!strings.Contains(output, "bytes from "+target.server) {
			t.Fatalf("%d-byte echo to %s: %v: %s", limit, target.server, err, output)
		}
	}
}

// The WAN daemon must withdraw readiness when ovs-vswitchd exits and restore
// forwarding when it restarts. OVSDB, the daemon, and WAN health stay active
// throughout the test. A foreign rule distinguishes a restart from retained state.

func TestOVSRestartRecovery(t *testing.T) {
	runOVSPacketTest(
		t,
		func(t *testing.T, ovs *ovstest.Switch) {
			input, outputs, document := prepareOVSHealthNetwork(t)
			bridge := "unix:" + ovs.ManagementSocket("br-hc")
			path := filepath.Join(ovs.Dir, "network.json")
			writeOVSPacketDocument(
				t,
				path,
				strings.ReplaceAll(document, "/run/openvswitch/", ovs.Dir+"/"),
			)
			run := func(name string, args ...string) string {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("%s %v: %v: %s", name, args, err, output)
				}

				return string(output)
			}

			changeOVSBlockedProbe(t, "add", firstTarget)
			readiness := filepath.Join(ovs.Dir, "daemon.sock")
			extra := fmt.Sprintf(
				`[bgp]
enabled = true
[api]
socket_path = %q
`,
				readiness,
			)
			service := launchOVSPacketService(t, path, writeOVSPacketConfig(t, time.Hour, extra))
			state := filepath.Join(filepath.Dir(service.config), "health.state")
			before := [2]bool{false, true}
			waitForOVSHealth(t, bridge, before)
			checkOVSProbeState(t, state, "unhealthy", "healthy")
			waitForOVSReadiness(t, readiness, true)
			checkOVSHealthPackets(
				t,
				input,
				outputs,
				layers.EthernetTypeIPv4,
				22000,
				before,
				"before OVS restart",
			)

			// A flow outside the network document distinguishes restored rules from retained rules.
			const cookie = "cookie=0x4321"
			run(
				"ovs-ofctl",
				"-O",
				"OpenFlow15",
				"add-flow",
				bridge,
				cookie+",table=11,priority=10,actions=drop",
			)
			hasForeignFlow := func() bool {
				return strings.Contains(
					run("ovs-ofctl", "-O", "OpenFlow15", "dump-flows", bridge, cookie+"/-1"),
					cookie+",",
				)
			}
			if !hasForeignFlow() {
				t.Fatal("OVS did not install the independent flow before restart")
			}

			ovs.StopSwitch(t)
			waitForOVSReadiness(t, readiness, false)
			ovs.StartSwitch(t)
			waitForOVSReadiness(t, readiness, true)
			checkOVSProbeState(t, state, "unhealthy", "healthy")
			waitForOVSHealth(t, bridge, before)
			if hasForeignFlow() {
				t.Fatal("OVS retained the independent flow after restart")
			}

			checkOVSHealthPackets(
				t,
				input,
				outputs,
				layers.EthernetTypeIPv4,
				23000,
				before,
				"after OVS restart",
			)
			checkOVSHealthPackets(
				t,
				input,
				outputs,
				layers.EthernetTypeIPv6,
				24000,
				before,
				"after OVS restart",
			)
			ovs.StopSwitch(t)
			ovs.StopDatabase(t)
			changeOVSBlockedProbe(t, "add", secondTarget)
			changeOVSBlockedProbe(t, "delete", firstTarget)
			checkOVSProbeState(t, state, "healthy", "unhealthy")
			ovs.StartDatabase(t)
			ovs.StartSwitch(t)
			after := [2]bool{true, false}
			waitForOVSHealth(t, bridge, after)
			checkOVSHealthPackets(
				t,
				input,
				outputs,
				layers.EthernetTypeIPv4,
				25000,
				after,
				"after OVSDB and switch restart",
			)
			checkOVSHealthPackets(
				t,
				input,
				outputs,
				layers.EthernetTypeIPv6,
				26000,
				after,
				"after OVSDB and switch restart",
			)

			// Verify fast back-to-back switch restart recovery without waiting for disconnect.
			run(
				"ovs-ofctl",
				"-O",
				"OpenFlow15",
				"add-flow",
				bridge,
				cookie+",table=11,priority=10,actions=drop",
			)
			ovs.StopSwitch(t)
			ovs.StartSwitch(t)
			waitForOVSHealth(t, bridge, after)
			waitForOVSReadiness(t, readiness, true)
			if hasForeignFlow() {
				t.Fatal("OVS retained the independent flow after fast back-to-back restart")
			}

			checkOVSHealthPackets(
				t,
				input,
				outputs,
				layers.EthernetTypeIPv4,
				27000,
				after,
				"after fast back-to-back OVS restart",
			)
			service.stop()
		},
	)
}

func waitForOVSReadiness(t *testing.T, socket string, ready bool) {
	t.Helper()
	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		ipv4Ready, ipv6Ready, err := readOVSForwardingStatus(t.Context(), socket)
		if err == nil && ipv4Ready == ready && !ipv6Ready {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf(
				"readiness IPv4=%t IPv6=%t error=%v, want %t/false",
				ipv4Ready,
				ipv6Ready,
				err,
				ready,
			)
		case <-poll.C:
		}
	}
}

func readOVSForwardingStatus(ctx context.Context, socket string) (bool, bool, error) {
	conn, err := grpc.NewClient(
		"unix://"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = conn.Close() }()

	callCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	resp, err := mwanv1.NewMwanDaemonClient(conn).GetForwardingStatus(
		callCtx,
		&mwanv1.GetForwardingStatusRequest{},
	)
	if err != nil {
		return false, false, err
	}

	return resp.GetIpv4() == mwanv1.ForwardingState_FORWARDING_STATE_UP,
		resp.GetIpv6() == mwanv1.ForwardingState_FORWARDING_STATE_UP,
		nil
}
