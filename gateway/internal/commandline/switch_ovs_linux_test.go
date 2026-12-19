//go:build linux && netns

package commandline_test

// The WAN daemon must withdraw readiness when ovs-vswitchd exits and restore
// forwarding when it restarts. OVSDB, the daemon, and WAN health stay active
// throughout the test. A foreign rule distinguishes a restart from retained state.

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"

	"goodkind.io/mwan/gateway/internal/forwardingready"
	"goodkind.io/mwan/gateway/internal/ovstest"
)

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
			readiness := filepath.Join(ovs.Dir, "ready.sock")
			extra := fmt.Sprintf(
				`[bgp]
enabled = true
[bgp.forwarding_readiness]
socket_path = %q
poll_interval_milliseconds = 25
read_timeout_milliseconds = 500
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
		state, err := forwardingready.Read(t.Context(), socket, 500*time.Millisecond)
		if err == nil && state.IPv4 == ready && !state.IPv6 {
			return
		}
		select {
		case <-deadline.C:
			t.Fatalf(
				"readiness IPv4=%t IPv6=%t error=%v, want %t/false",
				state.IPv4,
				state.IPv6,
				err,
				ready,
			)
		case <-poll.C:
		}
	}
}
