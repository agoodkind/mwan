//go:build netns

package runtime_test

// Sending SIGHUP to a running mwan-daemon process reloads WAN health probe
// targets in place on both OVS and Linux kernel dataplanes without restarting
// the daemon process.
//
// Example:
//
//	wan-a probes blocked 198.51.100.1 -> GetStatus reports wan-a unhealthy
//	SIGHUP updates wan-a to 198.51.100.2 -> same PID reports wan-a healthy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

func TestHealthReloadSIGHUPOVSAndKernelDataplanes(t *testing.T) {
	t.Run(
		"ovs dataplane",
		func(t *testing.T) {
			runOVSPacketTest(
				t,
				func(t *testing.T, ovs *ovstest.Switch) {
					const reloadedTarget = "198.51.100.2"

					_, _, document := prepareOVSHealthNetwork(t)
					addOVSProbeAddress(t, "hc-a", reloadedTarget)
					path := filepath.Join(ovs.Dir, "network.json")
					doc := strings.ReplaceAll(document, "/run/openvswitch/", ovs.Dir+"/")
					writeOVSPacketDocument(t, path, doc)

					service := launchOVSPacketService(
						t,
						path,
						writeOVSPacketConfig(t, time.Hour, ""),
					)
					socket := filepath.Join(filepath.Dir(service.config), "daemon.sock")
					startPID := service.pid
					startTime := readProcStartTime(t, startPID)

					// Block firstTarget so wan-a starts unhealthy while wan-b is healthy.
					changeOVSBlockedProbe(t, "add", firstTarget)
					waitHealthLogTransition(t, service.logs, "wan-a", "unhealthy", ovsReconcileWait)
					waitProviderHealth(t, socket, "wan-a", false, ovsReconcileWait)
					waitProviderHealth(t, socket, "wan-b", true, ovsReconcileWait)

					// SIGHUP replaces wan-a's probe target with reloadedTarget (reachable on hc-a) without restart.
					updated := strings.Replace(doc, `"`+firstTarget+`"`, `"`+reloadedTarget+`"`, 1)
					writeOVSPacketDocument(t, path, updated)
					service.reload(t)

					if err := unix.Kill(startPID, 0); err != nil {
						t.Fatalf("OVS daemon PID %d exited across SIGHUP: %v", startPID, err)
					}

					if afterStart := readProcStartTime(t, startPID); afterStart != startTime {
						t.Fatalf(
							"OVS daemon restarted across SIGHUP: %q -> %q",
							startTime,
							afterStart,
						)
					}

					waitProviderHealth(t, socket, "wan-a", true, ovsReconcileWait)
					waitProviderHealth(t, socket, "wan-b", true, ovsReconcileWait)
					service.stop()
				},
			)
		},
	)

	t.Run(
		"kernel dataplane",
		func(t *testing.T) {
			runOVSPacketTest(
				t,
				func(t *testing.T, _ *ovstest.Switch) {
					if err := netlink.LinkAdd(&netlink.Dummy{
						LinkAttrs: netlink.LinkAttrs{Name: "enmgmt0"},
					}); err != nil {
						t.Fatal(err)
					}

					if err := netlink.LinkAdd(&netlink.Dummy{
						LinkAttrs: netlink.LinkAttrs{Name: "enlan0"},
					}); err != nil {
						t.Fatal(err)
					}

					run := func(program string, args ...string) {
						t.Helper()
						ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
						defer cancel()
						if out, err := exec.CommandContext(
							ctx,
							program,
							args...,
						).CombinedOutput(); err != nil {
							t.Fatalf("%s %v: %v: %s", program, args, err, out)
						}
					}

					const peerNS = "hk-peer"
					run("ip", "netns", "add", peerNS)
					t.Cleanup(func() {
						cleanupCtx, cancel := context.WithTimeout(
							context.Background(),
							10*time.Second,
						)
						defer cancel()
						if out, err := exec.CommandContext(
							cleanupCtx,
							"ip",
							"netns",
							"delete",
							peerNS,
						).CombinedOutput(); err != nil {
							t.Errorf("remove %s: %v: %s", peerNS, err, out)
						}
					})

					ovsPacketLink(t, "enwan0", "enwan0-peer")
					run("ip", "link", "set", "enwan0-peer", "netns", peerNS)
					run("ip", "-n", peerNS, "addr", "add", "198.51.100.2/24", "dev", "enwan0-peer")
					run("ip", "-n", peerNS, "link", "set", "enwan0-peer", "up")

					wanLink, err := netlink.LinkByName("enwan0")
					if err != nil {
						t.Fatal(err)
					}

					if err := netlink.LinkSetUp(wanLink); err != nil {
						t.Fatal(err)
					}

					addr, err := netlink.ParseAddr("198.51.100.1/24")
					if err != nil {
						t.Fatal(err)
					}

					if err := netlink.AddrAdd(wanLink, addr); err != nil {
						t.Fatal(err)
					}

					const (
						unreachableTarget = "198.51.100.254"
						reachableTarget   = "198.51.100.2"
					)

					docForTarget := func(target string) string {
						return `{
  "ietf-interfaces:interfaces": {
    "interface": [
      {
        "name": "enwan0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:connection-id": "wan-k",
        "ietf-ip:ipv4": {
          "goodkind-mwan-steering:translation": { "mode": "ietf-nat:napt44" }
        },
        "goodkind-mwan-steering:wan": {
          "name": "wan-k",
          "table-id": 120,
          "fw-mark": 1,
          "fw-mark-prio": 120,
          "from-prio": 55,
          "health": {
            "enabled": true,
            "ping-count": 1,
            "success-threshold": 1,
            "failure-threshold": 1,
            "recovery-threshold": 1,
            "check-interval": 1,
            "targets-v4": ["` + target + `"],
            "targets-v6": []
          }
        },
        "goodkind-mwan-steering:steering": {
          "tier": 0,
          "weight": 1
        }
      },
      { "name": "enlan0", "type": "iana-if-type:other" },
      { "name": "enmgmt0", "type": "iana-if-type:other" }
    ],
    "goodkind-mwan-steering:steering-group": {
      "hash-mode": "source",
      "routes": {
        "internal-interface": ["enlan0"],
        "internal-network-v4": ["192.0.2.0/29"]
      },
      "firewall": {
        "management-interface": "enmgmt0",
        "management-service": [{"protocol": "tcp", "port": 22}]
      },
      "health": { "probe-timeout": 500 }
    }
  }
}`
					}

					path := filepath.Join(t.TempDir(), "network.json")
					writeOVSPacketDocument(t, path, docForTarget(unreachableTarget))
					service := launchOVSPacketService(
						t,
						path,
						writeOVSPacketConfig(t, time.Hour, ""),
					)
					socket := filepath.Join(filepath.Dir(service.config), "daemon.sock")
					startPID := service.pid
					startTime := readProcStartTime(t, startPID)

					waitHealthLogTransition(t, service.logs, "wan-k", "unhealthy", 10*time.Second)
					waitProviderHealth(t, socket, "wan-k", false, 10*time.Second)

					writeOVSPacketDocument(t, path, docForTarget(reachableTarget))
					service.reload(t)

					if err := unix.Kill(startPID, 0); err != nil {
						t.Fatalf("kernel daemon PID %d exited across SIGHUP: %v", startPID, err)
					}

					if afterStart := readProcStartTime(t, startPID); afterStart != startTime {
						t.Fatalf(
							"kernel daemon restarted across SIGHUP: %q -> %q",
							startTime,
							afterStart,
						)
					}

					waitProviderHealth(t, socket, "wan-k", true, 10*time.Second)
					service.stop()
				},
			)
		},
	)
}

func waitProviderHealth(
	t *testing.T,
	socket, name string,
	wantHealthy bool,
	timeout time.Duration,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		providers, err := readProviderStatuses(ctx, socket)
		lastErr = err
		if err == nil {
			for _, provider := range providers {
				if provider.GetName() == name && provider.GetIpv4Healthy() == wantHealthy {
					return
				}
			}
		}

		select {
		case <-ctx.Done():
			t.Fatalf(
				"provider %q did not reach healthy=%t on %q before deadline (lastErr=%v)",
				name,
				wantHealthy,
				socket,
				lastErr,
			)
		case <-ticker.C:
		}
	}
}

func waitHealthLogTransition(
	t *testing.T,
	logPath, wan, toState string,
	timeout time.Duration,
) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var last string
	for {
		data, err := os.ReadFile(logPath)
		if err == nil {
			last = string(data)
			for line := range strings.SplitSeq(last, "\n") {
				if strings.Contains(line, "health: WAN state transition") &&
					strings.Contains(line, wan) &&
					strings.Contains(line, toState) {
					return
				}
			}
		}

		select {
		case <-ctx.Done():
			t.Fatalf(
				"log %q did not record transition for %q to %q before deadline (last=%q)",
				logPath,
				wan,
				toState,
				last,
			)
		case <-ticker.C:
		}
	}
}
