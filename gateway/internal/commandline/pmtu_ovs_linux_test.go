//go:build linux && netns

package commandline_test

// The client and server exchange packets directly over OVS. OVS sends oversized
// packets to the Linux router. Its route uses ptb0, a dummy link
// with the configured tunnel MTU. Only the router can send an MTU error.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/internal/ifmgr/modules/ovs"
	"goodkind.io/mwan/gateway/internal/ovstest"
	"goodkind.io/mwan/gateway/networkload"
)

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
	settings, err := networkload.LoadOVS(path, "../../yangpub/schema")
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
