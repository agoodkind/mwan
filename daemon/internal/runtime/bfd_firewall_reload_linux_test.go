//go:build netns

package runtime

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/dataplane"
	kerneldp "goodkind.io/mwan/daemon/internal/dataplane/kernel"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestProviderBFDPacketPassesFirewallAcrossReload(t *testing.T) {
	runOwnershipInNamespace(t, runProviderBFDFirewallReloadChild)
}

func runProviderBFDFirewallReloadChild(t *testing.T) {
	t.Helper()

	const (
		localIface  = "enbgp0"
		peerIface   = "enbgp0peer"
		localAddr   = "2001:db8:179:a::2"
		peerAddr    = "2001:db8:179:a::1"
		bfdPort     = 3784
		blockedPort = 3785
	)

	peerNS := createBFDFirewallVethPair(t, localIface, peerIface, localAddr+"/64", peerAddr+"/64")
	defer func() { _ = peerNS.Close() }()

	tmpDir := t.TempDir()
	networkPath := filepath.Join(tmpDir, "network.json")
	schemaDir := filepath.Join("..", "..", "yangpub", "schema")
	if err := os.WriteFile(networkPath, []byte(bfdFirewallReloadDocument(100)), 0o600); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, err := networkload.NewStore(networkPath, schemaDir)
	if err != nil {
		t.Fatalf("load network document: %v", err)
	}

	var baseConfig config.Config
	baseConfig.BGP.RouterID = "192.0.2.1"
	baseConfig.Daemon.Role = daemonWANRole
	baseConfig.Daemon.ReconcileInterval = "1h"
	baseConfig.Daemon.Modules.Health = &config.DaemonHealthSection{
		StateFile: filepath.Join(tmpDir, "health.state"),
	}
	baseConfig.Daemon.Modules.BGPSessions = &config.DaemonBGPSessionsSection{
		StateFile: filepath.Join(tmpDir, "bgp-sessions.json"),
	}

	flags := RunOptions{
		Role:        daemonWANRole,
		NetworkPath: networkPath,
		SchemaDir:   schemaDir,
	}

	_, daemonConfig, err := buildModuleSettings(
		baseConfig,
		store.Current(),
		store,
		daemonWANRole,
		kerneldp.New(),
	)
	if err != nil {
		t.Fatalf("build module settings: %v", err)
	}

	// Keep the daemon focused on firewall + bgp_sessions so the test exercises
	// the live nftables firewall across documentReload without external daemons.
	daemonConfig.ModuleConfigs = controller.ModuleConfigSet{
		"firewall":     daemonConfig.ModuleConfigs["firewall"],
		"bgp_sessions": daemonConfig.ModuleConfigs["bgp_sessions"],
	}

	ctx, cancel := context.WithCancel(t.Context())
	daemon, err := controller.New(logger, daemonConfig)
	if err != nil {
		cancel()
		t.Fatalf("new daemon: %v", err)
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- daemon.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})

	// Wait until the firewall module has initialized and installed the ruleset.
	waitCtx, cancelWait := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWait()
	for !daemon.ModuleRunning("firewall") {
		if waitCtx.Err() != nil {
			t.Fatal("firewall module did not start before deadline")
		}

		runtime.Gosched()
	}

	desiredInitial, err := store.Current().Firewall.Ruleset()
	if err != nil {
		t.Fatalf("compile initial firewall ruleset: %v", err)
	}

	for {
		if _, err := firewall.Inspect(waitCtx, desiredInitial); err == nil {
			break
		}

		if waitCtx.Err() != nil {
			t.Fatalf("initial firewall ruleset not installed before deadline: %v", err)
		}

		runtime.Gosched()
	}

	bfdListener := listenUDP6(t, fmt.Sprintf("[%s]:%d", localAddr, bfdPort))
	blockedListener := listenUDP6(t, fmt.Sprintf("[%s]:%d", localAddr, blockedPort))

	// Baseline: permitted BFD packet arrives; unpermitted port is dropped.
	sendUDP6FromNamespace(t, peerNS, peerAddr, localAddr, bfdPort, "initial-bfd")
	if got := readUDP6WithDeadline(t, bfdListener, 2*time.Second); got != "initial-bfd" {
		t.Fatalf("initial BFD packet = %q, want %q", got, "initial-bfd")
	}

	sendUDP6FromNamespace(t, peerNS, peerAddr, localAddr, blockedPort, "blocked")
	expectNoUDP6Packet(t, blockedListener, 250*time.Millisecond)

	// Edit network.json and run documentReload directly, BEFORE any new reconcile.
	if err := os.WriteFile(networkPath, []byte(bfdFirewallReloadDocument(200)), 0o600); err != nil {
		t.Fatal(err)
	}

	reload := newDocumentReloader(
		store,
		baseConfig,
		daemonWANRole,
		flags,
		kerneldp.New(),
		map[string]DataplaneFactory{
			dataplane.NameKernel: func(*networkload.Store) dataplane.Dataplane {
				return kerneldp.New()
			},
		},
		logger,
		daemon,
	)
	if err := reload(
		ctx,
		nil,
		func(*config.Config, controller.ModuleConfigSet, []networkjson.Rejection) {},
	); err != nil {
		t.Fatalf("documentReload failed: %v", err)
	}

	// Immediately after documentReload (before reconcileAll), BFD must still pass.
	sendUDP6FromNamespace(t, peerNS, peerAddr, localAddr, bfdPort, "during-reload-bfd")
	if got := readUDP6WithDeadline(t, bfdListener, 2*time.Second); got != "during-reload-bfd" {
		t.Fatalf("post-documentReload BFD packet = %q, want %q", got, "during-reload-bfd")
	}

	// Confirm the updated firewall ruleset remains installed and permits BFD after reload.
	desiredUpdated, err := store.Current().Firewall.Ruleset()
	if err != nil {
		t.Fatalf("compile updated firewall ruleset: %v", err)
	}

	if _, err := firewall.Inspect(waitCtx, desiredUpdated); err != nil {
		t.Fatalf("updated firewall ruleset inspection failed after reload: %v", err)
	}

	sendUDP6FromNamespace(t, peerNS, peerAddr, localAddr, bfdPort, "after-reload-bfd")
	if got := readUDP6WithDeadline(t, bfdListener, 2*time.Second); got != "after-reload-bfd" {
		t.Fatalf("post-reload BFD packet = %q, want %q", got, "after-reload-bfd")
	}
}

func bfdFirewallReloadDocument(minTxMillis uint32) string {
	return fmt.Sprintf(
		`{
  "ietf-interfaces:interfaces": {
    "interface": [
      {
        "name": "enbgp0",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:connection-id": "transit-a",
        "goodkind-mwan-steering:link-files": "hand-authored",
        "ietf-ip:ipv6": {
          "goodkind-mwan-steering:translation": { "mode": "native" }
        },
        "goodkind-mwan-steering:wan": {
          "name": "transit",
          "table-id": 200,
          "fw-mark": 2,
          "fw-mark-prio": 200,
          "from-prio": 56,
          "health": {
            "enabled": false
          },
          "bgp-session": [
            {
              "name": "upstream",
              "peer-address": "2001:db8:179:a::1",
              "peer-port": 179,
              "local-address": "2001:db8:179:a::2",
              "local-as": 64512,
              "remote-as": 64513,
              "family": ["ipv6-unicast"],
              "keepalive": 10,
              "hold": 30,
              "route-metric": 300,
              "bfd": {
                "min-tx-millis": %d,
                "min-rx-millis": 100,
                "multiplier": 3
              },
              "import": [{ "prefix": "::/0", "min-length": 0, "max-length": 0 }]
            }
          ]
        },
        "goodkind-mwan-steering:steering": {
          "tier": 0,
          "weight": 1
        }
      },
      { "name": "enmwanbr0", "type": "iana-if-type:other" },
      { "name": "enmgmt0", "type": "iana-if-type:other" }
    ],
    "goodkind-mwan-steering:steering-group": {
      "hash-mode": "source",
      "reserved-tables": [400],
      "routes": {
        "internal-interface": ["enmwanbr0"],
        "internal-network-v4": ["192.0.2.0/29"]
      },
      "firewall": {
        "management-interface": "enmgmt0",
        "management-service": [{ "protocol": "tcp", "port": 22 }]
      },
      "health": { "probe-timeout": 2000 }
    }
  }
}`,
		minTxMillis,
	)
}

func createBFDFirewallVethPair(
	t *testing.T,
	localName string,
	peerName string,
	localCIDR string,
	peerCIDR string,
) netns.NsHandle {
	t.Helper()

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: localName},
		PeerName:  peerName,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("create veth pair %s/%s: %v", localName, peerName, err)
	}

	localLink, err := netlink.LinkByName(localName)
	if err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetUp(localLink); err != nil {
		t.Fatal(err)
	}

	localAddr, err := netlink.ParseAddr(localCIDR)
	if err != nil {
		t.Fatal(err)
	}

	localAddr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(localLink, localAddr); err != nil {
		t.Fatal(err)
	}

	peerLink, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = netns.Set(origNS)
		_ = origNS.Close()
	}()

	peerNS, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}

	if err := netns.Set(origNS); err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
		t.Fatal(err)
	}

	if err := netns.Set(peerNS); err != nil {
		t.Fatal(err)
	}

	movedPeer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}

	if err := netlink.LinkSetUp(movedPeer); err != nil {
		t.Fatal(err)
	}

	peerAddr, err := netlink.ParseAddr(peerCIDR)
	if err != nil {
		t.Fatal(err)
	}

	peerAddr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(movedPeer, peerAddr); err != nil {
		t.Fatal(err)
	}

	return peerNS
}

func listenUDP6(t *testing.T, address string) *net.UDPConn {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp6", address)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := net.ListenUDP("udp6", udpAddr)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	return conn
}

func sendUDP6FromNamespace(
	t *testing.T,
	targetNS netns.NsHandle,
	srcIP string,
	dstIP string,
	dstPort int,
	payload string,
) {
	t.Helper()

	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		origNS, err := netns.Get()
		if err != nil {
			errCh <- err
			return
		}
		defer func() {
			_ = netns.Set(origNS)
			_ = origNS.Close()
		}()

		if err := netns.Set(targetNS); err != nil {
			errCh <- err
			return
		}

		localAddr, err := net.ResolveUDPAddr("udp6", fmt.Sprintf("[%s]:0", srcIP))
		if err != nil {
			errCh <- err
			return
		}

		remoteAddr, err := net.ResolveUDPAddr("udp6", fmt.Sprintf("[%s]:%d", dstIP, dstPort))
		if err != nil {
			errCh <- err
			return
		}

		conn, err := net.DialUDP("udp6", localAddr, remoteAddr)
		if err != nil {
			errCh <- err
			return
		}
		defer func() { _ = conn.Close() }()

		_, err = conn.Write([]byte(payload))
		errCh <- err
	}()

	if err := <-errCh; err != nil {
		t.Fatalf("send UDP6 packet from peer netns: %v", err)
	}
}

func readUDP6WithDeadline(t *testing.T, conn *net.UDPConn, timeout time.Duration) string {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 256)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected UDP6 packet on %s: %v", conn.LocalAddr(), err)
	}

	return string(buf[:n])
}

func expectNoUDP6Packet(t *testing.T, conn *net.UDPConn, timeout time.Duration) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 256)
	n, _, err := conn.ReadFromUDP(buf)
	if err == nil {
		t.Fatalf("unexpected UDP6 packet on blocked port %s: %q", conn.LocalAddr(), string(buf[:n]))
	}
}
