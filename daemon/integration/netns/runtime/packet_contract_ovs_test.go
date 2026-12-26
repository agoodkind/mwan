//go:build netns

package runtime_test

// OVS dataplane adapter for the shared packet contract suite. It starts a
// disposable software Open vSwitch bridge via ovstest.Switch, runs real
// mwan-daemon with testdata/packet-contract-ovs.json, and exposes LAN, WAN-48,
// and WAN-56 packet endpoints.
//
// For example, sending an IPv4 packet on LAN writes a raw Ethernet frame into
// the LAN peer veth, forwards it through OVS conntrack NAT on br-pc, and
// captures the translated egress frame on the WAN-48 peer veth.

import (
	"bytes"
	"context"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
)

type ovsContractEndpoint struct {
	peerIndex int
	sockV4    int
	sockV6    int
}

type ovsPacketAdapter struct {
	service   ovsPacketService
	endpoints map[packetSide]ovsContractEndpoint
}

func runOVSPacketContract(t *testing.T) {
	runOVSPacketTest(t, func(t *testing.T, sw *ovstest.Switch) {
		endpoints := map[packetSide]ovsContractEndpoint{
			sideLAN:   openOVSContractEndpoint(t, ovsPacketLink(t, "pc-lan", "pc-lan-peer")),
			sideWAN48: openOVSContractEndpoint(t, ovsPacketLink(t, "pc-wan1", "pc-wan1-peer")),
			sideWAN56: openOVSContractEndpoint(t, ovsPacketLink(t, "pc-wan2", "pc-wan2-peer")),
		}

		document, err := os.ReadFile("testdata/packet-contract-ovs.json")
		if err != nil {
			t.Fatal(err)
		}
		config := strings.ReplaceAll(string(document), "/run/openvswitch/", sw.Dir+"/")
		path := filepath.Join(t.TempDir(), "network.json")
		writeOVSPacketDocument(t, path, config)

		service := startOVSPacketService(t, path, time.Hour)
		bridge := "unix:" + sw.ManagementSocket("br-pc")
		waitForOVSPacketContractRules(t, bridge)

		// Purge any cached drops recorded before OpenFlow rule installation.
		purgeCtx, purgeCancel := context.WithTimeout(t.Context(), ovsCommandTimeout)
		defer purgeCancel()
		purge := exec.CommandContext(purgeCtx, "ovs-appctl", "--timeout=5", "revalidator/purge")
		purge.Env = append(purge.Environ(), "OVS_RUNDIR="+sw.Dir)
		if output, err := purge.CombinedOutput(); err != nil {
			t.Fatalf("purge OVS datapath cache: %v: %s", err, output)
		}

		adapter := &ovsPacketAdapter{
			service:   service,
			endpoints: endpoints,
		}
		runPacketContractSuite(t, adapter)
	})
}

func openOVSContractEndpoint(t *testing.T, peerIndex int) ovsContractEndpoint {
	t.Helper()

	return ovsContractEndpoint{
		peerIndex: peerIndex,
		sockV4:    ovsPacketSocket(t, peerIndex, unix.ETH_P_IP),
		sockV6:    ovsPacketSocket(t, peerIndex, unix.ETH_P_IPV6),
	}
}

func waitForOVSPacketContractRules(t *testing.T, bridge string) {
	t.Helper()

	deadline := time.Now().Add(ovsReconcileWait)
	for {
		t1, err1 := runOVSTestCommand(
			t,
			"ovs-ofctl",
			"-O",
			"OpenFlow15",
			"dump-flows",
			bridge,
			"table=1",
		)
		t0, err0 := runOVSTestCommand(
			t,
			"ovs-ofctl",
			"-O",
			"OpenFlow15",
			"dump-flows",
			bridge,
			"table=0",
		)
		if err1 == nil && err0 == nil &&
			bytes.Contains(t1, []byte("ct_state=")) &&
			bytes.Contains(t0, []byte("2001:db8:ff02::/48")) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"mwan-daemon did not install OVS packet contract rules: err0=%v err1=%v\ntable0:\n%s\ntable1:\n%s",
				err0,
				err1,
				t0,
				t1,
			)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func (a *ovsPacketAdapter) send(t *testing.T, side packetSide, l3Packet []byte) {
	t.Helper()

	ep := a.endpoints[side]
	etherType := l3EtherType(t, l3Packet)
	frame := wrapEthernet(
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		etherType,
		l3Packet,
	)
	sock := ep.sockV6
	if etherType == unix.ETH_P_IP {
		sock = ep.sockV4
	}
	addr := &unix.SockaddrLinklayer{
		Ifindex:  ep.peerIndex,
		Protocol: bits.ReverseBytes16(etherType),
	}
	if err := unix.Sendto(sock, frame, 0, addr); err != nil {
		t.Fatalf("send %s packet on OVS: %v", side, err)
	}
}

func (a *ovsPacketAdapter) receive(
	t *testing.T,
	side packetSide,
	etherType uint16,
	timeout time.Duration,
	match func([]byte) bool,
) []byte {
	t.Helper()

	ep := a.endpoints[side]
	sock := ep.sockV6
	if etherType == unix.ETH_P_IP {
		sock = ep.sockV4
	}

	return receiveSingleL3Packet(t, sock, timeout, match)
}

func (a *ovsPacketAdapter) receiveAll(
	t *testing.T,
	side packetSide,
	etherType uint16,
	timeout time.Duration,
	match func([]byte) bool,
	complete func([][]byte) bool,
) [][]byte {
	t.Helper()

	ep := a.endpoints[side]
	sock := ep.sockV6
	if etherType == unix.ETH_P_IP {
		sock = ep.sockV4
	}

	return receiveAllL3Packets(t, sock, timeout, match, complete)
}

func (a *ovsPacketAdapter) assertHealthy(t *testing.T) {
	t.Helper()

	if err := syscall.Kill(a.service.pid, 0); err != nil {
		t.Fatalf("mwan-daemon (pid %d) is no longer running: %v", a.service.pid, err)
	}
}
