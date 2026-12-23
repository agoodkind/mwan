//go:build cgo && netns

package ovs

// End-to-end netns tests run a disposable OVS bridge alongside a real Linux
// veth pair, peer router namespace, netlink interface monitor, and live state
// store. They verify rule omission before resolution, active ARP and NDP
// probing when SLAAC omits SLLA with empty targets-v6, and atomic OpenFlow
// updates after an upstream router MAC replacement.
//
// Example:
//
//	router replaces MAC 00:00:5e:00:53:11 -> 00:00:5e:00:53:22 -> OVS updates mod_dl_dst

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"github.com/mdlayher/packet"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovstest"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	nextHopWANName        = "wan-nh0"
	nextHopPeerName       = "isp-nh0"
	nextHopConnectionID   = "isp"
	nextHopFirstMACText   = "00:00:5e:00:53:11"
	nextHopSecondMACText  = "00:00:5e:00:53:22"
	nextHopWANMACText     = "02:00:5e:00:53:09"
	nextHopBroadcastMAC   = "ff:ff:ff:ff:ff:ff"
	nextHopWANIPv4CIDR    = "192.0.2.13/24"
	nextHopPeerIPv4CIDR   = "192.0.2.1/24"
	nextHopPeerIPv4Addr   = "192.0.2.1"
	nextHopWANIPv4Addr    = "192.0.2.13"
	nextHopWANIPv6CIDR    = "fe80::2/64"
	nextHopPeerIPv6CIDR   = "fe80::1/64"
	nextHopPeerIPv6Addr   = "fe80::1"
	nextHopAllNodesIPv6   = "ff02::1"
	nextHopDynamicPrio    = 200
	nextHopPermanentPrio  = 20
	nextHopV4RouteMetric  = 2048
	nextHopRequestBufSize = 32
	nextHopRouterLifetime = 30 * time.Minute
	nextHopDefaultHopLim  = 64
	nextHopARPEtherType   = 0x0806
	nextHopARPFrameSize   = 42
	nextHopARPHTypeEth    = 1
	nextHopARPPTypeIPv4   = 0x0800
	nextHopARPHLen        = 6
	nextHopARPPLen        = 4
	nextHopARPOpRequest   = 1
	nextHopARPDstEnd      = 6
	nextHopARPSrcEnd      = 12
	nextHopARPEthTypeEnd  = 14
	nextHopARPHTypeEnd    = 16
	nextHopARPPTypeEnd    = 18
	nextHopARPHLenIndex   = 18
	nextHopARPPLenIndex   = 19
	nextHopARPOpStart     = 20
	nextHopARPOpEnd       = 22
	nextHopARPSHAEnd      = 28
	nextHopARPSPAEnd      = 32
	nextHopARPTPAStart    = 38
	nextHopSysctlMode     = 0o644
	nextHopWaitBudget     = 10 * time.Second
)

type nextHopHarness struct {
	mod        *module
	logger     *slog.Logger
	store      *wanstate.Store
	requests   chan string
	settings   ovsconfig.Config
	ipv4Cookie uint64
	ipv6Cookie uint64
}

func TestReconcileNextHopMACLiveARPNDAndRouterReplacement(t *testing.T) {
	ovstest.Run(
		t,
		func(t *testing.T, sw *ovstest.Switch) {
			ctx, cancel := context.WithTimeout(t.Context(), nextHopWaitBudget)
			defer cancel()

			firstMAC := mustParseTestMAC(t, nextHopFirstMACText)
			secondMAC := mustParseTestMAC(t, nextHopSecondMACText)

			peerNS := setupNextHopVethAndPeer(t, firstMAC)
			defer func() { _ = peerNS.Close() }()

			harness := startNextHopHarness(t, ctx, sw)

			waitForModuleApplied(
				t,
				ctx,
				harness.mod,
				harness.logger,
				harness.requests,
				"initial without neighbors",
			)

			initialFlows := runReconciliationOFCTL(t, harness.settings, "dump-flows")
			if !strings.Contains(initialFlows, "priority=20 ") {
				t.Fatalf("permanent flow missing before resolution: %s", initialFlows)
			}

			if hasCookieInFlows(initialFlows, harness.ipv4Cookie) ||
				hasCookieInFlows(initialFlows, harness.ipv6Cookie) {
				t.Fatalf("next-hop MAC flows installed before resolution: %s", initialFlows)
			}

			configureNextHopWANIPv4(t, harness.store)
			sendRouterAdvertisementWithoutSLLA(t, peerNS)

			harness.waitUntilFlowsContainMAC(
				t,
				ctx,
				nextHopFirstMACText,
				"initial active ARP and NDP resolution",
			)

			replacePeerRouterMACAndAnnounce(t, peerNS, secondMAC)

			harness.waitUntilFlowsContainMAC(
				t,
				ctx,
				nextHopSecondMACText,
				"upstream router MAC replacement",
			)
		},
	)
}

func startNextHopHarness(
	t *testing.T,
	ctx context.Context,
	sw *ovstest.Switch,
) *nextHopHarness {
	t.Helper()

	settings := reconciliationBridge(t, sw, "br-nexthop")
	ipv4Flow := ovsconfig.Flow{
		Name:     "ipv4-out",
		Table:    0,
		Priority: nextHopDynamicPrio,
		Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIP},
		Actions: []ovsconfig.Action{
			{ID: 1, SetEthDst: "${ipv4-next-hop-mac:isp}"},
			{ID: 2, Output: "LOCAL"},
		},
	}
	ipv6Flow := ovsconfig.Flow{
		Name:     "ipv6-out",
		Table:    0,
		Priority: nextHopDynamicPrio,
		Match:    &ovsconfig.Match{Protocol: ovsconfig.ProtocolIPv6},
		Actions: []ovsconfig.Action{
			{ID: 1, SetEthDst: "${ipv6-next-hop-mac:isp}"},
			{ID: 2, Output: "LOCAL"},
		},
	}
	permanentFlow := ovsconfig.Flow{
		Name:     "permanent",
		Table:    0,
		Priority: nextHopPermanentPrio,
		Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
	}
	settings.OpenFlow.Flows = []ovsconfig.Flow{ipv4Flow, ipv6Flow, permanentFlow}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := wanstate.New()
	store.SetConnections([]interfaceintent.Connection{
		{ID: nextHopConnectionID, Name: nextHopWANName, Owner: interfaceintent.OwnerMWAN},
	})

	monitor := netif.NewMonitor(
		ctx,
		logger,
		netif.MonitorConfig{
			Iface:        nextHopWANName,
			ConnectionID: nextHopConnectionID,
		},
	)

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case event := <-monitor.Events:
				store.RecordObservation(event)
			}
		}
	}()

	loader := Loader(func() (ovsconfig.Config, error) {
		return cloneOVSConfig(settings), nil
	})

	mod, err := newModule(loader)
	if err != nil {
		t.Fatal(err)
	}

	requests := make(chan string, nextHopRequestBufSize)
	env := testOVSEnv(logger, store, time.Minute)
	env.RequestReconcile = func(reason string) { sendRequestReason(requests, reason) }

	if err := mod.Init(ctx, env); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		shutdownCtx := context.WithoutCancel(t.Context())
		if shutdownErr := mod.Shutdown(shutdownCtx, logger); shutdownErr != nil {
			t.Errorf("shutdown OVS module: %v", shutdownErr)
		}
	})

	return &nextHopHarness{
		mod:        mod,
		logger:     logger,
		store:      store,
		requests:   requests,
		settings:   settings,
		ipv4Cookie: ipv4Flow.Cookie(),
		ipv6Cookie: ipv6Flow.Cookie(),
	}
}

func setupNextHopVethAndPeer(t *testing.T, peerMAC net.HardwareAddr) netns.NsHandle {
	t.Helper()

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{
			Name:         nextHopWANName,
			HardwareAddr: mustParseTestMAC(t, nextHopWANMACText),
		},
		PeerName: nextHopPeerName,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("add veth pair: %v", err)
	}

	t.Cleanup(func() {
		if link, err := netlink.LinkByName(nextHopWANName); err == nil {
			_ = netlink.LinkDel(link)
		}
	})

	wanLink, err := netlink.LinkByName(nextHopWANName)
	if err != nil {
		t.Fatalf("find %s: %v", nextHopWANName, err)
	}

	peerLink, err := netlink.LinkByName(nextHopPeerName)
	if err != nil {
		t.Fatalf("find %s: %v", nextHopPeerName, err)
	}

	writeIPv6Sysctls(
		t,
		nextHopWANName,
		map[string]string{
			"accept_dad":       "0",
			"accept_ra":        "2",
			"accept_ra_defrtr": "1",
			"autoconf":         "0",
			"forwarding":       "0",
			"dad_transmits":    "0",
		},
	)

	if err := netlink.LinkSetUp(wanLink); err != nil {
		t.Fatalf("bring up %s: %v", nextHopWANName, err)
	}

	addAddressNoDAD(t, wanLink, nextHopWANIPv6CIDR)

	peerNS := movePeerToNewNetns(t, peerLink)
	configureNextHopPeerNetns(t, peerNS, peerMAC)

	return peerNS
}

func movePeerToNewNetns(t *testing.T, peerLink netlink.Link) netns.NsHandle {
	t.Helper()

	origNS, err := netns.Get()
	if err != nil {
		t.Fatalf("get current netns: %v", err)
	}

	defer func() { _ = origNS.Close() }()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	peerNS, err := netns.New()
	if err != nil {
		t.Fatalf("create peer netns: %v", err)
	}

	if err := netns.Set(origNS); err != nil {
		_ = peerNS.Close()

		t.Fatalf("restore original netns: %v", err)
	}

	if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
		_ = peerNS.Close()

		t.Fatalf("move %s to peer netns: %v", nextHopPeerName, err)
	}

	return peerNS
}

func configureNextHopPeerNetns(t *testing.T, peerNS netns.NsHandle, peerMAC net.HardwareAddr) {
	t.Helper()

	runInNetns(
		t,
		peerNS,
		func() {
			link, linkErr := netlink.LinkByName(nextHopPeerName)
			if linkErr != nil {
				t.Fatalf("find %s in peer netns: %v", nextHopPeerName, linkErr)
			}

			writeIPv6Sysctls(
				t,
				nextHopPeerName,
				map[string]string{
					"accept_dad":    "0",
					"accept_ra":     "0",
					"forwarding":    "1",
					"dad_transmits": "0",
				},
			)

			if hwErr := netlink.LinkSetHardwareAddr(link, peerMAC); hwErr != nil {
				t.Fatalf("set peer MAC: %v", hwErr)
			}

			if upErr := netlink.LinkSetUp(link); upErr != nil {
				t.Fatalf("bring up peer link: %v", upErr)
			}

			addAddressNoDAD(t, link, nextHopPeerIPv4CIDR)
			addAddressNoDAD(t, link, nextHopPeerIPv6CIDR)
		},
	)
}

func configureNextHopWANIPv4(t *testing.T, store *wanstate.Store) {
	t.Helper()

	wanLink, err := netlink.LinkByName(nextHopWANName)
	if err != nil {
		t.Fatalf("find %s: %v", nextHopWANName, err)
	}

	addAddressNoDAD(t, wanLink, nextHopWANIPv4CIDR)

	defaultRoute := &netlink.Route{
		LinkIndex: wanLink.Attrs().Index,
		Gw:        net.ParseIP(nextHopPeerIPv4Addr),
		Priority:  nextHopV4RouteMetric,
	}
	if err := netlink.RouteReplace(defaultRoute); err != nil {
		t.Fatalf("add IPv4 default route: %v", err)
	}

	store.SetAssignment(
		nextHopConnectionID,
		"ipv4",
		"bound",
		"valid",
		[]interfaceintent.Assignment{
			{
				Kind:  interfaceintent.AssignmentDHCPv4,
				Value: netip.MustParsePrefix(nextHopWANIPv4CIDR),
				Valid: true,
				Route: &interfaceintent.RouteIntent{
					Destination: netip.MustParsePrefix("0.0.0.0/0"),
					Gateway:     netip.MustParseAddr(nextHopPeerIPv4Addr),
					Metric:      nextHopV4RouteMetric,
				},
			},
		},
	)
}

func sendRouterAdvertisementWithoutSLLA(t *testing.T, peerNS netns.NsHandle) {
	t.Helper()

	runInNetns(
		t,
		peerNS,
		func() {
			iface, err := net.InterfaceByName(nextHopPeerName)
			if err != nil {
				t.Fatalf("InterfaceByName(%s): %v", nextHopPeerName, err)
			}

			conn, _, err := ndp.Listen(iface, ndp.Addr(nextHopPeerIPv6Addr))
			if err != nil {
				t.Fatalf("ndp.Listen: %v", err)
			}

			defer func() { _ = conn.Close() }()

			advertisement := &ndp.RouterAdvertisement{
				CurrentHopLimit: nextHopDefaultHopLim,
				RouterLifetime:  nextHopRouterLifetime,
			}
			if err := conn.WriteTo(
				advertisement,
				nil,
				netip.MustParseAddr(nextHopAllNodesIPv6),
			); err != nil {
				t.Fatalf("send SLLA-less RouterAdvertisement: %v", err)
			}
		},
	)
}

func replacePeerRouterMACAndAnnounce(
	t *testing.T,
	peerNS netns.NsHandle,
	newMAC net.HardwareAddr,
) {
	t.Helper()

	runInNetns(
		t,
		peerNS,
		func() {
			link, err := netlink.LinkByName(nextHopPeerName)
			if err != nil {
				t.Fatalf("find %s: %v", nextHopPeerName, err)
			}

			if err := netlink.LinkSetHardwareAddr(link, newMAC); err != nil {
				t.Fatalf("update peer MAC: %v", err)
			}

			iface, err := net.InterfaceByName(nextHopPeerName)
			if err != nil {
				t.Fatalf("InterfaceByName(%s): %v", nextHopPeerName, err)
			}

			sendARPUpdate(t, iface, newMAC)
			sendOverrideNeighborAdvertisement(t, iface, newMAC)
		},
	)
}

func sendARPUpdate(t *testing.T, iface *net.Interface, senderMAC net.HardwareAddr) {
	t.Helper()

	conn, err := packet.Listen(iface, packet.Raw, nextHopARPEtherType, nil)
	if err != nil {
		t.Fatalf("packet.Listen ARP: %v", err)
	}

	defer func() { _ = conn.Close() }()

	broadcast := mustParseTestMAC(t, nextHopBroadcastMAC)
	senderIP := net.ParseIP(nextHopPeerIPv4Addr).To4()
	targetIP := net.ParseIP(nextHopWANIPv4Addr).To4()

	frame := make([]byte, nextHopARPFrameSize)
	copy(frame[0:nextHopARPDstEnd], broadcast)
	copy(frame[nextHopARPDstEnd:nextHopARPSrcEnd], senderMAC)
	binary.BigEndian.PutUint16(frame[nextHopARPSrcEnd:nextHopARPEthTypeEnd], nextHopARPEtherType)
	binary.BigEndian.PutUint16(frame[nextHopARPEthTypeEnd:nextHopARPHTypeEnd], nextHopARPHTypeEth)
	binary.BigEndian.PutUint16(frame[nextHopARPHTypeEnd:nextHopARPPTypeEnd], nextHopARPPTypeIPv4)
	frame[nextHopARPHLenIndex] = nextHopARPHLen
	frame[nextHopARPPLenIndex] = nextHopARPPLen
	binary.BigEndian.PutUint16(frame[nextHopARPOpStart:nextHopARPOpEnd], nextHopARPOpRequest)
	copy(frame[nextHopARPOpEnd:nextHopARPSHAEnd], senderMAC)
	copy(frame[nextHopARPSHAEnd:nextHopARPSPAEnd], senderIP)
	copy(frame[nextHopARPTPAStart:nextHopARPFrameSize], targetIP)

	if _, err := conn.WriteTo(frame, &packet.Addr{HardwareAddr: broadcast}); err != nil {
		t.Fatalf("send ARP update frame: %v", err)
	}
}

func sendOverrideNeighborAdvertisement(
	t *testing.T,
	iface *net.Interface,
	targetMAC net.HardwareAddr,
) {
	t.Helper()

	conn, _, err := ndp.Listen(iface, ndp.Addr(nextHopPeerIPv6Addr))
	if err != nil {
		t.Fatalf("ndp.Listen for NA: %v", err)
	}

	defer func() { _ = conn.Close() }()

	advertisement := &ndp.NeighborAdvertisement{
		Router:        true,
		Solicited:     false,
		Override:      true,
		TargetAddress: netip.MustParseAddr(nextHopPeerIPv6Addr),
		Options: []ndp.Option{
			&ndp.LinkLayerAddress{
				Direction: ndp.Target,
				Addr:      targetMAC,
			},
		},
	}
	if err := conn.WriteTo(
		advertisement,
		nil,
		netip.MustParseAddr(nextHopAllNodesIPv6),
	); err != nil {
		t.Fatalf("send NeighborAdvertisement: %v", err)
	}
}

func (h *nextHopHarness) waitUntilFlowsContainMAC(
	t *testing.T,
	ctx context.Context,
	wantMAC string,
	label string,
) {
	t.Helper()

	if err := h.mod.Reconcile(ctx, h.logger); err != nil && !errors.Is(err, errApplyPending) {
		t.Fatalf("%s reconcile: %v", label, err)
	}

	for {
		flows := runReconciliationOFCTL(t, h.settings, "dump-flows")
		if flowHasCookieAndMAC(flows, h.ipv4Cookie, wantMAC) &&
			flowHasCookieAndMAC(flows, h.ipv6Cookie, wantMAC) {
			return
		}

		select {
		case <-ctx.Done():
			t.Fatalf(
				"%s timed out waiting for MAC %s on cookies %#x and %#x:\n%s",
				label,
				wantMAC,
				h.ipv4Cookie,
				h.ipv6Cookie,
				flows,
			)
		case <-h.requests:
			if err := h.mod.Reconcile(ctx, h.logger); err != nil &&
				!errors.Is(err, errApplyPending) {
				t.Fatalf("%s event reconcile: %v", label, err)
			}
		}
	}
}

func hasCookieInFlows(dump string, cookie uint64) bool {
	return strings.Contains(dump, fmt.Sprintf("cookie=%#x,", cookie))
}

func flowHasCookieAndMAC(dump string, cookie uint64, mac string) bool {
	marker := fmt.Sprintf("cookie=%#x,", cookie)
	for line := range strings.SplitSeq(dump, "\n") {
		if strings.Contains(line, marker) && strings.Contains(line, mac) {
			return true
		}
	}

	return false
}

func writeIPv6Sysctls(t *testing.T, ifaceName string, values map[string]string) {
	t.Helper()

	for key, value := range values {
		path := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/%s", ifaceName, key)
		if err := os.WriteFile(path, []byte(value), nextHopSysctlMode); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
}

func addAddressNoDAD(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()

	parsed, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("parse addr %s: %v", cidr, err)
	}

	if parsed.IP.To4() == nil {
		parsed.Flags |= unix.IFA_F_NODAD
	}

	if err := netlink.AddrAdd(link, parsed); err != nil {
		t.Fatalf("add addr %s on %s: %v", cidr, link.Attrs().Name, err)
	}
}

func runInNetns(t *testing.T, target netns.NsHandle, action func()) {
	t.Helper()

	origNS, err := netns.Get()
	if err != nil {
		t.Fatalf("get original netns: %v", err)
	}

	defer func() { _ = origNS.Close() }()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := netns.Set(target); err != nil {
		t.Fatalf("enter peer netns: %v", err)
	}

	defer func() {
		if restoreErr := netns.Set(origNS); restoreErr != nil {
			t.Errorf("restore original netns: %v", restoreErr)
		}
	}()

	action()
}

func mustParseTestMAC(t *testing.T, text string) net.HardwareAddr {
	t.Helper()

	mac, err := net.ParseMAC(text)
	if err != nil {
		t.Fatalf("parse MAC %s: %v", text, err)
	}

	return mac
}
