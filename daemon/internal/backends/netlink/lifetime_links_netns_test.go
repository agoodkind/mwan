//go:build netns

package netlink

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/core/netstate"

	"github.com/mdlayher/ndp"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
)

func TestOwnedTunnelCreatesConfiguredDevice(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	connection := tunnelConnection(
		tunnelUnderlayName,
		tunnelRemoteOuter,
		new(uint8(32)),
		new(uint32(1400)),
	)

	result := reconcileTunnel(t, reconciler, externalConnection(tunnelUnderlayName), connection)

	requireTunnelReady(t, result)
	if result.Operation != "create" {
		t.Fatalf("operation = %q, want create", result.Operation)
	}
	device := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(t, device, underlay, tunnelRemoteOuter, 32, 1400)
	if result.IfIndex != device.Attrs().Index {
		t.Fatalf("result index = %d, device index = %d", result.IfIndex, device.Attrs().Index)
	}
	if !strings.HasPrefix(device.Attrs().Alias, "mwan-link:"+tunnelName+":") {
		t.Fatalf(
			"device alias = %q, want the ownership tag of %s",
			device.Attrs().Alias,
			tunnelName,
		)
	}
	monitor := NewMonitor(
		t.Context(),
		tunnelTestLog(),
		MonitorConfig{Iface: tunnelName, Connection: &connection},
	)
	waitObservedSnapshot(
		t,
		monitor.Events,
		func(snapshot *netstate.Snapshot) bool {
			return snapshot.IfIndex == device.Attrs().Index && snapshot.ActualIface == tunnelName
		},
	)
}

func TestOwnedTunnelRemovalKeepsUnrecordedDevices(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	addTunnelUnderlay(t, tunnelUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	underlay := externalConnection(tunnelUnderlayName)
	requireTunnelReady(
		t,
		reconcileTunnel(
			t,
			reconciler,
			underlay,
			tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, nil),
		),
	)
	// The unrecorded device has the ownership alias prefix and no journal record.
	foreign := netlink.NewLinkAttrs()
	foreign.Name = "foreign-sit"
	if err := netlink.LinkAdd(&netlink.Sittun{
		LinkAttrs: foreign,
		Remote:    net.ParseIP("198.51.100.9"),
		Proto:     unix.IPPROTO_IPV6,
	}); err != nil {
		t.Fatalf("create unrecorded sit device: %v", err)
	}
	foreignLink, err := netlink.LinkByName("foreign-sit")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetAlias(foreignLink, aliasFor("foreign-sit")); err != nil {
		t.Fatal(err)
	}
	_, fallbackErr := netlink.LinkByName("sit0")
	fallbackPresent := fallbackErr == nil

	results, err := reconciler.Reconcile(
		t.Context(),
		tunnelTestLog(),
		[]interfaceintent.Connection{underlay},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	if len(results) != 1 || results[0].Status != netstate.OwnedLinkRemoved ||
		results[0].Name != tunnelName {
		t.Fatalf("removal results = %+v", results)
	}
	if _, err := netlink.LinkByName(tunnelName); !IsLinkNotFound(err) {
		t.Fatalf("removed tunnel still exists: %v", err)
	}
	if _, err := netlink.LinkByName("foreign-sit"); err != nil {
		t.Fatalf("unrecorded sit device was deleted: %v", err)
	}
	if fallbackPresent {
		if _, err := netlink.LinkByName("sit0"); err != nil {
			t.Fatalf("kernel fallback sit0 was deleted: %v", err)
		}
	}
}

func TestOwnedTunnelRestartAdoptsDevice(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	statePath := filepath.Join(t.TempDir(), "links.json")
	connections := []interfaceintent.Connection{
		externalConnection(tunnelUnderlayName),
		tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, new(uint8(32)), new(uint32(1400))),
	}
	requireTunnelReady(t, reconcileTunnel(t, newTunnelReconciler(t, statePath), connections...))
	created := tunnelDevice(t, tunnelName)

	result := reconcileTunnel(t, newTunnelReconciler(t, statePath), connections...)

	requireTunnelReady(t, result)
	if result.Operation != "reconcile" {
		t.Fatalf("restart operation = %q, want reconcile", result.Operation)
	}
	adopted := tunnelDevice(t, tunnelName)
	if adopted.Attrs().Index != created.Attrs().Index || result.IfIndex != created.Attrs().Index {
		t.Fatalf(
			"restart recreated the tunnel: index %d became %d",
			created.Attrs().Index,
			adopted.Attrs().Index,
		)
	}
	requireTunnelAttributes(t, adopted, underlay, tunnelRemoteOuter, 32, 1400)
}

func TestOwnedTunnelWaitsForUnderlay(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	statePath := filepath.Join(t.TempDir(), "links.json")
	reconciler := newTunnelReconciler(t, statePath)
	independent := interfaceintent.Connection{
		ID:    "independent",
		Name:  "independent",
		Owner: interfaceintent.OwnerMWAN,
		Link:  &interfaceintent.Link{Kind: interfaceintent.KindBridge},
	}
	connections := []interfaceintent.Connection{
		tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, nil),
		independent,
		externalConnection(tunnelUnderlayName),
	}

	results, err := reconciler.Reconcile(t.Context(), tunnelTestLog(), connections, nil)
	if err != nil || len(results) != 2 {
		t.Fatalf("missing underlay reconcile: results=%+v err=%v", results, err)
	}

	tunnelResult := results[0]
	if tunnelResult.Status != netstate.OwnedLinkWaiting ||
		tunnelResult.Operation != "wait-for-underlay" ||
		tunnelResult.Dependency != tunnelUnderlayName ||
		tunnelResult.Err == nil ||
		!strings.Contains(
			tunnelResult.Err.Error(),
			"tunnel underlay is not present: "+tunnelUnderlayName,
		) {
		t.Fatalf("missing underlay result = %+v", tunnelResult)
	}
	if results[1].Name != independent.Name || results[1].Status != netstate.OwnedLinkReady {
		t.Fatalf("the tunnel without an underlay blocked the independent link: %+v", results[1])
	}
	if _, err := netlink.LinkByName(tunnelName); !IsLinkNotFound(err) {
		t.Fatalf("tunnel exists without its underlay: %v", err)
	}

	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	result := reconcileTunnel(t, reconciler, connections...)

	requireTunnelReady(t, result)
	device := tunnelDevice(t, tunnelName)
	if device.Attrs().ParentIndex != underlay.Attrs().Index {
		t.Fatalf("underlay index = %d, want %d", device.Attrs().ParentIndex, underlay.Attrs().Index)
	}
}

const (
	raLifetimeChildEnv = "MWAN_RA_LIFETIME_TEST_CHILD"
	raTestPrefix       = "2001:db8:523:"
	raTestPrefixAddr   = "2001:db8:523::"
	raAllNodesAddr     = "ff02::1"
)

func TestMonitorObservesRALifetimes(t *testing.T) {
	if os.Getenv(raLifetimeChildEnv) == "1" {
		runMonitorRALifetimeChild(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("network namespace requires root")
	}
	child := exec.Command(os.Args[0], "-test.run=^TestMonitorObservesRALifetimes$")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), raLifetimeChildEnv+"=1")
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated RA lifetime test: %v: %s", err, output)
	}
}

func runMonitorRALifetimeChild(t *testing.T) {
	const clientName = "ra-life-client"
	const routerName = "ra-life-router"
	const routerAddress = "fe80::1"
	clientVeth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{
			Name:         clientName,
			HardwareAddr: net.HardwareAddr{0x02, 0, 0x5e, 0, 0x05, 0x23},
		},
		PeerName: routerName,
	}
	if err := netlink.LinkAdd(clientVeth); err != nil {
		t.Fatal(err)
	}
	client, err := netlink.LinkByName(clientName)
	if err != nil {
		t.Fatal(err)
	}
	router, err := netlink.LinkByName(routerName)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"accept_ra":     "2",
		"autoconf":      "1",
		"use_tempaddr":  "0",
		"addr_gen_mode": "1",
		"dad_transmits": "1",
	} {
		path := fmt.Sprintf("/proc/sys/net/ipv6/conf/%s/%s", clientName, key)
		if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.LinkSetUp(router); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(client); err != nil {
		t.Fatal(err)
	}
	setRALinkLocal(t, router, routerAddress+"/64")
	setRALinkLocal(t, client, "fe80::2/64")
	waitRALinkLocal(t, router)
	waitRALinkLocal(t, client)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	monitor := NewMonitor(ctx, logger, MonitorConfig{Iface: clientName})
	waitObservedSnapshot(
		t,
		monitor.Events,
		func(snapshot *netstate.Snapshot) bool {
			return snapshot.IfIndex == client.Attrs().Index && snapshot.LinkUp
		},
	)
	routerInterface, err := net.InterfaceByName(routerName)
	if err != nil {
		t.Fatal(err)
	}
	conn, _, err := ndp.Listen(routerInterface, routerAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ra := &ndp.RouterAdvertisement{
		CurrentHopLimit: 64,
		Options: []ndp.Option{
			&ndp.PrefixInformation{
				PrefixLength:                   64,
				Prefix:                         netip.MustParseAddr(raTestPrefixAddr),
				OnLink:                         true,
				AutonomousAddressConfiguration: true,
				PreferredLifetime:              3 * time.Second,
				ValidLifetime:                  5 * time.Second,
			},
		},
	}
	allNodes := netip.MustParseAddr(raAllNodesAddr)
	if err := conn.WriteTo(ra, nil, allNodes); err != nil {
		t.Fatal(err)
	}

	deadline := time.NewTimer(13 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var addressCIDR string
	var checkedTentative, sawUsable, checkedUsable, sawDeprecated, sawDeleted bool
	for !sawDeleted {
		select {
		case event := <-monitor.Events:
			if event.Family != "inet6" || !strings.HasPrefix(event.CIDR, raTestPrefix) {
				continue
			}
			if event.IfIndex != client.Attrs().Index {
				t.Fatalf("RA address event used wrong interface: %+v", event)
			}
			if addressCIDR == "" {
				addressCIDR = event.CIDR
			} else if event.CIDR != addressCIDR {
				t.Fatalf("RA address changed from %s to %s", addressCIDR, event.CIDR)
			}
			if event.Kind == netstate.EvAddrDeleted {
				sawDeleted = true
				continue
			}
			if event.Kind != netstate.EvAddrAdded {
				continue
			}
			if event.Flags&netstate.IFAFTentative == 0 &&
				event.Flags&netstate.IFAFDeprecated == 0 &&
				event.PreferredLifetime > 0 &&
				event.ValidLifetime > event.PreferredLifetime {
				sawUsable = true
			}
		case <-tick.C:
			if !checkedTentative {
				addresses, err := netlink.AddrList(client, netlink.FAMILY_V6)
				if err != nil {
					t.Fatal(err)
				}
				for _, address := range addresses {
					if !strings.HasPrefix(address.IPNet.String(), raTestPrefix) {
						continue
					}
					if address.Flags&netstate.IFAFTentative != 0 {
						addressCIDR = address.IPNet.String()
						snapshot := raFreshSnapshot(t, logger, clientName)
						observed := raSnapshotAddress(t, snapshot, addressCIDR)
						if observed.Flags&netstate.IFAFTentative == 0 ||
							observed.ValidLifetime <= 0 {
							t.Fatalf("tentative snapshot address = %+v", observed)
						}
						checkedTentative = true
						break
					}
				}
			}
			if addressCIDR == "" {
				continue
			}
			kernelAddress, exists := raKernelAddress(t, client, addressCIDR)
			if !exists || !sawUsable {
				continue
			}
			if kernelAddress.Flags&netstate.IFAFDeprecated != 0 && !sawDeprecated {
				sawDeprecated = true
				snapshot := raFreshSnapshot(t, logger, clientName)
				address := raSnapshotAddress(t, snapshot, addressCIDR)
				if address.Flags&netstate.IFAFDeprecated == 0 || address.PreferredLifetime != 0 ||
					address.ValidLifetime <= 0 {
					t.Fatalf("deprecated snapshot address = %+v", address)
				}
			}
		case <-deadline.C:
			t.Fatalf(
				"RA lifecycle timed out: tentative_snapshot=%t usable=%t deprecated=%t deleted=%t cidr=%s",
				checkedTentative,
				sawUsable,
				sawDeprecated,
				sawDeleted,
				addressCIDR,
			)
		}
		if sawUsable && !checkedUsable && !sawDeprecated {
			snapshot := raFreshSnapshot(t, logger, clientName)
			address := raSnapshotAddress(t, snapshot, addressCIDR)
			if address.Flags&(netstate.IFAFTentative|netstate.IFAFDeprecated) != 0 ||
				address.PreferredLifetime <= 0 || address.ValidLifetime <= address.PreferredLifetime {
				t.Fatalf("usable snapshot address = %+v", address)
			}
			kernelAddress, exists := raKernelAddress(t, client, addressCIDR)
			if !exists ||
				kernelAddress.Flags&(netstate.IFAFTentative|netstate.IFAFDeprecated) != 0 {
				t.Fatalf("usable kernel address = %+v, present=%t", kernelAddress, exists)
			}
			checkedUsable = true
		}
	}
	if !checkedTentative || !sawUsable || !checkedUsable || !sawDeprecated {
		t.Fatalf(
			"incomplete RA lifecycle: tentative_snapshot=%t usable=%t usable_snapshot=%t deprecated=%t",
			checkedTentative,
			sawUsable,
			checkedUsable,
			sawDeprecated,
		)
	}
	if _, exists := raKernelAddress(t, client, addressCIDR); exists {
		t.Fatal("expired RA address remains in kernel")
	}
	snapshot := raFreshSnapshot(t, logger, clientName)
	for _, address := range snapshot.Addresses {
		if address.CIDR == addressCIDR {
			t.Fatalf("expired RA address remains in monitor snapshot: %+v", address)
		}
	}
}

func setRALinkLocal(t *testing.T, link netlink.Link, cidr string) {
	t.Helper()
	address, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatal(err)
	}
	address.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatalf("add link-local address %s to %s: %v", cidr, link.Attrs().Name, err)
	}
}

func waitRALinkLocal(t *testing.T, link netlink.Link) {
	t.Helper()
	if raLinkReady(t, link) {
		return
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if raLinkReady(t, link) {
				return
			}
		case <-deadline.C:
			t.Fatalf("carrier and link-local address were not ready on %s", link.Attrs().Name)
		}
	}
}

func raLinkReady(t *testing.T, link netlink.Link) bool {
	t.Helper()
	current, err := netlink.LinkByIndex(link.Attrs().Index)
	if err != nil {
		t.Fatal(err)
	}
	if current.Attrs().RawFlags&unix.IFF_LOWER_UP == 0 {
		return false
	}
	addresses, err := netlink.AddrList(current, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if address.IP.IsLinkLocalUnicast() && address.Flags&netstate.IFAFTentative == 0 {
			return true
		}
	}
	return false
}

func raKernelAddress(t *testing.T, link netlink.Link, cidr string) (netlink.Addr, bool) {
	t.Helper()
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if address.IPNet.String() == cidr {
			return address, true
		}
	}
	return netlink.Addr{}, false
}

func raFreshSnapshot(t *testing.T, logger *slog.Logger, iface string) *netstate.Snapshot {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	monitor := NewMonitor(ctx, logger, MonitorConfig{Iface: iface})
	return waitObservedSnapshot(
		t,
		monitor.Events,
		func(snapshot *netstate.Snapshot) bool {
			return snapshot.IfIndex != 0
		},
	)
}

func raSnapshotAddress(
	t *testing.T,
	snapshot *netstate.Snapshot,
	cidr string,
) netstate.CurrentAddr {
	t.Helper()
	for _, address := range snapshot.Addresses {
		if address.CIDR == cidr {
			return address
		}
	}
	t.Fatalf("RA address %s missing from monitor snapshot", cidr)
	return netstate.CurrentAddr{}
}

func TestOwnedLinkNamedAppliesHardwareAddressBeforeBridgeMembership(t *testing.T) {
	const (
		childEnv      = "MWAN_NAMED_MAC_BRIDGE_CHILD"
		childDeadline = 15 * time.Second
	)
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}

		childCtx, cancel := context.WithTimeout(t.Context(), childDeadline)
		defer cancel()
		child := exec.CommandContext(childCtx, os.Args[0], "-test.run=^"+t.Name()+"$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated named link MAC/bridge test: %v: %s", err, output)
		}

		return
	}

	const (
		bridgeName    = "br-mac-test"
		slaveName     = "named-slave0"
		configuredMAC = "02:00:5e:00:53:77"
		updatedMAC    = "02:00:5e:00:53:88"
	)

	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: slaveName},
	}); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(t.TempDir(), "owned-links.json")
	reconciler, err := NewOwnedLinkReconciler(statePath, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	bridgeConn := interfaceintent.Connection{
		ID:    connectionid.ID("br-id"),
		Name:  bridgeName,
		Owner: interfaceintent.OwnerMWAN,
		Link:  &interfaceintent.Link{Kind: interfaceintent.KindBridge},
	}
	slaveConn := interfaceintent.Connection{
		ID:    connectionid.ID("slave-id"),
		Name:  slaveName,
		Owner: interfaceintent.OwnerMWAN,
		Link: &interfaceintent.Link{
			Kind:            interfaceintent.KindNamed,
			HardwareAddress: configuredMAC,
			BridgeMaster:    bridgeName,
		},
	}

	results, err := reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile initial: %v", err)
	}

	for _, res := range results {
		if res.Status != netstate.OwnedLinkReady {
			t.Fatalf("initial result %+v, want netstate.OwnedLinkReady", res)
		}
	}

	slaveLink, err := netlink.LinkByName(slaveName)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.EqualFold(slaveLink.Attrs().HardwareAddr.String(), configuredMAC) {
		t.Fatalf("kernel MAC = %s, want %s", slaveLink.Attrs().HardwareAddr, configuredMAC)
	}

	record, ok := reconciler.state.Memberships["slave-id"]
	if !ok || !strings.EqualFold(record.SlaveMAC, configuredMAC) {
		t.Fatalf("recorded membership = %+v (ok=%t), want SlaveMAC %s", record, ok, configuredMAC)
	}

	// Changing HardwareAddress while already attached updates the recorded SlaveMAC.
	slaveConn.Link.HardwareAddress = updatedMAC
	results, err = reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile MAC update: %v", err)
	}

	for _, res := range results {
		if res.Status != netstate.OwnedLinkReady {
			t.Fatalf("MAC update result %+v, want netstate.OwnedLinkReady", res)
		}
	}

	record, ok = reconciler.state.Memberships["slave-id"]
	if !ok || !strings.EqualFold(record.SlaveMAC, updatedMAC) {
		t.Fatalf("updated membership = %+v (ok=%t), want SlaveMAC %s", record, ok, updatedMAC)
	}

	// A syntactically valid multicast MAC fails LinkSetHardwareAddr in the kernel
	// and restores the prior SlaveMAC in memory and on disk.
	slaveConn.Link.HardwareAddress = "01:00:5e:00:53:99"
	results, err = reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile rejected MAC: %v", err)
	}

	slaveFailed := false
	for _, res := range results {
		if res.ConnectionID == "slave-id" {
			slaveFailed = res.Status == netstate.OwnedLinkFailed && res.Err != nil
		}
	}

	if !slaveFailed {
		t.Fatalf("expected netstate.OwnedLinkFailed for multicast MAC update, got %+v", results)
	}

	reloaded, err := NewOwnedLinkReconciler(statePath, testJournalIO())
	if err != nil {
		t.Fatalf("reload reconciler after MAC rollback: %v", err)
	}

	record, ok = reloaded.state.Memberships["slave-id"]
	if !ok || !strings.EqualFold(record.SlaveMAC, updatedMAC) {
		t.Fatalf(
			"persisted membership after rollback = %+v (ok=%t), want SlaveMAC %s",
			record,
			ok,
			updatedMAC,
		)
	}

	// A write-ahead save failure stops before mutating the kernel interface MAC.
	blockingDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockingDir, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}

	reconciler.statePath = filepath.Join(blockingDir, "owned-links.json")
	slaveConn.Link.HardwareAddress = "02:00:5e:00:53:99"
	results, err = reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile failed write-ahead save: %v", err)
	}

	slaveLink, err = netlink.LinkByName(slaveName)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.EqualFold(slaveLink.Attrs().HardwareAddr.String(), updatedMAC) {
		t.Fatalf(
			"kernel MAC mutated despite write-ahead save failure: got %s, want %s",
			slaveLink.Attrs().HardwareAddr,
			updatedMAC,
		)
	}

	reconciler.statePath = statePath
	slaveConn.Link.HardwareAddress = updatedMAC

	// Removing BridgeMaster detaches the slave using the recorded SlaveMAC.
	slaveConn.Link.BridgeMaster = ""
	results, err = reconciler.Reconcile(
		t.Context(),
		log,
		[]interfaceintent.Connection{bridgeConn, slaveConn},
		nil,
	)
	if err != nil {
		t.Fatalf("Reconcile detach: %v", err)
	}

	for _, res := range results {
		if res.Status != netstate.OwnedLinkReady {
			t.Fatalf("detach result %+v, want netstate.OwnedLinkReady", res)
		}
	}

	detachedLink, err := netlink.LinkByName(slaveName)
	if err != nil {
		t.Fatal(err)
	}

	if detachedLink.Attrs().MasterIndex != 0 {
		t.Fatalf("detached slave MasterIndex = %d, want 0", detachedLink.Attrs().MasterIndex)
	}
}

func TestOwnedVLANPrunesWithRemoteVethIndexCollision(t *testing.T) {
	const childEnvironment = "MWAN_OWNED_VLAN_REMOTE_VETH_CHILD"
	if os.Getenv(childEnvironment) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}

		child := exec.Command(
			os.Args[0],
			"-test.v",
			"-test.run=^TestOwnedVLANPrunesWithRemoteVethIndexCollision$",
		)
		child.Env = append(os.Environ(), childEnvironment+"=1")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		output, err := child.CombinedOutput()
		t.Logf("%s", output)
		if err != nil {
			t.Fatal(err)
		}

		return
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	local, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	remote, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	if err := netns.Set(local); err != nil {
		t.Fatal(err)
	}

	localHandle, err := netlink.NewHandleAt(local)
	if err != nil {
		t.Fatal(err)
	}
	defer localHandle.Close()
	remoteHandle, err := netlink.NewHandleAt(remote)
	if err != nil {
		t.Fatal(err)
	}
	defer remoteHandle.Close()

	mac, err := net.ParseMAC("02:00:5e:39:70:01")
	if err != nil {
		t.Fatal(err)
	}

	if err := localHandle.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{
			Name:         "diag-parent",
			HardwareAddr: mac,
		},
	}); err != nil {
		t.Fatal(err)
	}

	parentLink, err := localHandle.LinkByName("diag-parent")
	if err != nil {
		t.Fatal(err)
	}

	if err := localHandle.LinkSetUp(parentLink); err != nil {
		t.Fatal(err)
	}

	parent := interfaceintent.Connection{
		ID:    "diag-parent",
		Name:  "diag-parent",
		Owner: interfaceintent.OwnerExternal,
		Link: &interfaceintent.Link{
			Kind:  interfaceintent.KindPhysical,
			Match: interfaceintent.Match{HardwareAddress: mac.String()},
		},
	}
	owned := interfaceintent.Connection{
		ID:    "diag-vlan",
		Name:  "diag-vlan",
		Owner: interfaceintent.OwnerMWAN,
		Link: &interfaceintent.Link{
			Kind: interfaceintent.KindVLAN,
			VLAN: &interfaceintent.VLAN{Parent: parent.Name, ID: 397},
		},
	}
	journal := filepath.Join(t.TempDir(), "links.json")
	reconciler, err := NewOwnedLinkReconciler(journal, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	results, err := reconciler.Reconcile(
		t.Context(),
		logger,
		[]interfaceintent.Connection{parent, owned},
		nil,
	)
	if err != nil || len(results) != 1 || results[0].Status != netstate.OwnedLinkReady {
		t.Fatalf("install VLAN: results=%+v error=%v", results, err)
	}

	vlan, err := localHandle.LinkByName(owned.Name)
	if err != nil {
		t.Fatal(err)
	}

	if err := remoteHandle.LinkAdd(&netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: "diag-remote", Index: vlan.Attrs().Index},
		PeerName:      "diag-unrelated",
		PeerNamespace: netlink.NsFd(local),
	}); err != nil {
		t.Fatal(err)
	}

	peer, err := remoteHandle.LinkByName("diag-remote")
	if err != nil {
		t.Fatal(err)
	}

	unrelated, err := localHandle.LinkByName("diag-unrelated")
	if err != nil {
		t.Fatal(err)
	}

	attributes := unrelated.Attrs()
	t.Logf(
		"VLAN index=%d alias=%s; remote peer index=%d; local veth index=%d parent_index=%d netnsid=%d master_index=%d",
		vlan.Attrs().Index,
		vlan.Attrs().Alias,
		peer.Attrs().Index,
		attributes.Index,
		attributes.ParentIndex,
		attributes.NetNsID,
		attributes.MasterIndex,
	)
	if attributes.ParentIndex != vlan.Attrs().Index || peer.Attrs().Index != vlan.Attrs().Index ||
		attributes.NetNsID < 0 || attributes.MasterIndex != 0 {
		t.Fatal("kernel did not create the requested cross-namespace index collision")
	}

	restarted, err := NewOwnedLinkReconciler(journal, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}

	results, err = restarted.Reconcile(
		t.Context(),
		logger,
		[]interfaceintent.Connection{parent},
		nil,
	)
	if err != nil || len(results) != 1 || results[0].Status != netstate.OwnedLinkRemoved {
		t.Fatalf("prune with unrelated veth: results=%+v error=%v", results, err)
	}

	if _, err := localHandle.LinkByName(owned.Name); !IsLinkNotFound(err) {
		t.Fatalf("expected kernel to remove VLAN: %v", err)
	}

	if _, err := localHandle.LinkByName("diag-unrelated"); err != nil {
		t.Fatalf("unrelated veth must remain: %v", err)
	}
}
