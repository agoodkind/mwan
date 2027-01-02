//go:build netns

package netlink

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"

	"goodkind.io/mwan/core/netstate"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/mdlayher/packet"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/connectionid"
	"goodkind.io/mwan/core/interfaceintent"
)

const (
	tunnelChildEnv      = "MWAN_OWNED_TUNNEL_CHILD"
	tunnelName          = "mwan6in4"
	tunnelUnderlayName  = "tun-under"
	tunnelLocalOuter    = "192.0.2.1"
	tunnelRemoteOuter   = "192.0.2.2"
	tunnelLocalInner    = "2001:db8:41::1"
	tunnelRemoteInner   = "2001:db8:41::2"
	tunnelCaptureWindow = 5 * time.Second
)

func enterTunnelNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(tunnelChildEnv) == t.Name() {
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("network namespace requires root")
	}
	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), tunnelChildEnv+"="+t.Name())
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("isolated tunnel test: %v: %s", err, output)
	}
	return false
}

func tunnelTestLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func addTunnelUnderlay(t *testing.T, name string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: name},
	}); err != nil {
		t.Fatalf("create underlay %s: %v", name, err)
	}
	underlay, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(underlay); err != nil {
		t.Fatal(err)
	}
	return underlay
}

func externalConnection(name string) interfaceintent.Connection {
	return interfaceintent.Connection{
		ID:    connectionid.ID(name),
		Name:  name,
		Owner: interfaceintent.OwnerExternal,
	}
}

func tunnelConnection(
	underlay string,
	remote string,
	ttl *uint8,
	mtu *uint32,
) interfaceintent.Connection {
	return namedTunnelConnection(tunnelName, underlay, remote, ttl, mtu)
}

func namedTunnelConnection(
	name string,
	underlay string,
	remote string,
	ttl *uint8,
	mtu *uint32,
) interfaceintent.Connection {
	return interfaceintent.Connection{
		ID:    connectionid.ID(name),
		Name:  name,
		Owner: interfaceintent.OwnerMWAN,
		Link: &interfaceintent.Link{
			Kind: interfaceintent.KindTunnel,
			MTU:  mtu,
			Tunnel: &interfaceintent.Tunnel{
				Protocol: interfaceintent.TunnelProtocol6in4,
				Underlay: underlay,
				Remote:   netip.MustParseAddr(remote),
				Local:    netip.MustParseAddr(tunnelLocalOuter),
				TTL:      ttl,
			},
		},
	}
}

func newTunnelReconciler(t *testing.T, statePath string) *OwnedLinkReconciler {
	t.Helper()
	reconciler, err := NewOwnedLinkReconciler(statePath, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	return reconciler
}

func reconcileTunnel(
	t *testing.T,
	reconciler *OwnedLinkReconciler,
	connections ...interfaceintent.Connection,
) netstate.OwnedLinkResult {
	t.Helper()
	results, err := reconciler.Reconcile(t.Context(), tunnelTestLog(), connections, nil)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	for _, result := range results {
		if result.Name == tunnelName {
			return result
		}
	}
	t.Fatalf("no result for %s in %+v", tunnelName, results)
	return netstate.OwnedLinkResult{}
}

func requireTunnelReady(t *testing.T, result netstate.OwnedLinkResult) {
	t.Helper()
	if result.Status != netstate.OwnedLinkReady || result.Err != nil {
		t.Fatalf("tunnel result = %+v", result)
	}
}

func tunnelDevice(t *testing.T, name string) *netlink.Sittun {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("find %s: %v", name, err)
	}
	device, ok := link.(*netlink.Sittun)
	if !ok {
		t.Fatalf("%s has kernel type %s, want sit", name, link.Type())
	}
	return device
}

func requireTunnelAttributes(
	t *testing.T,
	device *netlink.Sittun,
	underlay netlink.Link,
	remote string,
	ttl uint8,
	mtu int,
) {
	t.Helper()
	if !device.Remote.Equal(net.ParseIP(remote)) ||
		!device.Local.Equal(net.ParseIP(tunnelLocalOuter)) {
		t.Fatalf(
			"tunnel endpoints local=%s remote=%s, want local=%s remote=%s",
			device.Local,
			device.Remote,
			tunnelLocalOuter,
			remote,
		)
	}
	if device.Ttl != ttl {
		t.Fatalf("tunnel TTL = %d, want %d", device.Ttl, ttl)
	}
	if device.Attrs().MTU != mtu {
		t.Fatalf("tunnel MTU = %d, want %d", device.Attrs().MTU, mtu)
	}
	if device.Attrs().ParentIndex != underlay.Attrs().Index {
		t.Fatalf(
			"tunnel underlay index = %d, want %d (%s)",
			device.Attrs().ParentIndex,
			underlay.Attrs().Index,
			underlay.Attrs().Name,
		)
	}
	if device.Proto != unix.IPPROTO_IPV6 {
		t.Fatalf("tunnel inner protocol = %d, want %d", device.Proto, unix.IPPROTO_IPV6)
	}
	if device.Attrs().Flags&net.FlagUp == 0 {
		t.Fatal("tunnel is administratively down")
	}
}

func mustTunnelAddress(t *testing.T, cidr string) *netlink.Addr {
	t.Helper()
	address, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatal(err)
	}
	if address.IP.To4() == nil {
		// The exchange starts immediately. A tentative IPv6 address rejects connections.
		address.Flags = unix.IFA_F_NODAD
	}
	return address
}

const (
	vxlanChildEnv        = "MWAN_OWNED_VXLAN_CHILD"
	vxlanName            = "mwan-vxlan"
	vxlanUnderlayName    = "vx-under"
	vxlanSourcePortMin   = 49152
	vxlanSourcePortMax   = 49153
	vxlanDestinationPort = 4789
	vxlanOuterTOS        = 32
	vxlanOuterTTL        = 48
)

func enterVXLANNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv(vxlanChildEnv) == t.Name() {
		return true
	}
	if os.Geteuid() != 0 {
		t.Fatal("owned VXLAN tests require a privileged network namespace")
	}
	deadline, bounded := t.Deadline()
	if !bounded {
		t.Fatal("owned VXLAN tests require a test deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		t.Fatal("VXLAN namespace started after the test deadline")
	}
	child := exec.CommandContext(
		t.Context(),
		os.Args[0],
		"-test.run=^"+regexp.QuoteMeta(t.Name())+"$",
		"-test.timeout="+remaining.String(),
		"-test.v",
	)
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	child.Env = append(os.Environ(), vxlanChildEnv+"="+t.Name())
	output, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated VXLAN test: %v: %s", err, output)
	}
	t.Log(string(output))
	return false
}

func vxlanConnection() interfaceintent.Connection {
	connection := namedTunnelConnection(
		vxlanName,
		vxlanUnderlayName,
		tunnelRemoteOuter,
		new(uint8(vxlanOuterTTL)),
		nil,
	)
	connection.Link.Tunnel.Protocol = interfaceintent.TunnelProtocolVXLAN
	connection.Link.Tunnel.VXLAN = &interfaceintent.VXLAN{
		VNI:             0,
		SourcePortMin:   vxlanSourcePortMin,
		SourcePortMax:   vxlanSourcePortMax,
		DestinationPort: vxlanDestinationPort,
		TOS:             vxlanOuterTOS,
	}
	return connection
}

func reconcileVXLAN(
	t *testing.T,
	reconciler *OwnedLinkReconciler,
	connection interfaceintent.Connection,
	underlays ...interfaceintent.Connection,
) netstate.OwnedLinkResult {
	t.Helper()
	results, err := reconciler.Reconcile(
		t.Context(),
		tunnelTestLog(),
		append(underlays, connection),
		nil,
	)
	if err != nil {
		t.Fatalf("reconcile VXLAN links: %v", err)
	}
	for _, result := range results {
		if result.ConnectionID == connection.ID.String() {
			return result
		}
	}
	t.Fatalf("VXLAN result omitted connection %s: %+v", connection.ID, results)
	return netstate.OwnedLinkResult{}
}

func vxlanDevice(t *testing.T, name string) *netlink.Vxlan {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	device, ok := link.(*netlink.Vxlan)
	if !ok {
		t.Fatalf("%s has type %s, expected vxlan", name, link.Type())
	}
	return device
}

func requireVXLANAttributes(
	t *testing.T,
	device *netlink.Vxlan,
	connection interfaceintent.Connection,
	underlay netlink.Link,
) {
	t.Helper()
	tunnel := connection.Link.Tunnel
	settings := tunnel.VXLAN
	if device.VxlanId != int(settings.VNI) || device.VtepDevIndex != underlay.Attrs().Index ||
		device.Port != int(settings.DestinationPort) || device.PortLow != int(
		settings.SourcePortMin,
	) || device.PortHigh != int(settings.SourcePortMax) ||
		device.TTL != int(*tunnel.TTL) || device.TOS != int(
		settings.TOS,
	) || device.Learning || device.MasterIndex != 0 || !device.UDPCSum ||
		tunnelEndpoint(
			device.SrcAddr,
		) != tunnel.Local || tunnelEndpoint(device.Group) != tunnel.Remote {
		t.Fatalf(
			"VXLAN device differs from configured fields: device=%+v tunnel=%+v settings=%+v",
			device,
			tunnel,
			settings,
		)
	}
	expectedMTU := underlay.Attrs().MTU - interfaceintent.TunnelVXLANOverhead
	if connection.Link.MTU != nil {
		expectedMTU = int(*connection.Link.MTU)
	}
	if device.MTU != expectedMTU {
		t.Fatalf("VXLAN MTU=%d expected=%d", device.MTU, expectedMTU)
	}
}

func TestOwnedKernelPolicyARP(t *testing.T) {
	const childEnv = "MWAN_OWNED_KERNEL_ARP_CHILD"
	if os.Getenv(childEnv) != "1" {
		child := exec.CommandContext(
			t.Context(),
			os.Args[0],
			"-test.run=^TestOwnedKernelPolicyARP$",
			"-test.v",
		)
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		output, err := child.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated ARP ownership test: %v: %s", err, output)
		}
		t.Log(string(output))
		return
	}

	const transitIP = "198.51.100.1"
	provider, providerPeer := kernelARPLink(t, "arp-provider", "provider-peer", "192.0.2.1/24")
	transit, transitPeer := kernelARPLink(t, "arp-transit", "transit-peer", transitIP+"/24")
	external, _ := kernelARPLink(t, "arp-external", "external-peer", "203.0.113.1/24")
	connections := []interfaceintent.Connection{
		kernelARPConnection(provider, interfaceintent.OwnerMWAN, interfaceintent.RoleProvider),
		kernelARPConnection(transit, interfaceintent.OwnerMWAN, interfaceintent.RoleInternal),
		kernelARPConnection(
			external,
			interfaceintent.OwnerExternal,
			interfaceintent.RoleManagement,
		),
	}
	results := make([]netstate.OwnedLinkResult, 0, len(connections))
	for i, link := range []netlink.Link{provider, transit, external} {
		results = append(
			results,
			netstate.OwnedLinkResult{
				ConnectionID: connections[i].ID.String(),
				Name:         link.Attrs().Name,
				ActualName:   link.Attrs().Name,
				IfIndex:      link.Attrs().Index,
				Status:       netstate.OwnedLinkReady,
			},
		)
	}
	sysctl := NewProcSysctlRunner(slog.Default(), false)
	for _, iface := range []string{
		"all",
		"default",
		provider.Attrs().Name,
		transit.Attrs().Name,
		external.Attrs().Name,
	} {
		assertKernelARPSetting(t, sysctl, iface, "0")
	}
	assertKernelARPReply(t, providerPeer, transitIP, provider.Attrs().HardwareAddr)
	assertKernelARPReply(t, transitPeer, transitIP, transit.Attrs().HardwareAddr)

	journal := filepath.Join(t.TempDir(), "kernel-policy.json")
	reconciler, err := NewOwnedKernelPolicyReconciler(journal, sysctl, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	if err := reconciler.Reconcile(t.Context(), connections, results); err != nil {
		t.Fatal(err)
	}
	assertKernelARPSetting(t, sysctl, provider.Attrs().Name, "1")
	assertKernelARPSetting(t, sysctl, transit.Attrs().Name, "1")
	for _, iface := range []string{"all", "default", external.Attrs().Name} {
		assertKernelARPSetting(t, sysctl, iface, "0")
	}
	assertKernelARPReply(t, providerPeer, transitIP, nil)
	assertKernelARPReply(t, transitPeer, transitIP, transit.Attrs().HardwareAddr)

	restarted, err := NewOwnedKernelPolicyReconciler(journal, sysctl, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Reconcile(t.Context(), connections, results); err != nil {
		t.Fatal(err)
	}
	assertKernelARPReply(t, providerPeer, transitIP, nil)
	connections[0].Owner = interfaceintent.OwnerExternal
	connections[1].Owner = interfaceintent.OwnerExternal
	if err := restarted.Reconcile(t.Context(), connections, results); err != nil {
		t.Fatal(err)
	}
	assertKernelARPSetting(t, sysctl, provider.Attrs().Name, "0")
	assertKernelARPSetting(t, sysctl, transit.Attrs().Name, "0")
	assertKernelARPReply(t, providerPeer, transitIP, provider.Attrs().HardwareAddr)
	assertKernelARPReply(t, transitPeer, transitIP, transit.Attrs().HardwareAddr)
}

func kernelARPLink(t *testing.T, name, peerName, address string) (netlink.Link, *net.Interface) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		PeerName:  peerName,
	}); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, parsed); err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []netlink.Link{link, peer} {
		if err := netlink.LinkSetUp(device); err != nil {
			t.Fatal(err)
		}
	}
	device, err := net.InterfaceByName(peerName)
	if err != nil {
		t.Fatal(err)
	}
	return link, device
}

func kernelARPConnection(
	link netlink.Link,
	owner interfaceintent.Owner,
	role interfaceintent.Role,
) interfaceintent.Connection {
	return interfaceintent.Connection{
		ID:    connectionid.ID(link.Attrs().Name),
		Name:  link.Attrs().Name,
		Owner: owner,
		Roles: role,
		Link: &interfaceintent.Link{
			Kind:  interfaceintent.KindPhysical,
			Match: interfaceintent.Match{HardwareAddress: link.Attrs().HardwareAddr.String()},
		},
	}
}

func assertKernelARPSetting(t *testing.T, sysctl netstate.SysctlRunner, iface, expected string) {
	t.Helper()
	value, err := sysctl.Get(t.Context(), "net.ipv4.conf."+iface+".arp_ignore")
	if err != nil || value != expected {
		t.Fatalf("%s arp_ignore = %q, want %s: %v", iface, value, expected, err)
	}
}

func assertKernelARPReply(
	t *testing.T,
	peer *net.Interface,
	target string,
	expected net.HardwareAddr,
) {
	t.Helper()
	connection, err := packet.Listen(peer, packet.Raw, unix.ETH_P_ARP, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	const replyTimeout = 300 * time.Millisecond
	if err := connection.SetDeadline(time.Now().Add(replyTimeout)); err != nil {
		t.Fatal(err)
	}
	broadcast := net.HardwareAddr{255, 255, 255, 255, 255, 255}
	targetIP := net.ParseIP(target).To4()
	frame := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(
		frame,
		gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{
			SrcMAC:       peer.HardwareAddr,
			DstMAC:       broadcast,
			EthernetType: layers.EthernetTypeARP,
		},
		&layers.ARP{
			AddrType:          layers.LinkTypeEthernet,
			Protocol:          layers.EthernetTypeIPv4,
			HwAddressSize:     6,
			ProtAddressSize:   4,
			Operation:         layers.ARPRequest,
			SourceHwAddress:   peer.HardwareAddr,
			SourceProtAddress: net.IPv4(198, 51, 100, 2).To4(),
			DstHwAddress:      make([]byte, 6),
			DstProtAddress:    targetIP,
		},
	); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.WriteTo(
		frame.Bytes(),
		&packet.Addr{HardwareAddr: broadcast},
	); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1500)
	for {
		count, _, err := connection.ReadFrom(buffer)
		if err != nil {
			var timeout net.Error
			if expected == nil && errors.As(err, &timeout) && timeout.Timeout() {
				return
			}
			t.Fatalf("ARP reply for %s on %s: %v", target, peer.Name, err)
		}
		decoded := gopacket.NewPacket(buffer[:count], layers.LayerTypeEthernet, gopacket.Default)
		reply, ok := decoded.Layer(layers.LayerTypeARP).(*layers.ARP)
		if !ok || reply.Operation != layers.ARPReply ||
			!bytes.Equal(reply.SourceProtAddress, targetIP) {
			continue
		}
		if expected == nil || !bytes.Equal(reply.SourceHwAddress, expected) {
			t.Fatalf(
				"ARP reply for %s on %s used %s, want %s",
				target,
				peer.Name,
				net.HardwareAddr(reply.SourceHwAddress),
				expected,
			)
		}
		return
	}
}

func TestOwnedRecoveryRetainsOnlyValidAssociations(t *testing.T) {
	const childEnv = "MWAN_OWNED_RECOVERY_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(
			os.Args[0],
			"-test.run=^TestOwnedRecoveryRetainsOnlyValidAssociations$",
		)
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated owned recovery test: %v: %s", err, output)
		}
		return
	}

	const linkName = "owned-recover0"
	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: linkName, Alias: "old"},
	}); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName(linkName)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	connection := interfaceintent.Connection{ID: "owned-recovery-test", Name: linkName}
	ready := netstate.OwnedLinkResult{
		ConnectionID: connection.ID.String(),
		Name:         linkName,
		ActualName:   linkName,
		IfIndex:      link.Attrs().Index,
		Status:       netstate.OwnedLinkReady,
	}
	statePath := filepath.Join(t.TempDir(), "owned-recovery.json")
	reconciler, err := NewOwnedStaticReconciler(statePath, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	iana := netip.MustParsePrefix("2001:db8:2::100/128")
	npt := netip.MustParsePrefix("2001:db8:30::1/128")
	oldStatic := netip.MustParsePrefix("2001:db8:2::10/128")
	newStatic := netip.MustParsePrefix("2001:db8:2::11/128")
	initial := interfaceintent.Family{
		Addresses: []interfaceintent.Address{{Prefix: iana}, {Prefix: npt}, {Prefix: oldStatic}},
	}
	if err := reconciler.ReconcileFamilyRoutes(
		context.Background(),
		connection,
		"ipv6",
		initial,
		nil,
		ready,
	); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewOwnedStaticReconciler(statePath, testJournalIO())
	if err != nil {
		t.Fatal(err)
	}
	current := interfaceintent.Family{Addresses: []interfaceintent.Address{{Prefix: newStatic}}}
	now := time.Now()
	pdValidUntil := now.Add(150 * time.Millisecond)
	ianaValidUntil := now.Add(5 * time.Second)
	retention := netstate.RecordedRetention{
		All: false,
		Prefixes: map[netip.Prefix]bool{
			iana: now.Before(ianaValidUntil),
			npt:  now.Before(pdValidUntil),
		},
	}
	if err := restarted.ReconcileFamilyRoutesWithLifetimesRetaining(
		context.Background(),
		connection,
		"ipv6",
		current,
		nil,
		ready,
		nil,
		retention,
	); err != nil {
		t.Fatal(err)
	}
	assertOwnedRecoveryAddress(t, link, iana, true)
	assertOwnedRecoveryAddress(t, link, npt, true)
	assertOwnedRecoveryAddress(t, link, oldStatic, false)
	assertOwnedRecoveryAddress(t, link, newStatic, true)
	time.Sleep(max(pdValidUntil.Sub(time.Now()), 0) + 10*time.Millisecond)
	now = time.Now()
	if !now.Before(ianaValidUntil) || now.Before(pdValidUntil) {
		t.Fatalf(
			"original association deadlines did not differ: IA_NA=%s PD=%s now=%s",
			ianaValidUntil,
			pdValidUntil,
			now,
		)
	}
	retention = netstate.RecordedRetention{
		All:      false,
		Prefixes: map[netip.Prefix]bool{iana: now.Before(ianaValidUntil)},
	}
	if err := restarted.ReconcileFamilyRoutesWithLifetimesRetaining(
		context.Background(),
		connection,
		"ipv6",
		current,
		nil,
		ready,
		nil,
		retention,
	); err != nil {
		t.Fatal(err)
	}
	assertOwnedRecoveryAddress(t, link, iana, true)
	assertOwnedRecoveryAddress(t, link, npt, false)

	if err := netlink.LinkSetAlias(link, "new"); err != nil {
		t.Fatal(err)
	}
	if err := restarted.ReconcileFamilyRoutesWithLifetimesRetaining(
		context.Background(),
		connection,
		"ipv6",
		interfaceintent.Family{},
		nil,
		ready,
		nil,
		retention,
	); err != nil {
		t.Fatal(err)
	}
	if len(restarted.journal.Objects) != 0 {
		t.Fatalf("old link identity retained journal entries: %+v", restarted.journal.Objects)
	}
}

func assertOwnedRecoveryAddress(t *testing.T, link netlink.Link, prefix netip.Prefix, want bool) {
	t.Helper()
	addresses, err := netlink.AddrList(link, unix.AF_INET6)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if address.IPNet.String() == prefix.String() {
			if !want {
				t.Fatalf("address %s remains installed", prefix)
			}
			return
		}
	}
	if want {
		t.Fatalf("address %s was removed", prefix)
	}
}
