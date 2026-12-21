//go:build netns

package netif

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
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

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/vishvananda/netlink"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/interfaceintent"
)

func TestOwnedOnLinkRouteLifecycle(t *testing.T) {
	const childEnv = "MWAN_OWNED_ON_LINK_ROUTE_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(os.Args[0], "-test.run=^TestOwnedOnLinkRouteLifecycle$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated owned route test: %v: %s", err, output)
		}
		return
	}

	const linkName = "owned-route0"
	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: linkName},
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
	address, err := netlink.ParseAddr("192.0.2.2/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}

	connection := interfaceintent.Connection{ID: "owned-route-test", Name: linkName}
	ready := OwnedLinkResult{
		ConnectionID: connection.ID.String(),
		Name:         linkName,
		ActualName:   linkName,
		IfIndex:      link.Attrs().Index,
		Status:       OwnedLinkReady,
	}
	statePath := filepath.Join(t.TempDir(), "owned-routes.json")
	reconciler, err := NewOwnedStaticReconciler(statePath)
	if err != nil {
		t.Fatal(err)
	}
	destination := netip.MustParsePrefix("198.51.100.0/24")
	onLink := OwnedRoute{
		Destination: destination,
		Gateway:     netip.MustParseAddr("0.0.0.0"),
		Metric:      397,
	}
	viaGateway := OwnedRoute{
		Destination: destination,
		Gateway:     netip.MustParseAddr("192.0.2.1"),
		Metric:      397,
	}
	reconcile := func(routes []OwnedRoute) {
		t.Helper()
		if err := reconciler.ReconcileFamilyRoutes(
			context.Background(),
			connection,
			"ipv4",
			interfaceintent.Family{},
			routes,
			ready,
		); err != nil {
			t.Fatal(err)
		}
	}
	assertRoutes := func(wantGateway net.IP, wantCount int) {
		t.Helper()
		routes, err := netlink.RouteListFiltered(
			unix.AF_INET,
			&netlink.Route{Table: unix.RT_TABLE_MAIN},
			netlink.RT_FILTER_TABLE,
		)
		if err != nil {
			t.Fatal(err)
		}
		var matched []netlink.Route
		for _, route := range routes {
			if route.Dst != nil && route.Dst.String() == destination.String() &&
				route.Priority == 397 {
				matched = append(matched, route)
			}
		}
		if len(matched) != wantCount {
			t.Fatalf("routes for %s = %v, want %d", destination, matched, wantCount)
		}
		if wantCount == 1 &&
			(matched[0].LinkIndex != link.Attrs().Index || matched[0].Protocol != OwnedStaticRouteProtocol || !matched[0].Gw.Equal(
				wantGateway,
			)) {
			t.Fatalf("route for %s = %+v, want gateway %v", destination, matched[0], wantGateway)
		}
	}

	reconcile([]OwnedRoute{onLink})
	assertRoutes(nil, 1)
	reconcile([]OwnedRoute{onLink})
	assertRoutes(nil, 1)
	restarted, err := NewOwnedStaticReconciler(statePath)
	if err != nil {
		t.Fatal(err)
	}
	reconciler = restarted
	reconcile([]OwnedRoute{onLink})
	assertRoutes(nil, 1)
	reconcile([]OwnedRoute{viaGateway})
	assertRoutes(net.ParseIP("192.0.2.1"), 1)
	reconcile([]OwnedRoute{onLink})
	assertRoutes(nil, 1)
	reconcile(nil)
	assertRoutes(nil, 0)
	conflicting := []OwnedRoute{onLink, viaGateway}
	if err := reconciler.ReconcileFamilyRoutes(
		context.Background(),
		connection,
		"ipv4",
		interfaceintent.Family{},
		conflicting,
		ready,
	); err == nil {
		t.Fatal("conflicting routes with one destination and metric were accepted")
	}
	assertRoutes(nil, 0)
}

func TestOwnedDefaultRouteUsesLaterOnLinkGatewayRoute(t *testing.T) {
	const childEnv = "MWAN_OWNED_DEFAULT_AFTER_ON_LINK_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(
			os.Args[0],
			"-test.run=^TestOwnedDefaultRouteUsesLaterOnLinkGatewayRoute$",
		)
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated default route test: %v: %s", err, output)
		}
		return
	}

	const linkName = "owned-dhcp0"
	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: linkName},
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
	connection := interfaceintent.Connection{ID: "owned-dhcp-test", Name: linkName}
	ready := OwnedLinkResult{
		ConnectionID: connection.ID.String(),
		Name:         linkName,
		ActualName:   linkName,
		IfIndex:      link.Attrs().Index,
		Status:       OwnedLinkReady,
	}
	settings := interfaceintent.Family{
		Addresses: []interfaceintent.Address{{Prefix: netip.MustParsePrefix("192.0.2.2/32")}},
	}
	reconciler, err := NewOwnedStaticReconciler(
		filepath.Join(t.TempDir(), "owned-dhcp-routes.json"),
	)
	if err != nil {
		t.Fatal(err)
	}
	defaultRoute := OwnedRoute{
		Destination: netip.MustParsePrefix("0.0.0.0/0"),
		Gateway:     netip.MustParseAddr("192.0.2.1"),
		Metric:      397,
	}
	gatewayRoute := OwnedRoute{
		Destination: netip.MustParsePrefix("192.0.2.1/32"),
		Gateway:     netip.MustParseAddr("0.0.0.0"),
		Metric:      397,
	}
	assigned := []OwnedRoute{defaultRoute, gatewayRoute}
	if err := reconciler.ReconcileFamilyRoutes(
		context.Background(),
		connection,
		"ipv4",
		settings,
		assigned,
		ready,
	); err != nil {
		t.Fatalf("install routes supplied default first: %v", err)
	}
	assertDHCPRoutes(t, link.Attrs().Index, true)
	if err := reconciler.ReconcileFamilyRoutes(
		context.Background(),
		connection,
		"ipv4",
		settings,
		nil,
		ready,
	); err != nil {
		t.Fatalf("withdraw classless routes: %v", err)
	}
	assertDHCPRoutes(t, link.Attrs().Index, false)
}

func assertDHCPRoutes(t *testing.T, linkIndex int, installed bool) {
	t.Helper()
	routes, err := netlink.RouteListFiltered(
		unix.AF_INET,
		&netlink.Route{Table: unix.RT_TABLE_MAIN},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		t.Fatal(err)
	}
	var matched []netlink.Route
	defaultFound := false
	gatewayFound := false
	for _, route := range routes {
		if route.LinkIndex == linkIndex && route.Protocol == OwnedStaticRouteProtocol &&
			route.Priority == 397 {
			matched = append(matched, route)
			if (route.Dst == nil || route.Dst.String() == "0.0.0.0/0") &&
				route.Gw.Equal(net.ParseIP("192.0.2.1")) {
				defaultFound = true
			}
			if route.Dst != nil && route.Dst.String() == "192.0.2.1/32" && route.Gw == nil {
				gatewayFound = true
			}
		}
	}
	if installed && (len(matched) != 2 || !defaultFound || !gatewayFound) {
		t.Fatalf("owned classless routes = %v, want default and on-link gateway", matched)
	}
	if !installed && len(matched) != 0 {
		t.Fatalf("owned classless routes after withdrawal = %v", matched)
	}
}

func TestDHCPv6RestartConfirmWithServer(t *testing.T) {
	testDHCPv6RestartWithServer(t, false)
}

func TestDHCPv6RestartRebindWithServer(t *testing.T) {
	testDHCPv6RestartWithServer(t, true)
}

func TestDHCPv6RecoveryDoneOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	client, err := StartDHCPv6PDClient(
		ctx,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		DHCPv6PDConfig{
			Iface: "missing-dhcpv6",
			DUID:  []byte{0, 3, 0, 1, 2, 3, 4, 5, 6, 7},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.RecoveryDone():
		t.Fatal("recovery completed while the client waited for its link")
	default:
	}
	cancel()
	select {
	case <-client.RecoveryDone():
	case <-time.After(5 * time.Second):
		t.Fatal("client shutdown did not complete recovery")
	}
}

func testDHCPv6RestartWithServer(t *testing.T, requestPrefix bool) {
	t.Helper()
	const childEnv = "MWAN_DHCPV6_RESTART_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("DHCPv6 restart namespace: %v: %s", err, output)
		}
		return
	}
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "recovery-wan"},
		PeerName:  "recovery-srv",
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"recovery-wan", "recovery-srv"} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
	}
	serverLink, err := netlink.LinkByName("recovery-srv")
	if err != nil {
		t.Fatal(err)
	}
	waitRALinkLocal(t, serverLink)
	serverInterface, err := net.InterfaceByName("recovery-srv")
	if err != nil {
		t.Fatal(err)
	}
	serverAddress := &net.UDPAddr{IP: net.IPv6unspecified, Port: dhcpv6.DefaultServerPort}
	clientInterface, err := net.InterfaceByName("recovery-wan")
	if err != nil {
		t.Fatal(err)
	}
	config := dhcpv6RestartTestConfig(clientInterface, requestPrefix)
	cached := config.CachedLease
	server, err := net.ListenUDP("udp6", serverAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	group := &net.UDPAddr{IP: net.ParseIP("ff02::1:2")}
	if err := ipv6.NewPacketConn(server).JoinGroup(serverInterface, group); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := StartDHCPv6PDClient(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), config)
	if err != nil {
		t.Fatal(err)
	}
	request := make([]byte, 1500)
	if err := server.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, source, err := server.ReadFromUDP(request)
	if err != nil {
		t.Fatal(err)
	}
	restartRequest, err := dhcpv6.MessageFromBytes(request[:n])
	if err != nil {
		t.Fatal(err)
	}
	assertDHCPv6RecoveryPending(t, client)
	assertDHCPv6RestartRequest(t, restartRequest, cached, requestPrefix)
	replyClient, err := dhcpv6.DUIDFromBytes(config.DUID)
	if err != nil {
		t.Fatal(err)
	}
	replyServer, err := dhcpv6.DUIDFromBytes(cached.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := dhcpv6.NewMessage(
		dhcpv6.WithClientID(replyClient),
		dhcpv6.WithServerID(replyServer),
	)
	if err != nil {
		t.Fatal(err)
	}
	shortPrefix := netip.MustParsePrefix("2001:db8:31::/56")
	const shortLifetime = 3 * time.Second
	reply.MessageType = dhcpv6.MessageTypeReply
	reply.TransactionID = restartRequest.TransactionID
	reply.AddOption(&dhcpv6.OptStatusCode{StatusCode: iana.StatusSuccess})
	if requestPrefix {
		var prefixIAID [4]byte
		binary.BigEndian.PutUint32(prefixIAID[:], cached.IAID)
		association := &dhcpv6.OptIAPD{IaId: prefixIAID, T1: 30 * time.Second, T2: 60 * time.Second}
		association.Options.Add(&dhcpv6.OptIAPrefix{
			Prefix:            prefixToIPNet(cached.Prefixes[0].Prefix),
			PreferredLifetime: 90 * time.Second,
			ValidLifetime:     120 * time.Second,
		})
		// Equal lifetimes end the Solicit for the missing IA_NA at this prefix's valid deadline.
		association.Options.Add(&dhcpv6.OptIAPrefix{
			Prefix:            prefixToIPNet(shortPrefix),
			PreferredLifetime: shortLifetime,
			ValidLifetime:     shortLifetime,
		})
		reply.AddOption(association)
	}
	if _, err := server.WriteToUDP(reply.ToBytes(), source); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.RecoveryDone():
	case <-time.After(5 * time.Second):
		t.Fatal("restart validation did not complete")
	}
	validated := client.LastLease()
	if requestPrefix {
		if len(validated.Prefixes) != 2 ||
			validated.Prefixes[0].Prefix != cached.Prefixes[0].Prefix ||
			len(validated.Addresses) != 0 {
			t.Fatalf("Rebind published an unconfirmed association: %+v", validated)
		}
		assertDHCPv6ExpiryPublishedWhileAcquiring(
			t,
			client,
			cached.Prefixes[0].Prefix,
			validated.Prefixes[1].ValidUntil,
		)
		return
	}
	if len(validated.Addresses) != 1 || validated.Addresses[0] != cached.Addresses[0] ||
		validated.LinkIndex != clientInterface.Index {
		t.Fatalf("validated address or original deadlines changed: %+v", validated)
	}
}

// assertDHCPv6ExpiryPublishedWhileAcquiring requires the client to publish a lease with
// only the remaining prefix after the other prefix expires. The published lease must not
// contain the expired prefix. The server leaves the Solicit for the missing IA_NA
// unanswered during the check.
func assertDHCPv6ExpiryPublishedWhileAcquiring(
	t *testing.T,
	client *DHCPv6PDClient,
	remaining netip.Prefix,
	expiry time.Time,
) {
	t.Helper()
	deadline := expiry.Add(2 * time.Second)
	for time.Now().Before(deadline) {
		lease := client.LastLease()
		observed := time.Now()
		if len(lease.Prefixes) == 1 && lease.Prefixes[0].Prefix == remaining {
			if observed.Before(expiry) {
				t.Fatalf(
					"prefix removed %s before its valid lifetime ended: %+v",
					expiry.Sub(observed),
					lease,
				)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf(
		"expired prefix remained published %s after its valid lifetime: %+v",
		time.Since(expiry),
		client.LastLease(),
	)
}

func TestOwnedTunnelConvergesChangedConfiguration(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	movedUnderlay := addTunnelUnderlay(t, "tun-moved")
	statePath := filepath.Join(t.TempDir(), "links.json")
	reconciler := newTunnelReconciler(t, statePath)
	underlays := []interfaceintent.Connection{
		externalConnection(tunnelUnderlayName),
		externalConnection("tun-moved"),
	}
	original := tunnelConnection(
		tunnelUnderlayName,
		tunnelRemoteOuter,
		new(uint8(32)),
		new(uint32(1400)),
	)
	requireTunnelReady(t, reconcileTunnel(t, reconciler, append(underlays, original)...))
	created := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(t, created, underlay, tunnelRemoteOuter, 32, 1400)

	changed := tunnelConnection(
		tunnelUnderlayName,
		"198.51.100.7",
		new(uint8(48)),
		new(uint32(1300)),
	)
	result := reconcileTunnel(t, reconciler, append(underlays, changed)...)

	requireTunnelReady(t, result)
	converged := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(t, converged, underlay, "198.51.100.7", 48, 1300)
	if converged.Attrs().Index != created.Attrs().Index {
		t.Fatalf(
			"endpoint change replaced the device: index %d became %d",
			created.Attrs().Index,
			converged.Attrs().Index,
		)
	}

	// The second change selects a different underlay and removes the configured hop limit and MTU.
	rebound := tunnelConnection("tun-moved", "198.51.100.7", nil, nil)
	requireTunnelReady(t, reconcileTunnel(t, reconciler, append(underlays, rebound)...))
	moved := tunnelDevice(t, tunnelName)
	if moved.Attrs().ParentIndex != movedUnderlay.Attrs().Index {
		t.Fatalf(
			"underlay index = %d, want %d",
			moved.Attrs().ParentIndex,
			movedUnderlay.Attrs().Index,
		)
	}
	if moved.Ttl != interfaceintent.DefaultTunnelTTL {
		t.Fatalf(
			"hop limit without a configured TTL = %d, want %d",
			moved.Ttl,
			interfaceintent.DefaultTunnelTTL,
		)
	}
	if moved.Attrs().Index != created.Attrs().Index {
		t.Fatalf(
			"underlay change replaced the device: index %d became %d",
			created.Attrs().Index,
			moved.Attrs().Index,
		)
	}

	// The kernel must not receive a link change when the configuration has not changed.
	updates := make(chan netlink.LinkUpdate, 16)
	done := make(chan struct{})
	defer close(done)
	if err := netlink.LinkSubscribe(updates, done); err != nil {
		t.Fatal(err)
	}
	requireTunnelReady(t, reconcileTunnel(t, reconciler, append(underlays, rebound)...))
	quiet := time.After(500 * time.Millisecond)
	for {
		select {
		case update := <-updates:
			// The kernel reports delayed state changes of the underlay devices on the same subscription.
			if update.Attrs().Name == tunnelName {
				t.Fatalf("unchanged configuration modified %s", tunnelName)
			}
		case <-quiet:
			return
		}
	}
}

func modifyTunnelExternally(
	t *testing.T,
	device *netlink.Sittun,
	ttl uint8,
	pathMTUDiscovery uint8,
) *netlink.Sittun {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name, attrs.Index = device.Attrs().Name, device.Attrs().Index
	if err := netlink.LinkModify(&netlink.Sittun{
		LinkAttrs: attrs,
		Link:      uint32(device.Attrs().ParentIndex),
		Local:     device.Local,
		Remote:    device.Remote,
		Ttl:       ttl,
		PMtuDisc:  pathMTUDiscovery,
		Proto:     unix.IPPROTO_IPV6,
	}); err != nil {
		t.Fatalf("modify %s outside the link manager: %v", device.Attrs().Name, err)
	}
	return tunnelDevice(t, device.Attrs().Name)
}

func TestOwnedTunnelCorrectsExternalChanges(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	connections := []interfaceintent.Connection{
		externalConnection(tunnelUnderlayName),
		tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, nil),
	}
	requireTunnelReady(t, reconcileTunnel(t, reconciler, connections...))
	created := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(
		t,
		created,
		underlay,
		tunnelRemoteOuter,
		interfaceintent.DefaultTunnelTTL,
		1480,
	)

	if changed := modifyTunnelExternally(t, created, 5, 1); changed.Ttl != 5 {
		t.Fatalf("external hop limit change did not apply: %d", changed.Ttl)
	}
	requireTunnelReady(t, reconcileTunnel(t, reconciler, connections...))
	requireTunnelAttributes(
		t,
		tunnelDevice(t, tunnelName),
		underlay,
		tunnelRemoteOuter,
		interfaceintent.DefaultTunnelTTL,
		1480,
	)

	// The kernel accepts a cleared Don't Fragment bit only when the hop limit attribute is absent.
	// The netlink library omits a zero hop limit.
	if changed := modifyTunnelExternally(t, created, 0, 0); changed.PMtuDisc != 0 {
		t.Fatalf("external path MTU discovery change did not apply: %d", changed.PMtuDisc)
	}
	requireTunnelReady(t, reconcileTunnel(t, reconciler, connections...))
	corrected := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(
		t,
		corrected,
		underlay,
		tunnelRemoteOuter,
		interfaceintent.DefaultTunnelTTL,
		1480,
	)
	if corrected.PMtuDisc != 1 || corrected.Attrs().Index != created.Attrs().Index {
		t.Fatalf(
			"corrected device: path MTU discovery=%d index=%d, want 1 and index %d",
			corrected.PMtuDisc,
			corrected.Attrs().Index,
			created.Attrs().Index,
		)
	}
}

func TestOwnedTunnelWithoutConfiguredMTUUsesUnderlayMTU(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	external := externalConnection(tunnelUnderlayName)
	requireTunnelReady(
		t,
		reconcileTunnel(
			t,
			reconciler,
			external,
			tunnelConnection(
				tunnelUnderlayName,
				tunnelRemoteOuter,
				new(uint8(32)),
				new(uint32(1400)),
			),
		),
	)
	created := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(t, created, underlay, tunnelRemoteOuter, 32, 1400)

	requireTunnelReady(
		t,
		reconcileTunnel(
			t,
			reconciler,
			external,
			tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, new(uint8(32)), nil),
		),
	)

	derived := underlay.Attrs().MTU - interfaceintent.Tunnel6in4Overhead
	restored := tunnelDevice(t, tunnelName)
	requireTunnelAttributes(t, restored, underlay, tunnelRemoteOuter, 32, derived)
	if restored.Attrs().Index != created.Attrs().Index {
		t.Fatalf(
			"MTU removal replaced the device: index %d became %d",
			created.Attrs().Index,
			restored.Attrs().Index,
		)
	}
}

func TestOwnedTunnelRejectsUnderlayBelowMinimumMTU(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	const underlayMTU = interfaceintent.IPv6MinimumMTU + interfaceintent.Tunnel6in4Overhead - 1
	if err := netlink.LinkSetMTU(underlay, underlayMTU); err != nil {
		t.Fatal(err)
	}
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))

	result := reconcileTunnel(
		t,
		reconciler,
		externalConnection(tunnelUnderlayName),
		tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, nil),
	)

	want := "tunnel underlay MTU is below the required minimum: tunnel " + tunnelName +
		" underlay " + tunnelUnderlayName + " MTU 1299 (minimum 1300)"
	if result.Status != OwnedLinkFailed || result.Err == nil ||
		!strings.Contains(result.Err.Error(), want) {
		t.Fatalf("result for an underlay below the minimum MTU = %+v", result)
	}
	if _, err := netlink.LinkByName(tunnelName); !IsLinkNotFound(err) {
		t.Fatalf("tunnel exists on an underlay below the minimum MTU: %v", err)
	}
}

func TestOwnedTunnelRejectsMTUAboveUnderlayLimit(t *testing.T) {
	if !enterTunnelNamespace(t) {
		return
	}
	underlay := addTunnelUnderlay(t, tunnelUnderlayName)
	reconciler := newTunnelReconciler(t, filepath.Join(t.TempDir(), "links.json"))
	tooLarge := uint32(underlay.Attrs().MTU - interfaceintent.Tunnel6in4Overhead + 1)

	result := reconcileTunnel(
		t,
		reconciler,
		externalConnection(tunnelUnderlayName),
		tunnelConnection(tunnelUnderlayName, tunnelRemoteOuter, nil, &tooLarge),
	)

	if result.Status != OwnedLinkFailed || result.Err == nil ||
		!strings.Contains(result.Err.Error(), "exceeds underlay "+tunnelUnderlayName) {
		t.Fatalf("result for an MTU above the underlay limit = %+v", result)
	}
	if _, err := netlink.LinkByName(tunnelName); !IsLinkNotFound(err) {
		t.Fatalf("tunnel exists with an MTU above the underlay limit: %v", err)
	}
}

func TestOwnedVXLANTemporaryRecovery(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		name := "matching"
		if foreign {
			name = "foreign"
		}
		t.Run(
			name,
			func(t *testing.T) {
				if !enterVXLANNamespace(t) {
					return
				}
				underlay := addTunnelUnderlay(t, vxlanUnderlayName)
				statePath := filepath.Join(t.TempDir(), "links.json")
				connection := vxlanConnection()
				external := externalConnection(vxlanUnderlayName)
				reconciler := newTunnelReconciler(t, statePath)
				requireTunnelReady(t, reconcileVXLAN(t, reconciler, connection, external))
				created := vxlanDevice(t, vxlanName)
				record := reserveExistingVXLAN(t, statePath, created)
				if foreign {
					if err := netlink.LinkDel(vxlanDevice(t, record.TempName)); err != nil {
						t.Fatal(err)
					}
					settings := connection.Link.Tunnel.Clone()
					settings.VXLAN.VNI++
					requested, err := requestedVXLAN(record.TempName, 0, settings, underlay)
					if err != nil {
						t.Fatal(err)
					}
					if err := netlink.LinkAdd(requested); err != nil {
						t.Fatal(err)
					}
				}
				result := reconcileVXLAN(t, newTunnelReconciler(t, statePath), connection, external)
				if foreign {
					if result.Status != OwnedLinkFailed || result.Err == nil {
						t.Fatalf("foreign temporary VXLAN was accepted: %+v", result)
					}
					if kept := vxlanDevice(
						t,
						record.TempName,
					); kept.Alias != "" || kept.VxlanId != 1 {
						t.Fatalf("foreign temporary VXLAN changed: %+v", kept)
					}
					if _, err := netlink.LinkByName(vxlanName); !IsLinkNotFound(err) {
						t.Fatalf("foreign temporary VXLAN acquired the configured name: %v", err)
					}
					return
				}
				requireTunnelReady(t, result)
				recovered := vxlanDevice(t, vxlanName)
				if recovered.Index != created.Index || recovered.Alias != record.Alias {
					t.Fatal("temporary VXLAN recovery lost kernel identity or ownership")
				}
				requireVXLANAttributes(t, recovered, connection, underlay)
			},
		)
	}
}

func reserveExistingVXLAN(t *testing.T, path string, device *netlink.Vxlan) virtualRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state ownedLinkState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	record := state.Virtuals[vxlanName]
	if err := netlink.LinkSetDown(device); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetName(device, record.TempName); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetAlias(vxlanDevice(t, record.TempName), ""); err != nil {
		t.Fatal(err)
	}
	// The journal and untagged kernel device represent interruption before ownership publication.
	record.Complete, record.LinkIndex = false, 0
	state.Virtuals[vxlanName] = record
	data, err = json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return record
}

func TestOwnedVXLANRetainsOwnershipAfterCleanupFailure(t *testing.T) {
	if !enterVXLANNamespace(t) {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	addTunnelUnderlay(t, vxlanUnderlayName)
	statePath := filepath.Join(t.TempDir(), "links.json")
	connection := vxlanConnection()
	external := externalConnection(vxlanUnderlayName)
	reconciler := newTunnelReconciler(t, statePath)
	requireTunnelReady(t, reconcileVXLAN(t, reconciler, connection, external))
	created := vxlanDevice(t, vxlanName)
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3, Pid: 0}
	var capabilities [2]unix.CapUserData
	if err := unix.Capget(&header, &capabilities[0]); err != nil {
		t.Fatal(err)
	}
	reduced := capabilities
	reduced[0].Effective &^= 1 << unix.CAP_NET_ADMIN
	if err := unix.Capset(&header, &reduced[0]); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Capset(&header, &capabilities[0]); err != nil {
			t.Error(err)
		}
	}()
	results, err := reconciler.Reconcile(t.Context(), tunnelTestLog(), nil, nil)
	if err != nil || len(results) != 1 || results[0].Status != OwnedLinkFailed ||
		!errors.Is(results[0].Err, unix.EPERM) {
		t.Fatalf(
			"cleanup without NET_ADMIN did not report retained ownership: results=%+v error=%v",
			results,
			err,
		)
	}
	if kept := vxlanDevice(t, vxlanName); kept.Index != created.Index ||
		kept.Alias != created.Alias {
		t.Fatal("failed cleanup changed the VXLAN device")
	}
	if err := unix.Capset(&header, &capabilities[0]); err != nil {
		t.Fatal(err)
	}
	requireTunnelReady(t, reconcileVXLAN(t, reconciler, connection, external))
	requireTunnelReady(
		t,
		reconcileVXLAN(t, newTunnelReconciler(t, statePath), connection, external),
	)
	if kept := vxlanDevice(t, vxlanName); kept.Index != created.Index ||
		kept.Alias != created.Alias {
		t.Fatal("cleanup failure discarded durable VXLAN ownership")
	}
}
