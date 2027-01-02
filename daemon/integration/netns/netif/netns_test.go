//go:build netns

package netif_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	coredhcp "goodkind.io/mwan/core/dhcp"
	"goodkind.io/mwan/core/netstate"
	dhcpbackend "goodkind.io/mwan/daemon/internal/backends/dhcp"
	nlbackend "goodkind.io/mwan/daemon/internal/backends/netlink"
)

const (
	renewalTimingChildEnv  = "MWAN_DHCP_RENEWAL_TIMING_CHILD"
	renewalTimingClient    = "dhrenew-c0"
	renewalTimingServer    = "dhrenew-s0"
	renewalTimingCIDR      = "198.51.100.77/24"
	renewalTimingT1        = time.Second
	renewalTimingT2        = 2 * time.Second
	renewalTimingLease     = 3 * time.Second
	renewalTimingAttempt   = 400 * time.Millisecond
	renewalTimingMinimum   = 2 * time.Second
	renewalTimingTolerance = 600 * time.Millisecond
	renewalTimingDeadline  = 15 * time.Second
)

type renewalTimingRequest struct {
	at        time.Time
	broadcast bool
}

func TestDHCPRenewalAndRebindingUseKernelSockets(t *testing.T) {
	if os.Getenv(renewalTimingChildEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("The test requires root to create network namespaces.")
		}
		childContext, cancel := context.WithTimeout(t.Context(), renewalTimingDeadline)
		defer cancel()
		child := exec.CommandContext(
			childContext,
			os.Args[0],
			"-test.v",
			"-test.run=^"+t.Name()+"$",
		)
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), renewalTimingChildEnv+"=1")
		output, err := child.CombinedOutput()
		t.Logf("%s", output)
		if err != nil {
			t.Fatalf("Child test process %s failed: %v", t.Name(), err)
		}
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	clientNamespace, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer clientNamespace.Close()
	serverNamespace, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer serverNamespace.Close()
	if err := netns.Set(clientNamespace); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: renewalTimingClient},
		PeerName:  renewalTimingServer,
	}); err != nil {
		t.Fatal(err)
	}
	clientLink, err := netlink.LinkByName(renewalTimingClient)
	if err != nil {
		t.Fatal(err)
	}
	serverLink, err := netlink.LinkByName(renewalTimingServer)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(serverLink, int(serverNamespace)); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(clientLink); err != nil {
		t.Fatal(err)
	}
	if err := netns.Set(serverNamespace); err != nil {
		t.Fatal(err)
	}
	serverLink, err = netlink.LinkByName(renewalTimingServer)
	if err != nil {
		t.Fatal(err)
	}
	serverAddress, err := netlink.ParseAddr("198.51.100.2/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(serverLink, serverAddress); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(serverLink); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var requests []renewalTimingRequest
	server, err := server4.NewServer(
		renewalTimingServer,
		&net.UDPAddr{IP: net.IPv4zero, Port: 67},
		func(conn net.PacketConn, peer net.Addr, packet *dhcpv4.DHCPv4) {
			if packet.MessageType() == dhcpv4.MessageTypeRequest &&
				!packet.ClientIPAddr.IsUnspecified() {
				mu.Lock()
				requests = append(
					requests,
					renewalTimingRequest{at: time.Now(), broadcast: packet.IsBroadcast()},
				)
				mu.Unlock()
				return
			}
			responseType := dhcpv4.MessageTypeOffer
			if packet.MessageType() == dhcpv4.MessageTypeRequest {
				responseType = dhcpv4.MessageTypeAck
			}
			reply, replyErr := dhcpv4.NewReplyFromRequest(
				packet,
				dhcpv4.WithMessageType(responseType),
				dhcpv4.WithYourIP(net.ParseIP("198.51.100.77")),
				dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("198.51.100.2"))),
				dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(24, 32))),
				dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(renewalTimingLease)),
				dhcpv4.WithOption(dhcpv4.OptRenewTimeValue(renewalTimingT1)),
				dhcpv4.WithOption(dhcpv4.OptRebindingTimeValue(renewalTimingT2)),
			)
			if replyErr == nil {
				_, _ = conn.WriteTo(reply.ToBytes(), peer)
			}
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve() }()
	t.Cleanup(func() { _ = server.Close() })
	if err := netns.Set(clientNamespace); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dhcpLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := coredhcp.NewClient4(coredhcp.Client4Deps{
		Config: coredhcp.Config{
			Iface:              renewalTimingClient,
			InitialBackoff:     time.Second,
			RenewTimeout:       renewalTimingAttempt,
			MinimumRenewalWait: renewalTimingMinimum,
		},
		Log:    dhcpLog,
		Links:  dhcpbackend.NetLinkOps{},
		Opener: dhcpbackend.NewOpener4(renewalTimingClient, dhcpLog),
	})
	client.Start(ctx)
	var boundAt time.Time
	var expiredAt time.Time
	deadline := time.After(renewalTimingLease + renewalTimingDeadline/2)
	for expiredAt.IsZero() {
		select {
		case event := <-client.Events:
			switch event.State {
			case netstate.LeaseBound:
				if !boundAt.IsZero() {
					t.Fatalf("The client emitted a second bound event: %+v", event)
				}
				boundAt = event.AcquiredAt
				address, err := netlink.ParseAddr(renewalTimingCIDR)
				if err != nil {
					t.Fatal(err)
				}
				if err := netlink.AddrAdd(clientLink, address); err != nil {
					t.Fatal(err)
				}
			case netstate.LeaseExpired:
				expiredAt = time.Now()
			}
		case <-deadline:
			t.Fatalf(
				"The client did not emit a lease expiry event before the deadline. Last lease: %+v",
				client.LastLease(),
			)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	var observed []time.Duration
	for _, request := range requests {
		observed = append(observed, request.at.Sub(boundAt).Round(100*time.Millisecond))
	}
	t.Logf(
		"Request times after the bound event: %v. Lease expiry time after the bound event: %s.",
		observed,
		expiredAt.Sub(boundAt).Round(100*time.Millisecond),
	)
	want := []struct {
		at        time.Duration
		broadcast bool
	}{
		{renewalTimingT1, false},
		{renewalTimingT2, true},
	}
	if len(requests) != len(want) {
		t.Fatalf(
			"The server received %d requests; expected %d. Request times after the bound event: %v.",
			len(requests),
			len(want),
			observed,
		)
	}
	for i, expected := range want {
		difference := observed[i] - expected.at
		if difference < -renewalTimingTolerance || difference > renewalTimingTolerance {
			t.Errorf(
				"Request %d arrived %s after the bound event; expected %s.",
				i,
				observed[i],
				expected.at,
			)
		}
		if requests[i].broadcast != expected.broadcast {
			t.Errorf(
				"Request %d had broadcast flag %t; expected %t.",
				i,
				requests[i].broadcast,
				expected.broadcast,
			)
		}
	}
	difference := expiredAt.Sub(boundAt) - renewalTimingLease
	if difference < -renewalTimingTolerance || difference > renewalTimingTolerance {
		t.Errorf(
			"The lease expired %s after the bound event; expected %s.",
			expiredAt.Sub(boundAt),
			renewalTimingLease,
		)
	}
}

const (
	tableRouteTestTable  = 100
	tableRouteDest       = "2001:db8:100::/48"
	tableRouteLowMetric  = 50
	tableRouteHighMetric = 200
)

func addTableRouteLink(t *testing.T, name string, address string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: name},
	}); err != nil {
		t.Fatalf("add link %s: %v", name, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("find link %s: %v", name, err)
	}
	parsed, err := netlink.ParseAddr(address)
	if err != nil {
		t.Fatalf("parse address %s: %v", address, err)
	}
	if err := netlink.AddrAdd(link, parsed); err != nil {
		t.Fatalf("add address %s to %s: %v", address, name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("set link %s up: %v", name, err)
	}
	return link
}

func tableRouteLinks(t *testing.T) map[int]bool {
	t.Helper()
	filter := &netlink.Route{Table: tableRouteTestTable}
	routes, err := netlink.RouteListFiltered(unix.AF_INET6, filter, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("list table %d routes: %v", tableRouteTestTable, err)
	}
	links := make(map[int]bool)
	for _, route := range routes {
		if route.Dst != nil && route.Dst.String() == tableRouteDest {
			links[route.LinkIndex] = true
		}
	}
	return links
}

func TestDeleteTableRouteMatchesDeviceMetricAndGateway(t *testing.T) {
	const childEnv = "MWAN_DELETE_TABLE_ROUTE_CHILD"
	if os.Getenv(childEnv) != "1" {
		if os.Geteuid() != 0 {
			t.Skip("network namespace requires root")
		}
		child := exec.Command(
			os.Args[0],
			"-test.run=^TestDeleteTableRouteMatchesDeviceMetricAndGateway$",
		)
		child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		child.Env = append(os.Environ(), childEnv+"=1")
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("isolated table route test: %v: %s", err, output)
		}
		return
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	lowLink := addTableRouteLink(t, "route-low0", "2001:db8:ffff::1/64")
	highLink := addTableRouteLink(t, "route-high0", "2001:db8:fffe::1/64")
	low := netstate.RouteSpec{
		Family:   "inet6",
		Dest:     tableRouteDest,
		Via:      "2001:db8:ffff::2",
		Dev:      "route-low0",
		TableID:  tableRouteTestTable,
		Metric:   tableRouteLowMetric,
		Protocol: unix.RTPROT_BGP,
	}
	high := netstate.RouteSpec{
		Family:   "inet6",
		Dest:     tableRouteDest,
		Via:      "2001:db8:fffe::2",
		Dev:      "route-high0",
		TableID:  tableRouteTestTable,
		Metric:   tableRouteHighMetric,
		Protocol: unix.RTPROT_BGP,
	}
	for _, route := range []netstate.RouteSpec{low, high} {
		if err := nlbackend.ReconcileTableRoute(t.Context(), log, route); err != nil {
			t.Fatalf("install %+v: %v", route, err)
		}
	}

	wrongGateway := high
	wrongGateway.Via = "2001:db8:fffe::3"
	if err := nlbackend.DeleteTableRoute(t.Context(), log, wrongGateway); err != nil {
		t.Fatalf("delete with another gateway: %v", err)
	}
	wrongMetric := high
	wrongMetric.Via = ""
	wrongMetric.Metric = tableRouteLowMetric
	if err := nlbackend.DeleteTableRoute(t.Context(), log, wrongMetric); err != nil {
		t.Fatalf("delete with another metric: %v", err)
	}
	links := tableRouteLinks(t)
	if !links[lowLink.Attrs().Index] || !links[highLink.Attrs().Index] {
		t.Fatalf(
			"route devices after two requests that match no route = %v, want both routes",
			links,
		)
	}

	// The kernel removes the higher-metric route on route-high0 when the
	// request specifies route-high0 without a metric or gateway. The kernel
	// does not remove the lower-metric route on route-low0.
	deviceOnly := netstate.RouteSpec{
		Family:   "inet6",
		Dest:     tableRouteDest,
		Dev:      "route-high0",
		TableID:  tableRouteTestTable,
		Protocol: unix.RTPROT_BGP,
	}
	if err := nlbackend.DeleteTableRoute(t.Context(), log, deviceOnly); err != nil {
		t.Fatalf("delete the route on route-high0: %v", err)
	}
	links = tableRouteLinks(t)
	if !links[lowLink.Attrs().Index] || links[highLink.Attrs().Index] {
		t.Fatalf("route devices after the delete on route-high0 = %v, want only route-low0", links)
	}

	absentDevice := deviceOnly
	absentDevice.Dev = "route-gone0"
	if err := nlbackend.DeleteTableRoute(t.Context(), log, absentDevice); err != nil {
		t.Fatalf("delete on an absent device: %v", err)
	}
	if links := tableRouteLinks(t); !links[lowLink.Attrs().Index] {
		t.Fatalf("route devices after the delete on an absent device = %v, want route-low0", links)
	}
}
