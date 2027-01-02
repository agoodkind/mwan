package ibgp

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/daemon/internal/bgp"
)

const (
	ipv4RouteFamily    = "inet"
	ipv6RouteFamily    = "inet6"
	listedDefaultRoute = "default"
	ipv4DefaultPrefix  = "0.0.0.0/0"
	ipv6DefaultPrefix  = "::/0"
)

type recordedRouteWriter struct {
	installs  []netstate.RouteSpec
	deletes   []netstate.RouteSpec
	routes    map[int][]netstate.CurrentRoute
	connected []netstate.CurrentRoute
}

func (w *recordedRouteWriter) ListTableRoutes(
	_ context.Context,
	_ *slog.Logger,
	family string,
	tableID int,
) ([]netstate.CurrentRoute, error) {
	routes := make([]netstate.CurrentRoute, 0, len(w.routes[tableID])+len(w.connected))
	for _, route := range w.routes[tableID] {
		if listedRouteFamily(route) == family {
			routes = append(routes, route)
		}
	}

	if tableID == unix.RT_TABLE_MAIN {
		for _, route := range w.connected {
			if listedRouteFamily(route) == family {
				routes = append(routes, route)
			}
		}
	}

	return routes, nil
}

func (w *recordedRouteWriter) ReconcileTableRoute(
	_ context.Context,
	_ *slog.Logger,
	route netstate.RouteSpec,
) error {
	w.installs = append(w.installs, route)

	return nil
}

func (w *recordedRouteWriter) DeleteTableRoute(
	_ context.Context,
	_ *slog.Logger,
	route netstate.RouteSpec,
) error {
	w.deletes = append(w.deletes, route)

	return nil
}

func (w *recordedRouteWriter) ListProtocolRoutes(
	_ context.Context,
	_ *slog.Logger,
	family string,
	tableID int,
	protocol int,
) ([]netstate.CurrentRoute, error) {
	listed := w.routes[tableID]
	if protocol == unix.RTPROT_KERNEL {
		listed = w.connected
	}

	routes := make([]netstate.CurrentRoute, 0, len(listed))
	for _, route := range listed {
		if listedRouteFamily(route) == family {
			routes = append(routes, route)
		}
	}

	return routes, nil
}

func listedRouteFamily(route netstate.CurrentRoute) string {
	if route.Family != "" {
		return route.Family
	}

	if prefix, err := netip.ParsePrefix(route.Dest); err == nil && prefix.Addr().Is4() {
		return ipv4RouteFamily
	}

	return "inet6"
}

func testFIBLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestBestPathWatchInstallsRemotePathAndSkipsLocalPath(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	writer := &recordedRouteWriter{
		routes: make(map[int][]netstate.CurrentRoute),
		connected: []netstate.CurrentRoute{
			{Dest: "10.230.230.0/29", Dev: "vmbr250"},
			{Dest: "3d06:bad:b01:3f0::/64", Dev: "vmbr250"},
			{Dest: "10.250.250.0/29", Dev: "vmbr251"},
		},
	}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	peer := "3d06:bad:b01:fe::5"
	remote := netip.MustParsePrefix("3d06:bad:b01:4::/64")
	fake.emitBestPaths([]*apiutil.Path{watchPath(t, peer, remote, false)})
	if got, want := len(writer.installs), 1; got != want {
		t.Fatalf("remote path install count = %d, want %d", got, want)
	}

	if got, want := writer.installs[0].Dest, remote.String(); got != want {
		t.Fatalf("remote path destination = %s, want %s", got, want)
	}

	local := watchPath(t, peer, netip.MustParsePrefix("3d06:bad:b01:8::/64"), false)
	local.PeerAddress = netip.Addr{}
	fake.emitBestPaths([]*apiutil.Path{local})
	if got, want := len(writer.installs), 1; got != want {
		t.Fatalf("local path install count = %d, want %d", got, want)
	}

	ipv4Peer := "10.230.230.5"
	ipv4Remote := netip.MustParsePrefix("198.51.100.0/24")
	fake.emitBestPaths([]*apiutil.Path{watchPathIPv4(t, ipv4Peer, ipv4Remote, false)})
	if got, want := len(writer.installs), 2; got != want {
		t.Fatalf("remote path install count = %d, want %d", got, want)
	}

	if got, want := writer.installs[1].Dest, ipv4Remote.String(); got != want {
		t.Fatalf("remote path destination = %s, want %s", got, want)
	}

	if route := writer.installs[1]; route.Family != ipv4RouteFamily || route.Via != ipv4Peer {
		t.Fatalf("install[%d] route = %#v", 1, route)
	}

	ipv4Default := netip.MustParsePrefix(ipv4DefaultPrefix)
	ipv6Default := netip.MustParsePrefix(ipv6DefaultPrefix)
	fake.emitBestPaths([]*apiutil.Path{
		watchPathIPv4(t, ipv4Peer, ipv4Default, false),
		watchPath(t, peer, ipv6Default, false),
		watchPathIPv4(t, ipv4Peer, netip.MustParsePrefix("10.230.230.0/29"), false),
		watchPathIPv4(t, ipv4Peer, netip.MustParsePrefix("10.230.0.0/16"), false),
		watchPath(t, peer, netip.MustParsePrefix("3d06:bad:b01:3f0::/64"), false),
		watchPath(t, peer, netip.MustParsePrefix("3d06:bad:b01::/48"), false),
	})
	if got, want := len(writer.installs), 2; got != want {
		t.Fatalf("guarded install count = %d, want %d", got, want)
	}

	fake.emitBestPaths([]*apiutil.Path{
		watchPathIPv4(t, ipv4Peer, ipv4Default, true),
		watchPath(t, peer, ipv6Default, true),
	})
	if got, want := len(writer.deletes), 0; got != want {
		t.Fatalf("delete count = %d, want %d", got, want)
	}

	otherDevice := netip.MustParsePrefix("10.250.250.0/29")
	fake.emitBestPaths([]*apiutil.Path{watchPathIPv4(t, ipv4Peer, otherDevice, false)})
	if got, want := len(writer.installs), 3; got != want {
		t.Fatalf("remote path install count = %d, want %d", got, want)
	}

	if got, want := writer.installs[2].Dest, otherDevice.String(); got != want {
		t.Fatalf("remote path destination = %s, want %s", got, want)
	}
}

func watchPathIPv4(t *testing.T, peer string, prefix netip.Prefix, withdrawn bool) *apiutil.Path {
	t.Helper()
	nlri, err := bgppkt.NewIPAddrPrefix(prefix)
	if err != nil {
		t.Fatalf("create NLRI: %v", err)
	}

	nextHop := netip.MustParseAddr(peer)
	attribute, err := bgppkt.NewPathAttributeNextHop(nextHop)
	if err != nil {
		t.Fatalf("build IPv4 NEXT_HOP path attribute: %v", err)
	}

	return &apiutil.Path{
		Family:      bgppkt.RF_IPv4_UC,
		Nlri:        nlri,
		Attrs:       []bgppkt.PathAttributeInterface{attribute},
		Withdrawal:  withdrawn,
		PeerAddress: nextHop,
	}
}

func TestPeerDownWithdrawsTrackedRoutes(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	writer := &recordedRouteWriter{routes: make(map[int][]netstate.CurrentRoute)}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	prefix := netip.MustParsePrefix("3d06:bad:b01:4::/64")
	peer := "3d06:bad:b01:fe::5"
	fake.emitBestPaths([]*apiutil.Path{watchPath(t, peer, prefix, false)})
	fake.emitPeerUpdate(peerStateEvent(peer, bgppkt.BGP_FSM_IDLE))

	if got, want := len(writer.deletes), 1; got != want {
		t.Fatalf("peer-down delete count = %d, want %d", got, want)
	}

	if got, want := writer.deletes[0].Dest, prefix.String(); got != want {
		t.Fatalf("peer-down deleted destination = %s, want %s", got, want)
	}

	ipv4Prefix := netip.MustParsePrefix("198.51.100.0/24")
	ipv4Peer := "10.230.230.5"
	fake.emitBestPaths([]*apiutil.Path{watchPathIPv4(t, ipv4Peer, ipv4Prefix, false)})
	fake.emitPeerUpdate(peerStateEvent(ipv4Peer, bgppkt.BGP_FSM_IDLE))

	if got, want := len(writer.deletes), 2; got != want {
		t.Fatalf("peer-down delete count = %d, want %d", got, want)
	}

	if got, want := writer.deletes[1].Dest, ipv4Prefix.String(); got != want {
		t.Fatalf("peer-down deleted destination = %s, want %s", got, want)
	}

	if got, want := writer.deletes[1].Family, ipv4RouteFamily; got != want {
		t.Fatalf("delete[%d] family = %s, want %s", 1, got, want)
	}
}

// TestSweepStaleReinstallsRoutesDeletedByPeerFlap covers the flap gap: a
// peer down deletes that peer's kernel routes, and a re-established
// session that re-announces an identical path produces no best-path
// change event, so only the sweep's re-apply pass brings the route back.
func TestSweepStaleReinstallsRoutesDeletedByPeerFlap(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	writer := &recordedRouteWriter{routes: make(map[int][]netstate.CurrentRoute)}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	peer := "3d06:bad:b01:fe::5"
	prefix := netip.MustParsePrefix("3d06:bad:b01:4::/64")
	path := watchPath(t, peer, prefix, false)
	path.Best = true

	fake.emitBestPaths([]*apiutil.Path{path})
	if got, want := len(writer.installs), 1; got != want {
		t.Fatalf("initial install count = %d, want %d", got, want)
	}

	fake.emitPeerUpdate(peerStateEvent(peer, bgppkt.BGP_FSM_IDLE))
	if got, want := len(writer.deletes), 1; got != want {
		t.Fatalf("peer-down delete count = %d, want %d", got, want)
	}

	// The session re-establishes with the identical path already in the
	// table, so no best-path event fires; the sweep must heal it.
	fake.setListPaths([]*apiutil.Path{path})
	if err := speaker.SweepStale(context.Background()); err != nil {
		t.Fatalf("sweep after flap: %v", err)
	}

	if got, want := len(writer.installs), 2; got != want {
		t.Fatalf(
			"post-flap install count = %d, want %d: the sweep must"+
				" reinstall the flap-deleted route",
			got,
			want,
		)
	}

	if got, want := writer.installs[1].Dest, prefix.String(); got != want {
		t.Fatalf("reinstalled destination = %s, want %s", got, want)
	}

	ipv4Prefix := netip.MustParsePrefix("198.51.100.0/24")
	ipv4Path := watchPathIPv4(t, "10.230.230.5", ipv4Prefix, false)
	ipv4Path.Best = true
	fake.setListPaths([]*apiutil.Path{path, ipv4Path})
	if err := speaker.SweepStale(context.Background()); err != nil {
		t.Fatalf("sweep after flap: %v", err)
	}

	if got, want := len(writer.installs), 4; got != want {
		t.Fatalf("install count = %d, want %d", got, want)
	}

	if got, want := writer.installs[2].Dest, ipv4Prefix.String(); got != want {
		t.Fatalf("reinstalled destination = %s, want %s", got, want)
	}

	if got, want := writer.installs[3].Dest, prefix.String(); got != want {
		t.Fatalf("reinstalled destination = %s, want %s", got, want)
	}
}

// TestSweepStaleSkipsStaleLocalAndNonBestPaths covers the re-apply
// guards: a down peer's retained path, a locally originated announcement,
// and a non-best path must not reach the kernel.
func TestSweepStaleSkipsStaleLocalAndNonBestPaths(t *testing.T) {
	t.Parallel()

	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	writer := &recordedRouteWriter{routes: make(map[int][]netstate.CurrentRoute)}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	peer := "3d06:bad:b01:fe::5"
	stalePath := watchPath(t, peer, netip.MustParsePrefix("3d06:bad:b01:4::/64"), false)
	stalePath.Best = true
	stalePath.Stale = true
	localPath := watchPath(t, peer, netip.MustParsePrefix("3d06:bad:b01:8::/64"), false)
	localPath.Best = true
	localPath.PeerAddress = netip.Addr{}
	nonBest := watchPath(t, peer, netip.MustParsePrefix("3d06:bad:b01:c::/64"), false)
	ipv4Default := watchPathIPv4(t, "10.230.230.5", netip.MustParsePrefix(ipv4DefaultPrefix), false)
	ipv4Default.Best = true
	ipv6Default := watchPath(t, peer, netip.MustParsePrefix(ipv6DefaultPrefix), false)
	ipv6Default.Best = true

	fake.setListPaths([]*apiutil.Path{stalePath, localPath, nonBest, ipv4Default, ipv6Default})
	if err := speaker.SweepStale(context.Background()); err != nil {
		t.Fatalf("sweep: %v", err)
	}

	if got, want := len(writer.installs), 0; got != want {
		t.Fatalf("guarded install count = %d, want %d", got, want)
	}
}

type capturedSweepTimer struct {
	stopped bool
}

func (t *capturedSweepTimer) Stop() bool {
	t.stopped = true

	return true
}

type scheduledSweepArm struct {
	delay    time.Duration
	callback func()
	timer    *capturedSweepTimer
}

func captureSweepArms(speaker *Speaker) *[]scheduledSweepArm {
	scheduled := make([]scheduledSweepArm, 0, 2)
	speaker.afterFunc = func(delay time.Duration, callback func()) sweepTimer {
		timer := &capturedSweepTimer{}
		scheduled = append(
			scheduled,
			scheduledSweepArm{
				delay:    delay,
				callback: callback,
				timer:    timer,
			},
		)

		return timer
	}

	return &scheduled
}

func TestStaleSweepDoesNotArmBeforePeerEstablishes(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	stale := netstate.CurrentRoute{
		Dest:   "3d06:bad:b01:8::/64",
		Via:    "3d06:bad:b01:fe::5",
		Dev:    "vmbr250",
		Metric: 0,
	}
	writer := &recordedRouteWriter{routes: map[int][]netstate.CurrentRoute{100: {stale}}}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	scheduled := captureSweepArms(speaker)

	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	if got, want := len(*scheduled), 1; got != want {
		t.Fatalf("startup sweep timer count = %d, want %d", got, want)
	}

	wantDelay := time.Duration(cfg.GracefulRestart.RestartTime) * time.Second
	if got := (*scheduled)[0].delay; got != wantDelay {
		t.Fatalf("startup deferral sweep delay = %s, want %s", got, wantDelay)
	}

	if err := fib.SweepStale(context.Background()); err != nil {
		t.Fatalf("sweep before peer establishment: %v", err)
	}

	if got := len(writer.deletes); got != 0 {
		t.Fatalf("pre-establishment stale delete count = %d, want 0", got)
	}

	if got, want := len(*scheduled), 1; got != want {
		t.Fatalf("pre-establishment sweep timer count = %d, want %d", got, want)
	}
}

func TestFirstEstablishedPeerDoesNotArmStaleSweepEarly(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	stale := netstate.CurrentRoute{
		Dest:   "3d06:bad:b01:8::/64",
		Via:    "3d06:bad:b01:fe::5",
		Dev:    "vmbr250",
		Metric: 0,
	}
	writer := &recordedRouteWriter{routes: map[int][]netstate.CurrentRoute{100: {stale}}}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	scheduled := captureSweepArms(speaker)

	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	peer := "3d06:bad:b01:fe::5"
	fake.emitPeerUpdate(peerStateEvent(peer, bgppkt.BGP_FSM_ESTABLISHED))
	if got, want := len(*scheduled), 1; got != want {
		t.Fatalf("peer-established sweep timer count = %d, want %d", got, want)
	}

	if (*scheduled)[0].timer.stopped {
		t.Fatal("first peer establishment stopped the startup grace timer")
	}

	if err := fib.SweepStale(context.Background()); err != nil {
		t.Fatalf("sweep before startup grace: %v", err)
	}

	if got, want := len(writer.deletes), 0; got != want {
		t.Fatalf("pre-grace stale delete count = %d, want %d", got, want)
	}

	(*scheduled)[0].callback()

	if got, want := len(writer.deletes), 1; got != want {
		t.Fatalf("post-deferral stale delete count = %d, want %d", got, want)
	}
}

func TestStaleSweepArmsAfterStartupGraceWithoutPeerEstablishment(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	stale := netstate.CurrentRoute{
		Dest:   "3d06:bad:b01:8::/64",
		Via:    "3d06:bad:b01:fe::5",
		Dev:    "vmbr250",
		Metric: 0,
	}
	writer := &recordedRouteWriter{routes: map[int][]netstate.CurrentRoute{100: {stale}}}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	scheduled := captureSweepArms(speaker)

	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	if got, want := len(*scheduled), 1; got != want {
		t.Fatalf("startup deferral sweep timer count = %d, want %d", got, want)
	}

	(*scheduled)[0].callback()

	if got, want := len(writer.deletes), 1; got != want {
		t.Fatalf("post-deferral stale delete count = %d, want %d", got, want)
	}
}

func TestStaleSweepRunsOnceAfterAllStaticPeersSendEndOfRIB(t *testing.T) {
	fake := newFakeBGPServer()
	cfg := baseGRConfig(true)
	stale := netstate.CurrentRoute{
		Dest:   "3d06:bad:b01:8::/64",
		Via:    "3d06:bad:b01:fe::5",
		Dev:    "vmbr250",
		Metric: 0,
	}
	writer := &recordedRouteWriter{routes: map[int][]netstate.CurrentRoute{100: {stale}}}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)
	speaker := newSpeakerWithFake(cfg, fake)
	speaker.SetFIB(fib)
	scheduled := captureSweepArms(speaker)

	if err := speaker.Start(context.Background()); err != nil {
		t.Fatalf("start speaker: %v", err)
	}

	if got, want := len(*scheduled), 1; got != want {
		t.Fatalf("startup deferral timer count = %d, want %d", got, want)
	}

	// First peer EoR alone does not sweep while the IPv6 peer has not sent EoR.
	fake.emitPathEor(&apiutil.Path{
		Family:      bgppkt.RF_IPv4_UC,
		PeerAddress: netip.MustParseAddr("10.0.0.2"),
	})
	if got := len(writer.deletes); got != 0 {
		t.Fatalf("stale delete count after partial EoR = %d, want 0", got)
	}

	if (*scheduled)[0].timer.stopped {
		t.Fatal("partial EoR stopped deferral timer early")
	}

	// Second peer EoR completes all configured static peers, stops the
	// deferral timer, and sweeps stale routes once immediately.
	fake.emitPathEor(&apiutil.Path{
		Family:      bgppkt.RF_IPv6_UC,
		PeerAddress: netip.MustParseAddr("fd00::2"),
	})
	if !(*scheduled)[0].timer.stopped {
		t.Fatal("complete EoR did not stop deferral timer")
	}

	if got, want := len(writer.deletes), 1; got != want {
		t.Fatalf("stale delete count after all-peer EoR = %d, want %d", got, want)
	}

	// Firing the already-stopped deferral callback later does not sweep again.
	(*scheduled)[0].callback()
	if got, want := len(writer.deletes), 1; got != want {
		t.Fatalf("stale delete count after duplicate deferral callback = %d, want %d", got, want)
	}
}

func TestFIBApplyInstallsEveryTable(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		family string
		event  bgp.PathEvent
	}{
		{
			name:   "IPv4",
			family: ipv4RouteFamily,
			event: bgp.PathEvent{
				Peer:      "router-2",
				Prefix:    netip.MustParsePrefix("198.51.100.0/24"),
				NextHop:   netip.MustParseAddr("10.230.230.5"),
				Withdrawn: false,
			},
		},
		{
			name:   "IPv6",
			family: ipv6RouteFamily,
			event: bgp.PathEvent{
				Peer:      "router-2",
				Prefix:    netip.MustParsePrefix("3d06:bad:b01:4::/64"),
				NextHop:   netip.MustParseAddr("3d06:bad:b01:fe::5"),
				Withdrawn: false,
			},
		},
	}
	for _, testCase := range testCases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				tables := []int{100, 200, 300}
				writer := &recordedRouteWriter{routes: make(map[int][]netstate.CurrentRoute)}
				fib := bgp.NewFIBWithWriter(
					bgp.FIBConfig{Tables: tables, InternalIface: "vmbr250"},
					testFIBLogger(),
					writer,
				)
				event := testCase.event

				if err := fib.Apply(context.Background(), event); err != nil {
					t.Fatalf("Apply returned error: %v", err)
				}

				if got, want := len(writer.installs), len(tables); got != want {
					t.Fatalf("install count = %d, want %d", got, want)
				}

				for index, tableID := range tables {
					route := writer.installs[index]
					if route.TableID != tableID {
						t.Fatalf("install[%d] table = %d, want %d", index, route.TableID, tableID)
					}

					if route.Protocol != netstate.IBGPRouteProtocol {
						t.Fatalf(
							"install[%d] protocol = %d, want %d",
							index,
							route.Protocol,
							netstate.IBGPRouteProtocol,
						)
					}

					if route.Family != testCase.family || route.Dest != event.Prefix.String() {
						t.Fatalf("install[%d] route = %#v", index, route)
					}

					if route.Via != event.NextHop.String() || route.Dev != "vmbr250" {
						t.Fatalf("install[%d] route = %#v", index, route)
					}
				}
			},
		)
	}
}

func TestFIBWithdrawDeletesOnlyWithdrawnPrefix(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		family string
		first  bgp.PathEvent
		second bgp.PathEvent
	}{
		{
			name:   "IPv4",
			family: ipv4RouteFamily,
			first: bgp.PathEvent{
				Peer:      "router-1",
				Prefix:    netip.MustParsePrefix("198.51.100.0/24"),
				NextHop:   netip.MustParseAddr("10.230.230.2"),
				Withdrawn: false,
			},
			second: bgp.PathEvent{
				Peer:      "router-2",
				Prefix:    netip.MustParsePrefix("203.0.113.0/24"),
				NextHop:   netip.MustParseAddr("10.230.230.5"),
				Withdrawn: false,
			},
		},
		{
			name:   "IPv6",
			family: ipv6RouteFamily,
			first: bgp.PathEvent{
				Peer:      "router-1",
				Prefix:    netip.MustParsePrefix("3d06:bad:b01::/64"),
				NextHop:   netip.MustParseAddr("3d06:bad:b01:fe::2"),
				Withdrawn: false,
			},
			second: bgp.PathEvent{
				Peer:      "router-2",
				Prefix:    netip.MustParsePrefix("3d06:bad:b01:4::/64"),
				NextHop:   netip.MustParseAddr("3d06:bad:b01:fe::5"),
				Withdrawn: false,
			},
		},
	}
	for _, testCase := range testCases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				tables := []int{100, 200}
				writer := &recordedRouteWriter{routes: make(map[int][]netstate.CurrentRoute)}
				fib := bgp.NewFIBWithWriter(
					bgp.FIBConfig{Tables: tables, InternalIface: "vmbr250"},
					testFIBLogger(),
					writer,
				)
				first := testCase.first
				second := testCase.second

				if err := fib.Apply(context.Background(), first); err != nil {
					t.Fatalf("apply first path: %v", err)
				}

				if err := fib.Apply(context.Background(), second); err != nil {
					t.Fatalf("apply second path: %v", err)
				}

				withdraw := bgp.PathEvent{Peer: first.Peer, Prefix: first.Prefix, Withdrawn: true}
				if err := fib.Apply(context.Background(), withdraw); err != nil {
					t.Fatalf("withdraw first path: %v", err)
				}

				if got, want := len(writer.deletes), len(tables); got != want {
					t.Fatalf("delete count = %d, want %d", got, want)
				}

				for index, route := range writer.deletes {
					if route.Dest != first.Prefix.String() {
						t.Fatalf(
							"delete[%d] destination = %s, want %s",
							index,
							route.Dest,
							first.Prefix,
						)
					}

					if route.Dest == second.Prefix.String() {
						t.Fatalf("delete[%d] removed the retained prefix", index)
					}

					if route.Family != testCase.family {
						t.Fatalf(
							"delete[%d] family = %s, want %s",
							index,
							route.Family,
							testCase.family,
						)
					}
				}
			},
		)
	}
}

func TestFIBSweepStaleRemovesOnlyUndesiredRoutes(t *testing.T) {
	t.Parallel()

	desired := bgp.PathEvent{
		Peer:      "router-1",
		Prefix:    netip.MustParsePrefix("3d06:bad:b01::/64"),
		NextHop:   netip.MustParseAddr("3d06:bad:b01:fe::2"),
		Withdrawn: false,
	}
	desiredIPv4 := bgp.PathEvent{
		Peer:      "router-1",
		Prefix:    netip.MustParsePrefix("198.51.100.0/24"),
		NextHop:   netip.MustParseAddr("10.230.230.2"),
		Withdrawn: false,
	}
	stale := netstate.CurrentRoute{
		Dest:   "3d06:bad:b01:4::/64",
		Via:    "3d06:bad:b01:fe::5",
		Dev:    "vmbr250",
		Metric: 0,
	}
	staleIPv4 := netstate.CurrentRoute{
		Dest:   "203.0.113.0/24",
		Via:    "10.230.230.5",
		Dev:    "vmbr250",
		Metric: 0,
	}
	writer := &recordedRouteWriter{
		routes: map[int][]netstate.CurrentRoute{
			100: {
				{
					Dest:   desired.Prefix.String(),
					Via:    desired.NextHop.String(),
					Dev:    "vmbr250",
					Metric: 0,
				},
				stale,
				{
					Family: ipv6RouteFamily,
					Dest:   listedDefaultRoute,
					Via:    "3d06:bad:b01:fe::5",
					Dev:    "vmbr250",
					Metric: 0,
				},
				{
					Dest:   desiredIPv4.Prefix.String(),
					Via:    desiredIPv4.NextHop.String(),
					Dev:    "vmbr250",
					Metric: 0,
				},
				staleIPv4,
				{
					Family: ipv4RouteFamily,
					Dest:   listedDefaultRoute,
					Via:    "10.230.230.5",
					Dev:    "vmbr250",
					Metric: 0,
				},
				{Dest: "203.0.113.0/24", Via: "10.250.250.5", Dev: "vmbr251", Metric: 0},
			},
		},
	}
	fib := bgp.NewFIBWithWriter(
		bgp.FIBConfig{Tables: []int{100}, InternalIface: "vmbr250"},
		testFIBLogger(),
		writer,
	)

	if err := fib.Apply(context.Background(), desired); err != nil {
		t.Fatalf("apply desired path: %v", err)
	}

	if err := fib.Apply(context.Background(), desiredIPv4); err != nil {
		t.Fatalf("apply desired path: %v", err)
	}

	writer.installs = nil
	if err := fib.SweepStale(context.Background()); err != nil {
		t.Fatalf("unarmed SweepStale returned error: %v", err)
	}

	if got := len(writer.deletes); got != 0 {
		t.Fatalf("unarmed SweepStale delete count = %d, want 0", got)
	}

	fib.ArmSweep()
	if err := fib.SweepStale(context.Background()); err != nil {
		t.Fatalf("SweepStale returned error: %v", err)
	}

	wanted := []netstate.RouteSpec{
		{Family: ipv4RouteFamily, Dest: staleIPv4.Dest},
		{Family: ipv4RouteFamily, Dest: ipv4DefaultPrefix},
		{Family: ipv6RouteFamily, Dest: stale.Dest},
		{Family: ipv6RouteFamily, Dest: ipv6DefaultPrefix},
	}
	if got, want := len(writer.deletes), len(wanted); got != want {
		t.Fatalf("delete count = %d, want %d", got, want)
	}

	for index, route := range writer.deletes {
		if got, want := route.Dest, wanted[index].Dest; got != want {
			t.Fatalf("deleted destination = %s, want %s", got, want)
		}

		if got, want := route.Family, wanted[index].Family; got != want {
			t.Fatalf("delete[%d] family = %s, want %s", index, got, want)
		}
	}
}
