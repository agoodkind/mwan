package ovs

// Unit tests for bfd-sigkill-crash (MWAN-774) exercise pre-kill BGP checks,
// route withdrawal detection within the BFD limit, clean restart recovery,
// and deferred restart on timeout using in-memory fakes with zero sleeps.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies bfd-sigkill-crash restarts
//	mwan-daemon both on normal withdrawal and on BFD withdrawal timeout.

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeSigkillHost struct {
	runner.Host
	watchNS      string
	watchPrefix  netip.Prefix
	routeEvents  chan runner.RouteEvent
	waitedRoutes []netip.Prefix
}

func (f *fakeSigkillHost) WatchRoute(
	_ context.Context,
	nsName string,
	prefix netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	f.watchNS = nsName
	f.watchPrefix = prefix

	return f.routeEvents, nil
}

func (f *fakeSigkillHost) WaitRoute(
	_ context.Context,
	_ string,
	prefix netip.Prefix,
) error {
	f.waitedRoutes = append(f.waitedRoutes, prefix)

	return nil
}

type fakeSigkillGateway struct {
	runner.Gateway
	bgpStatus    runner.BGPStatus
	onKill       func()
	killCount    int
	restartCount int
	healthyCount int
}

func (g *fakeSigkillGateway) BGPStatus(context.Context) (runner.BGPStatus, error) {
	return g.bgpStatus, nil
}

func (g *fakeSigkillGateway) KillDaemon(context.Context) error {
	g.killCount++
	if g.onKill != nil {
		g.onKill()
	}

	return nil
}

func (g *fakeSigkillGateway) RestartDaemon(context.Context) error {
	g.restartCount++

	return nil
}

func (g *fakeSigkillGateway) WaitHealthy(context.Context) error {
	g.healthyCount++

	return nil
}

func establishedBGPStatus() runner.BGPStatus {
	return runner.BGPStatus{
		Announcing:     true,
		AllEstablished: true,
		Peers: []runner.BGPPeerStatus{
			{
				Address:      "10.0.0.2",
				AFI:          "ipv4",
				SessionState: "ESTABLISHED",
				Established:  true,
			},
			{
				Address:      "fd00:10::2",
				AFI:          "ipv6",
				SessionState: "ESTABLISHED",
				Established:  true,
			},
		},
	}
}

func TestSigkillCrashActionDetectsWithdrawalAndRestartsCleanly(t *testing.T) {
	t.Parallel()

	events := make(chan runner.RouteEvent, 1)
	host := &fakeSigkillHost{routeEvents: events}
	gw := &fakeSigkillGateway{
		bgpStatus: establishedBGPStatus(),
		onKill: func() {
			events <- runner.RouteEvent{Removed: true}
		},
	}

	timing := sigkillCrashTiming{
		routeRemovalLimit: bfdRouteRemovalLimit,
		restartTimeout:    sigkillRestartTimeout,
		waitTimeout: func(context.Context, time.Duration) (<-chan time.Time, func()) {
			return make(chan time.Time), func() {}
		},
	}

	action := newSigkillCrashAction(timing)
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("sigkill crash action failed: %v", err)
	}

	if host.watchNS != probeNamespace || host.watchPrefix != netip.MustParsePrefix("0.0.0.0/0") {
		t.Fatalf(
			"WatchRoute = (%q, %s), want (%q, 0.0.0.0/0)",
			host.watchNS,
			host.watchPrefix,
			probeNamespace,
		)
	}

	if gw.killCount != 1 || gw.restartCount != 1 || gw.healthyCount != 1 {
		t.Fatalf(
			"gateway counts = (kill=%d restart=%d healthy=%d), want (1, 1, 1)",
			gw.killCount,
			gw.restartCount,
			gw.healthyCount,
		)
	}

	wantRoutes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}
	if !slices.Equal(host.waitedRoutes, wantRoutes) {
		t.Fatalf("WaitRoute prefixes = %v, want %v", host.waitedRoutes, wantRoutes)
	}
}

func TestSigkillCrashActionRestartsDaemonOnWithdrawalTimeout(t *testing.T) {
	t.Parallel()

	events := make(chan runner.RouteEvent)
	host := &fakeSigkillHost{routeEvents: events}
	gw := &fakeSigkillGateway{
		bgpStatus: establishedBGPStatus(),
	}

	expired := make(chan time.Time)
	close(expired)

	timing := sigkillCrashTiming{
		routeRemovalLimit: bfdRouteRemovalLimit,
		restartTimeout:    sigkillRestartTimeout,
		waitTimeout: func(context.Context, time.Duration) (<-chan time.Time, func()) {
			return expired, func() {}
		},
	}

	action := newSigkillCrashAction(timing)
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errBFDRouteNotWithdrawn) {
		t.Fatalf("sigkill crash action error = %v, want %v", err, errBFDRouteNotWithdrawn)
	}

	if gw.killCount != 1 || gw.restartCount != 1 {
		t.Fatalf(
			"gateway counts on timeout = (kill=%d restart=%d), want (1, 1)",
			gw.killCount,
			gw.restartCount,
		)
	}
}

func TestSigkillCrashActionRejectsUnestablishedBGPPeers(t *testing.T) {
	t.Parallel()

	host := &fakeSigkillHost{routeEvents: make(chan runner.RouteEvent)}
	gw := &fakeSigkillGateway{
		bgpStatus: runner.BGPStatus{
			Announcing:     false,
			AllEstablished: false,
			Peers:          nil,
		},
	}

	timing := sigkillCrashTiming{
		routeRemovalLimit: bfdRouteRemovalLimit,
		restartTimeout:    sigkillRestartTimeout,
		waitTimeout: func(context.Context, time.Duration) (<-chan time.Time, func()) {
			return make(chan time.Time), func() {}
		},
	}

	action := newSigkillCrashAction(timing)
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errBGPPeersNotEstablished) {
		t.Fatalf("sigkill crash action error = %v, want %v", err, errBGPPeersNotEstablished)
	}

	if gw.killCount != 0 || gw.restartCount != 0 {
		t.Fatalf(
			"gateway counts = (kill=%d restart=%d), want (0, 0)",
			gw.killCount,
			gw.restartCount,
		)
	}
}
