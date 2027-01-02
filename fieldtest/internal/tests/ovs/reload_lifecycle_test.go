package ovs

// Unit tests for P1 reload, restart, and
// lifecycle scenarios (MWAN-801 through
// MWAN-807) exercise MAC rotation, SIGHUP
// reloads, invalid config rejection, OVS restart
// health flip, and BGP GR expiry recovery using
// in-memory fakes with zero sleeps.

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeReloadHost struct {
	runner.Host
	macUpdates   []string
	loopbackOps  []bool
	waitedRoutes []netip.Prefix
	watchEvents  []runner.RouteEvent
}

func (h *fakeReloadHost) SetLinkMAC(_ context.Context, _ string, _ string, mac string) error {
	h.macUpdates = append(h.macUpdates, mac)

	return nil
}

func (h *fakeReloadHost) SetLoopbackAddr(
	_ context.Context,
	_ string,
	_ netip.Prefix,
	present bool,
) error {
	h.loopbackOps = append(h.loopbackOps, present)

	return nil
}

func (h *fakeReloadHost) WaitRoute(_ context.Context, _ string, prefix netip.Prefix) error {
	h.waitedRoutes = append(h.waitedRoutes, prefix)

	return nil
}

func (h *fakeReloadHost) WatchRoute(
	_ context.Context,
	_ string,
	_ netip.Prefix,
) (<-chan runner.RouteEvent, error) {
	ch := make(chan runner.RouteEvent, len(h.watchEvents))
	for _, ev := range h.watchEvents {
		ch <- ev
	}

	close(ch)

	return ch, nil
}

type fakeReloadGateway struct {
	runner.Gateway
	hashes          []string
	hashIdx         int
	dumps           []string
	dumpIdx         int
	reloadErr       error
	checkErr        error
	statuses        []runner.ProviderStatus
	reloadCount     int
	restartOVSCount int
	stopCount       int
	restartCount    int
	healthyCount    int
}

func (g *fakeReloadGateway) LoadedNetworkHash(context.Context) (string, error) {
	if len(g.hashes) == 0 {
		return "hash-initial", nil
	}

	idx := min(g.hashIdx, len(g.hashes)-1)
	g.hashIdx++

	return g.hashes[idx], nil
}

func (g *fakeReloadGateway) CheckNetwork(context.Context, []byte) (string, error) {
	return "", g.checkErr
}

func (g *fakeReloadGateway) ReloadDaemon(context.Context, *runner.GatewayConfig) error {
	g.reloadCount++

	return g.reloadErr
}

func (g *fakeReloadGateway) DumpFlows(context.Context, string) (string, error) {
	if len(g.dumps) == 0 {
		return "", nil
	}

	idx := min(g.dumpIdx, len(g.dumps)-1)
	g.dumpIdx++

	return g.dumps[idx], nil
}

func (g *fakeReloadGateway) ProviderStatuses(context.Context) ([]runner.ProviderStatus, error) {
	return g.statuses, nil
}

func (g *fakeReloadGateway) RestartOVS(context.Context) error {
	g.restartOVSCount++

	return nil
}

func (g *fakeReloadGateway) StopDaemon(context.Context) error {
	g.stopCount++

	return nil
}

func (g *fakeReloadGateway) RestartDaemon(context.Context) error {
	g.restartCount++

	return nil
}

func (g *fakeReloadGateway) WaitHealthy(context.Context) error {
	g.healthyCount++

	return nil
}

func TestISPGatewayMACRotationAction(t *testing.T) {
	t.Parallel()

	host := &fakeReloadHost{}
	gw := &fakeReloadGateway{
		dumps: []string{
			"actions=mod_dl_dst:00:00:5e:00:53:10\n",
			"actions=mod_dl_dst:00:00:5e:00:53:99\n",
		},
	}

	action := newISPGatewayMACRotationAction(instantBGPFlowTiming(3))
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("MAC rotation action failed: %v", err)
	}

	if len(host.macUpdates) != 1 || host.macUpdates[0] != rotatedISPGatewayMAC {
		t.Fatalf("macUpdates = %v, want [%s]", host.macUpdates, rotatedISPGatewayMAC)
	}

	if gw.healthyCount != 1 {
		t.Fatalf("healthyCount = %d, want 1", gw.healthyCount)
	}
}

func TestSIGHUPReloadActions(t *testing.T) {
	t.Parallel()

	gwNoop := &fakeReloadGateway{hashes: []string{"h1", "h1"}}
	if err := sighupCommentOnlyReloadAction(t.Context(), nil, gwNoop); err != nil {
		t.Fatalf("comment-only reload failed: %v", err)
	}

	gwInterval := &fakeReloadGateway{hashes: []string{"h1", "h2"}}
	if err := sighupCheckIntervalReloadAction(t.Context(), nil, gwInterval); err != nil {
		t.Fatalf("check-interval reload failed: %v", err)
	}

	errRejected := errors.New("invalid dataplane")
	gwInvalid := &fakeReloadGateway{
		hashes:    []string{"h1", "h1"},
		dumps:     []string{speedNetworkFlowsDump},
		checkErr:  errRejected,
		reloadErr: errRejected,
	}
	if err := sighupInvalidConfigRejectAction(t.Context(), nil, gwInvalid); err != nil {
		t.Fatalf("invalid-config reject failed: %v", err)
	}

	gw1To2 := &fakeReloadGateway{
		dumps: []string{"nat(src=203.0.113.10) nat(src=198.51.101.10)\n"},
		statuses: []runner.ProviderStatus{
			{Name: ispANamespace, IPv4Healthy: true, IPv6Healthy: true},
			{Name: ispBNamespace, IPv4Healthy: true, IPv6Healthy: true},
		},
	}
	action1To2 := newSIGHUP1ISPTo2ISPAction(instantBGPFlowTiming(2))
	if err := action1To2(t.Context(), nil, gw1To2); err != nil {
		t.Fatalf("1-to-2 ISP reload failed: %v", err)
	}
}

func TestOVSRestartHealthFlipAndDaemonStopGR(t *testing.T) {
	t.Parallel()

	hostFlip := &fakeReloadHost{}
	gwFlip := &fakeReloadGateway{
		dumps: []string{"nat(src=198.51.101.10)\n"},
		statuses: []runner.ProviderStatus{
			{Name: ispANamespace, IPv4Healthy: false, IPv6Healthy: false},
			{Name: ispBNamespace, IPv4Healthy: true, IPv6Healthy: true},
		},
	}
	actionFlip := newOVSRestartHealthFlipAction(instantBGPFlowTiming(2))
	if err := actionFlip(t.Context(), hostFlip, gwFlip); err != nil {
		t.Fatalf("OVS restart health flip failed: %v", err)
	}

	if gwFlip.restartOVSCount != 1 || len(hostFlip.waitedRoutes) != 2 {
		t.Fatalf(
			"restartOVS=%d waitedRoutes=%d, want 1 and 2",
			gwFlip.restartOVSCount,
			len(hostFlip.waitedRoutes),
		)
	}

	hostGR := &fakeReloadHost{
		watchEvents: []runner.RouteEvent{{Removed: true, Err: nil}},
	}
	gwGR := &fakeReloadGateway{}
	actionGR := newDaemonStopPastBGPGRTimerAction(time.Second)
	if err := actionGR(t.Context(), hostGR, gwGR); err != nil {
		t.Fatalf("daemon stop past BGP GR timer failed: %v", err)
	}

	if gwGR.stopCount != 1 || gwGR.restartCount != 1 || len(hostGR.waitedRoutes) != 2 {
		t.Fatalf(
			"stop=%d restart=%d waitedRoutes=%d, want 1, 1, 2",
			gwGR.stopCount,
			gwGR.restartCount,
			len(hostGR.waitedRoutes),
		)
	}
}
