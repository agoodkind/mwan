package ovs

// Unit tests for full-card-reboot (MWAN-775) exercise boot_id change polling
// across SSH downtime, systemd ordering-cycle failure detection, OpenFlow flow
// recovery, and BGP default route restoration using in-memory fakes with zero
// sleeps.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies full-card-reboot waits for
//	a new boot_id after SSH drops, checks systemd ordering cycles, and waits
//	for br-mwan flows and 0.0.0.0/0 + ::/0 routes.

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type bootIDResponse struct {
	id  string
	err error
}

type fakeCardRebootHost struct {
	runner.Host
	waitedRoutes []netip.Prefix
}

func (f *fakeCardRebootHost) WaitRoute(
	_ context.Context,
	_ string,
	prefix netip.Prefix,
) error {
	f.waitedRoutes = append(f.waitedRoutes, prefix)

	return nil
}

type fakeCardRebootGateway struct {
	runner.Gateway
	bootResponses []bootIDResponse
	bootIdx       int
	rebootCount   int
	cycleErr      error
	cycleChecks   int
	healthyCount  int
	dumps         []dumpFlowResult
	dumpIdx       int
}

func (g *fakeCardRebootGateway) BootID(context.Context) (string, error) {
	if len(g.bootResponses) == 0 {
		return "", nil
	}

	idx := min(g.bootIdx, len(g.bootResponses)-1)
	g.bootIdx++

	return g.bootResponses[idx].id, g.bootResponses[idx].err
}

func (g *fakeCardRebootGateway) RebootCard(context.Context) error {
	g.rebootCount++

	return nil
}

func (g *fakeCardRebootGateway) CheckSystemdOrderingCycles(context.Context) error {
	g.cycleChecks++

	return g.cycleErr
}

func (g *fakeCardRebootGateway) WaitHealthy(context.Context) error {
	g.healthyCount++

	return nil
}

func (g *fakeCardRebootGateway) DumpFlows(context.Context, string) (string, error) {
	if len(g.dumps) == 0 {
		return "", nil
	}

	idx := min(g.dumpIdx, len(g.dumps)-1)
	g.dumpIdx++

	return g.dumps[idx].output, g.dumps[idx].err
}

func instantCardRebootTiming(maxPolls int) cardRebootTiming {
	return cardRebootTiming{
		rebootTimeout: time.Second,
		pollInterval:  0,
		maxPolls:      maxPolls,
		after:         func(context.Context, time.Duration) error { return nil },
		flowTiming:    instantBGPFlowTiming(4),
	}
}

func TestCardRebootActionRecoversAfterNewBootID(t *testing.T) {
	t.Parallel()

	errSSHDown := errors.New("connection refused")
	host := &fakeCardRebootHost{}
	gw := &fakeCardRebootGateway{
		bootResponses: []bootIDResponse{
			{id: "boot-old", err: nil},
			{id: "boot-old", err: nil},
			{id: "", err: errSSHDown},
			{id: "boot-new", err: nil},
		},
		dumps: []dumpFlowResult{
			{output: "", err: errors.New("br-mwan not ready")},
			{output: speedNetworkFlowsDump, err: nil},
		},
	}

	action := newCardRebootAction(instantCardRebootTiming(5))
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("card reboot action failed: %v", err)
	}

	if gw.rebootCount != 1 || gw.cycleChecks != 1 || gw.healthyCount != 1 {
		t.Fatalf(
			"gateway counts = (reboot=%d cycles=%d healthy=%d), want (1, 1, 1)",
			gw.rebootCount,
			gw.cycleChecks,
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

func TestCardRebootActionFailsOnOrderingCycle(t *testing.T) {
	t.Parallel()

	errCycle := errors.New("Ordering cycle found")
	host := &fakeCardRebootHost{}
	gw := &fakeCardRebootGateway{
		bootResponses: []bootIDResponse{
			{id: "boot-old", err: nil},
			{id: "boot-new", err: nil},
		},
		cycleErr: errCycle,
	}

	action := newCardRebootAction(instantCardRebootTiming(3))
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errCycle) {
		t.Fatalf("card reboot action error = %v, want %v", err, errCycle)
	}

	if gw.healthyCount != 0 {
		t.Fatalf("healthyCount = %d, want 0 after ordering cycle failure", gw.healthyCount)
	}
}

func TestCardRebootActionTimesOutWhenBootIDNeverChanges(t *testing.T) {
	t.Parallel()

	host := &fakeCardRebootHost{}
	gw := &fakeCardRebootGateway{
		bootResponses: []bootIDResponse{
			{id: "boot-old", err: nil},
			{id: "boot-old", err: nil},
			{id: "boot-old", err: nil},
		},
	}

	action := newCardRebootAction(instantCardRebootTiming(2))
	err := action(t.Context(), host, gw)
	if !errors.Is(err, errCardRebootTimeout) {
		t.Fatalf("card reboot action error = %v, want %v", err, errCardRebootTimeout)
	}
}
