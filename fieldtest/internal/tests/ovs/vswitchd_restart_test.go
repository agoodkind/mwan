package ovs

// Unit tests for ovs-vswitchd-restart (MWAN-746) exercise ovs-vswitchd.service
// restart, transient DumpFlows errors while OVS reconnects, OpenFlow flow
// table convergence, and timeout failures using in-memory fakes with zero
// sleeps.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies ovs-vswitchd-restart polls
//	br-mwan until all IPv4 NAT44 and IPv6 NPTv6 rules return.

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeVSwitchdHost struct {
	runner.Host
	waitedRoutes []netip.Prefix
}

func (h *fakeVSwitchdHost) WaitRoute(_ context.Context, _ string, prefix netip.Prefix) error {
	h.waitedRoutes = append(h.waitedRoutes, prefix)

	return nil
}

type dumpFlowResult struct {
	output string
	err    error
}

type fakeVSwitchdGateway struct {
	runner.Gateway
	restartOVSCount int
	healthyCount    int
	bridges         []string
	dumps           []dumpFlowResult
	dumpIdx         int
}

func (g *fakeVSwitchdGateway) RestartOVS(context.Context) error {
	g.restartOVSCount++

	return nil
}

func (g *fakeVSwitchdGateway) DumpFlows(_ context.Context, bridge string) (string, error) {
	g.bridges = append(g.bridges, bridge)
	if len(g.dumps) == 0 {
		return "", nil
	}

	idx := min(g.dumpIdx, len(g.dumps)-1)
	g.dumpIdx++

	return g.dumps[idx].output, g.dumps[idx].err
}

func (g *fakeVSwitchdGateway) WaitHealthy(context.Context) error {
	g.healthyCount++

	return nil
}

const speedNetworkFlowsDump = "" +
	" cookie=0x1, table=0, priority=200,ip,in_port=p1,nw_src=10.0.0.0/24 actions=ct(table=21,zone=4,nat)\n" +
	" cookie=0x2, table=0, priority=200,ip,in_port=p0,nw_dst=203.0.113.10 actions=ct(table=23,zone=4,nat)\n" +
	" cookie=0x3, table=0, priority=200,ipv6,in_port=p1,ipv6_src=fd00:10::/48 actions=dec_ttl,output:p0\n" +
	" cookie=0x4, table=0, priority=200,ipv6,in_port=p0,ipv6_dst=2001:db8:10::/48 actions=dec_ttl,output:p1\n" +
	" cookie=0x5, table=21, priority=100,ct_state=+new+trk,ip actions=ct(commit,zone=4,nat(src=203.0.113.10:1024-65535)),output:p0\n" +
	" cookie=0x6, table=23, priority=100,ct_state=+est+trk,ip actions=dec_ttl,output:p1\n"

func TestOVSVSwitchdRestartActionWaitsForReinstalledFlows(t *testing.T) {
	t.Parallel()

	errOVSSocketDown := errors.New("br-mwan.mgmt: connection refused")
	gw := &fakeVSwitchdGateway{
		dumps: []dumpFlowResult{
			{output: "", err: errOVSSocketDown},
			{
				output: " cookie=0x1, table=0, priority=0,in_port=p1 actions=output:en3f1pf1sf0\n",
				err:    nil,
			},
			{output: speedNetworkFlowsDump, err: nil},
		},
	}

	host := &fakeVSwitchdHost{}
	action := newOVSVSwitchdRestartAction(instantBGPFlowTiming(4))
	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("ovs-vswitchd restart action failed: %v", err)
	}

	if len(host.waitedRoutes) != 2 {
		t.Fatalf("waited routes = %v, want 2 default routes", host.waitedRoutes)
	}

	if gw.restartOVSCount != 1 || gw.healthyCount != 1 {
		t.Fatalf(
			"gateway counts = (restartOVS=%d healthy=%d), want (1, 1)",
			gw.restartOVSCount,
			gw.healthyCount,
		)
	}

	if len(gw.bridges) != 3 {
		t.Fatalf("DumpFlows calls = %d, want 3", len(gw.bridges))
	}

	for _, bridge := range gw.bridges {
		if bridge != ovsBridgeName {
			t.Fatalf("DumpFlows bridge = %q, want %q", bridge, ovsBridgeName)
		}
	}
}

func TestOVSVSwitchdRestartActionFailsWhenFlowsNeverReturn(t *testing.T) {
	t.Parallel()

	gw := &fakeVSwitchdGateway{
		dumps: []dumpFlowResult{
			{
				output: " cookie=0x1, table=0, priority=0,in_port=p1 actions=output:en3f1pf1sf0\n",
				err:    nil,
			},
		},
	}

	action := newOVSVSwitchdRestartAction(instantBGPFlowTiming(2))
	err := action(t.Context(), nil, gw)
	if !errors.Is(err, errOpenFlowConditionTimeout) {
		t.Fatalf(
			"ovs-vswitchd restart action error = %v, want %v",
			err,
			errOpenFlowConditionTimeout,
		)
	}

	if gw.restartOVSCount != 1 || gw.healthyCount != 0 {
		t.Fatalf(
			"gateway counts = (restartOVS=%d healthy=%d), want (1, 0)",
			gw.restartOVSCount,
			gw.healthyCount,
		)
	}
}
