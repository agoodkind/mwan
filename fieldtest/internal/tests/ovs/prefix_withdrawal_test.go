package ovs

// Unit tests for bgp-prefix-withdrawal and bgp-community-removal (MWAN-773)
// exercise live BIRD reconfiguration, OpenFlow flow-table polling, Phase 1
// stream checks, restore-on-failure defer behavior, and multi-MTU reset using
// in-memory fakes with zero sleeps.
//
// Example:
//
//	Running go test ./internal/tests/ovs verifies both withdrawal and
//	community-removal actions converge across multiple polls without waiting.

import (
	"context"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeBGPFlowHost struct {
	runner.Host
	reconfigs   []birdReconfigCall
	streamCalls [][]string
}

type birdReconfigCall struct {
	ns     string
	config string
}

func (f *fakeBGPFlowHost) ReconfigureBIRD(
	_ context.Context,
	nsName string,
	config []byte,
) error {
	f.reconfigs = append(
		f.reconfigs,
		birdReconfigCall{
			ns:     nsName,
			config: string(config),
		},
	)

	return nil
}

func (f *fakeBGPFlowHost) RunStreams(
	_ context.Context,
	streams []runner.Stream,
	_ int,
	ready chan<- struct{},
	stop <-chan struct{},
) ([]runner.StreamReport, error) {
	names := make([]string, 0, len(streams))
	reports := make([]runner.StreamReport, 0, len(streams))

	for _, stream := range streams {
		names = append(names, stream.Name)
		reports = append(
			reports,
			runner.StreamReport{
				Name:     stream.Name,
				Sent:     100,
				Received: 100,
			},
		)
	}

	f.streamCalls = append(f.streamCalls, names)
	close(ready)
	<-stop

	return reports, nil
}

type fakeBGPFlowGateway struct {
	runner.Gateway
	dumps   []string
	bridges []string
	index   int
}

func (g *fakeBGPFlowGateway) DumpFlows(_ context.Context, bridge string) (string, error) {
	g.bridges = append(g.bridges, bridge)
	if len(g.dumps) == 0 {
		return "", nil
	}

	idx := min(g.index, len(g.dumps)-1)
	g.index++

	return g.dumps[idx], nil
}

func instantBGPFlowTiming(maxAttempts int) bgpFlowTiming {
	return bgpFlowTiming{
		pollInterval:   time.Millisecond,
		maxAttempts:    maxAttempts,
		waitTimeout:    time.Second,
		phase1Duration: 0,
		after:          func(context.Context, time.Duration) error { return nil },
	}
}

const (
	withdrawalPhase1Dump = "" +
		" cookie=0x1, table=23, priority=100,ct_state=+est+trk,ip,nw_dst=10.10.0.0/24 actions=output:p1\n" +
		" cookie=0x2, table=23, priority=100,ct_state=+est+trk,ip,nw_dst=10.10.2.0/24 actions=output:p1\n" +
		" cookie=0x3, table=24, priority=100,ipv6,ipv6_dst=fd00:10:0:1::/64 actions=output:p1\n" +
		" cookie=0x4, table=24, priority=100,ipv6,ipv6_dst=fd00:10:0:2::/64 actions=output:p1\n"

	withdrawalPhase2Dump = "" +
		" cookie=0x1, table=23, priority=100,ct_state=+est+trk,ip,nw_dst=10.10.0.0/24 actions=output:p1\n" +
		" cookie=0x3, table=24, priority=100,ipv6,ipv6_dst=fd00:10:0:1::/64 actions=output:p1\n"

	communityPhase1Dump = "" +
		" cookie=0x1, table=0, priority=250,ip,in_port=p1,nw_src=10.20.0.0/24 actions=ct(table=21,zone=4,nat)\n" +
		" cookie=0x2, table=0, priority=250,ipv6,in_port=p1,ipv6_src=fd00:20::/64 actions=output:p0\n" +
		" cookie=0x3, table=0, priority=150,ip,in_port=p1,nw_src=10.20.0.0/24 actions=ct(table=22,zone=5,nat)\n" +
		" cookie=0x4, table=0, priority=150,ipv6,in_port=p1,ipv6_src=fd00:20::/64 actions=output:p0\n"

	communityPhase2Dump = "" +
		" cookie=0x3, table=0, priority=150,ip,in_port=p1,nw_src=10.20.0.0/24 actions=ct(table=22,zone=5,nat)\n" +
		" cookie=0x4, table=0, priority=150,ipv6,in_port=p1,ipv6_src=fd00:20::/64 actions=output:p0\n"
)

func TestBGPPrefixWithdrawalActionConvergesAndRestoresBetweenMTUs(t *testing.T) {
	t.Parallel()

	action := newBGPPrefixWithdrawalAction(instantBGPFlowTiming(4))
	host := &fakeBGPFlowHost{}
	gw := &fakeBGPFlowGateway{
		dumps: []string{
			withdrawalPhase1Dump,
			withdrawalPhase1Dump, // First Phase 2 poll still shows withdrawn rules.
			withdrawalPhase2Dump, // Second Phase 2 poll shows withdrawn rules removed.
			withdrawalPhase1Dump, // Pass 2 Phase 1 after restore.
			withdrawalPhase2Dump, // Pass 2 Phase 2 after withdrawal.
		},
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("first withdrawal action failed: %v", err)
	}

	if len(host.reconfigs) != 1 {
		t.Fatalf("first pass reconfigs = %d, want 1", len(host.reconfigs))
	}

	if strings.Contains(host.reconfigs[0].config, "10.10.2.0/24") ||
		strings.Contains(host.reconfigs[0].config, "fd00:10:0:2::/64") {
		t.Fatalf("first pass withdrawn BIRD config still contains withdrawn prefixes")
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("second withdrawal action failed: %v", err)
	}

	if len(host.reconfigs) != 3 {
		t.Fatalf("second pass total reconfigs = %d, want 3", len(host.reconfigs))
	}

	if !strings.Contains(host.reconfigs[1].config, "10.10.2.0/24") ||
		!strings.Contains(host.reconfigs[1].config, "fd00:10:0:2::/64") {
		t.Fatalf("second pass restore config missing withdrawable prefixes")
	}

	if strings.Contains(host.reconfigs[2].config, "10.10.2.0/24") {
		t.Fatalf("second pass withdrawal config still contains 10.10.2.0/24")
	}

	for _, bridge := range gw.bridges {
		if bridge != ovsBridgeName {
			t.Fatalf("DumpFlows bridge = %q, want %q", bridge, ovsBridgeName)
		}
	}
}

func TestBGPPrefixWithdrawalActionRestoresBIRDOnTimeout(t *testing.T) {
	t.Parallel()

	action := newBGPPrefixWithdrawalAction(instantBGPFlowTiming(2))
	host := &fakeBGPFlowHost{}
	gw := &fakeBGPFlowGateway{
		dumps: []string{
			withdrawalPhase1Dump, // Phase 1 succeeds.
			withdrawalPhase1Dump, // Phase 2 poll 1 never removes withdrawn flows.
			withdrawalPhase1Dump, // Phase 2 poll 2 exhausts maxAttempts.
		},
	}

	if err := action(t.Context(), host, gw); err == nil {
		t.Fatal("withdrawal action = nil, want timeout error")
	}

	if len(host.reconfigs) != 2 {
		t.Fatalf("reconfigs = %d, want 2 (withdraw + defer restore)", len(host.reconfigs))
	}

	if !strings.Contains(host.reconfigs[1].config, "10.10.2.0/24") ||
		!strings.Contains(host.reconfigs[1].config, "fd00:10:0:2::/64") {
		t.Fatalf("defer restore did not reinstall withdrawable prefixes")
	}
}

func TestBGPCommunityRemovalActionShiftsFromISPAToISPBAndRestoresBetweenMTUs(t *testing.T) {
	t.Parallel()

	action := newBGPCommunityRemovalAction(instantBGPFlowTiming(4))
	host := &fakeBGPFlowHost{}
	gw := &fakeBGPFlowGateway{
		dumps: []string{
			communityPhase1Dump,
			communityPhase1Dump, // First Phase 2 poll still shows priority-250 rules.
			communityPhase2Dump, // Second Phase 2 poll shows priority-250 rules removed.
			communityPhase1Dump, // Pass 2 Phase 1 after restore.
			communityPhase2Dump, // Pass 2 Phase 2 after community removal.
		},
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("first community removal action failed: %v", err)
	}

	if len(host.streamCalls) != 1 || len(host.streamCalls[0]) != 4 {
		t.Fatalf("first pass streamCalls = %+v, want 1 call with 4 isp-a streams", host.streamCalls)
	}

	if len(host.reconfigs) != 1 {
		t.Fatalf("first pass reconfigs = %d, want 1", len(host.reconfigs))
	}

	if strings.Contains(host.reconfigs[0].config, "bgp_community.add((65000, 1))") {
		t.Fatalf("first pass unpinned BIRD config still sets community 65000:1")
	}

	if err := action(t.Context(), host, gw); err != nil {
		t.Fatalf("second community removal action failed: %v", err)
	}

	if len(host.reconfigs) != 3 {
		t.Fatalf("second pass total reconfigs = %d, want 3", len(host.reconfigs))
	}

	if !strings.Contains(host.reconfigs[1].config, "bgp_community.add((65000, 1))") {
		t.Fatalf("second pass restore config missing community 65000:1")
	}

	if strings.Contains(host.reconfigs[2].config, "bgp_community.add((65000, 1))") {
		t.Fatalf("second pass unpinned config still sets community 65000:1")
	}

	if len(host.streamCalls) != 2 {
		t.Fatalf("second pass streamCalls = %d, want 2", len(host.streamCalls))
	}
}

func TestBGPCommunityRemovalActionRestoresBIRDOnTimeout(t *testing.T) {
	t.Parallel()

	action := newBGPCommunityRemovalAction(instantBGPFlowTiming(2))
	host := &fakeBGPFlowHost{}
	gw := &fakeBGPFlowGateway{
		dumps: []string{
			communityPhase1Dump,
			communityPhase1Dump,
			communityPhase1Dump,
		},
	}

	if err := action(t.Context(), host, gw); err == nil {
		t.Fatal("community removal action = nil, want timeout error")
	}

	if len(host.reconfigs) != 2 {
		t.Fatalf("reconfigs = %d, want 2 (unpin + defer restore)", len(host.reconfigs))
	}

	if !strings.Contains(host.reconfigs[1].config, "bgp_community.add((65000, 1))") {
		t.Fatalf("defer restore did not reinstall community 65000:1")
	}
}
