package ovs

// Unit tests verify OpenFlow dump normalization, freeze log marker counting,
// clean refutation, freeze reproduction error reporting, and mandatory baseline
// restoration for unidir-udp-offload-freeze.
//
// Example:
//
//	A fake gateway returning a new "ovs_rcu ... blocked" line after the UDP burst
//	fails the action with errUnidirUDPFreezeSignals and still restores the
//	original hw-offload-ct-unidir-udp-enabled setting in defer.

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeUnidirUDPGateway struct {
	runner.Gateway
	origValue       string
	setCalls        [][2]string
	dumpFlowsOutput string
	restoredFlows   []string
	logReplies      []string
	logIdx          int
	stopCalls       int
	restartOVSCalls int
	restartDaemon   int
	healthyCalls    int
}

func (g *fakeUnidirUDPGateway) GetOVSOtherConfig(context.Context, string) (string, error) {
	return g.origValue, nil
}

func (g *fakeUnidirUDPGateway) SetOVSOtherConfig(_ context.Context, key, value string) error {
	g.setCalls = append(g.setCalls, [2]string{key, value})

	return nil
}

func (g *fakeUnidirUDPGateway) DumpFlows(context.Context, string) (string, error) {
	return g.dumpFlowsOutput, nil
}

func (g *fakeUnidirUDPGateway) RestoreOVSFlows(
	_ context.Context,
	_ string,
	flowLines []string,
) error {
	g.restoredFlows = append(g.restoredFlows, flowLines...)

	return nil
}

func (g *fakeUnidirUDPGateway) ReadOVSLogTail(context.Context, int) (string, error) {
	if g.logIdx >= len(g.logReplies) {
		return "", nil
	}

	reply := g.logReplies[g.logIdx]
	g.logIdx++

	return reply, nil
}

func (g *fakeUnidirUDPGateway) StopDaemon(context.Context) error {
	g.stopCalls++

	return nil
}

func (g *fakeUnidirUDPGateway) RestartOVS(context.Context) error {
	g.restartOVSCalls++

	return nil
}

func (g *fakeUnidirUDPGateway) RestartDaemon(context.Context) error {
	g.restartDaemon++

	return nil
}

func (g *fakeUnidirUDPGateway) WaitHealthy(context.Context) error {
	g.healthyCalls++

	return nil
}

type fakeUnidirUDPHost struct {
	runner.Host
	echoSpecs          []runner.UDPEchoBurstSpec
	echoReport         runner.UDPEchoBurstReport
	throughputSpecs    []runner.ThroughputSpec
	throughputDeadline bool
	waitRoutes         int
}

func (h *fakeUnidirUDPHost) RunUDPEchoBurst(
	_ context.Context,
	spec runner.UDPEchoBurstSpec,
) (runner.UDPEchoBurstReport, error) {
	h.echoSpecs = append(h.echoSpecs, spec)

	if h.echoReport.Attempted > 0 || h.echoReport.TimedOut > 0 {
		return h.echoReport, nil
	}

	return runner.UDPEchoBurstReport{
		Attempted:     50000,
		Replied:       50000,
		TimedOut:      0,
		RepliesPerSec: 3333.3,
	}, nil
}

func (h *fakeUnidirUDPHost) RunThroughput(
	ctx context.Context,
	spec runner.ThroughputSpec,
	_ int,
) (runner.ThroughputReport, error) {
	_, h.throughputDeadline = ctx.Deadline()
	h.throughputSpecs = append(h.throughputSpecs, spec)

	return runner.ThroughputReport{
		Protocol:        spec.Protocol,
		DurationSeconds: 15,
		TotalMbps:       8500.0,
		TotalPPS:        700000.0,
	}, nil
}

func (h *fakeUnidirUDPHost) WaitRoute(context.Context, string, netip.Prefix) error {
	h.waitRoutes++

	return nil
}

func TestNormalizeDumpFlowsForAdd(t *testing.T) {
	t.Parallel()

	raw := strings.Join(
		[]string{
			"OFPST_FLOW reply (OF1.5) (xid=0x2):",
			" cookie=0x1, duration=12.3s, table=0, n_packets=42, n_bytes=3000, priority=200,ip,in_port=p1 actions=ct(table=21,zone=4,nat)",
			" cookie=0x2, duration=12.3s, table=0, n_packets=0, n_bytes=0, idle_age=12, priority=100,arp,in_port=p0 actions=output:en3f0pf0sf12",
		},
		"\n",
	)

	got := normalizeDumpFlowsForAdd(raw)
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2 (%v)", len(got), got)
	}

	want0 := "table=0,priority=200,ip,in_port=p1 actions=ct(table=21,zone=4,nat)"
	if got[0] != want0 {
		t.Fatalf("got[0] = %q, want %q", got[0], want0)
	}
}

func TestUnidirUDPFreezeActionDetectsFreezeAndRestoresBaseline(t *testing.T) {
	t.Parallel()

	gw := &fakeUnidirUDPGateway{
		origValue:       "false",
		dumpFlowsOutput: " cookie=0x1, duration=5s, table=0, n_packets=1, priority=200,ip,in_port=p1 actions=output:p0\n",
		logReplies: []string{
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\novs_rcu: blocked 16000 ms waiting for pmd\n",
		},
	}
	host := &fakeUnidirUDPHost{}

	err := newUnidirUDPFreezeAction()(t.Context(), host, gw)
	if !errors.Is(err, errUnidirUDPFreezeSignals) {
		t.Fatalf("action error = %v, want %v", err, errUnidirUDPFreezeSignals)
	}

	if len(gw.setCalls) != 2 ||
		gw.setCalls[0] != [2]string{ovsKeyUnidirUDPOffload, "true"} ||
		gw.setCalls[1] != [2]string{ovsKeyUnidirUDPOffload, "false"} {
		t.Fatalf("SetOVSOtherConfig calls = %v, want enable then restore false", gw.setCalls)
	}

	if gw.restartOVSCalls != 2 || gw.restartDaemon != 1 || gw.stopCalls != 1 {
		t.Fatalf(
			"lifecycle calls stop=%d restartOVS=%d restartDaemon=%d, want 1/2/1",
			gw.stopCalls,
			gw.restartOVSCalls,
			gw.restartDaemon,
		)
	}

	if len(host.echoSpecs) != 1 ||
		host.echoSpecs[0].BaseSrcPort != unidirUDPBurstBasePort ||
		host.echoSpecs[0].MaxSrcPort != unidirUDPBurstMaxPort ||
		host.echoSpecs[0].Duration != unidirUDPBurstDuration ||
		host.echoSpecs[0].Concurrency != unidirUDPBurstConcurrency ||
		host.echoSpecs[0].ReplyTimeout != unidirUDPReplyTimeout {
		t.Fatalf(
			"echoSpecs = %+v, want 1 uncapped 15s burst with ports %d..%d and %d workers",
			host.echoSpecs,
			unidirUDPBurstBasePort,
			unidirUDPBurstMaxPort,
			unidirUDPBurstConcurrency,
		)
	}

	if len(host.throughputSpecs) != 1 ||
		!host.throughputSpecs[0].Reverse ||
		host.throughputSpecs[0].Bitrate != udpUncappedBit {
		t.Fatalf("throughputSpecs = %+v, want 1 uncapped reverse UDP run", host.throughputSpecs)
	}

	if !host.throughputDeadline {
		t.Fatal("RunThroughput context did not carry a bounded deadline")
	}
}

func TestUnidirUDPFreezeActionRefutesWhenLogClean(t *testing.T) {
	t.Parallel()

	gw := &fakeUnidirUDPGateway{
		origValue:       "false",
		dumpFlowsOutput: " cookie=0x1, duration=5s, table=0, n_packets=1, priority=200,ip,in_port=p1 actions=output:p0\n",
		logReplies: []string{
			"Conntrack unidirectional UDP offloading is enabled\novs_rcu: blocked 1000 ms during startup\n",
			"Conntrack unidirectional UDP offloading is enabled\novs_rcu: blocked 1000 ms during startup\n",
			"Conntrack unidirectional UDP offloading is enabled\novs_rcu: blocked 1000 ms during startup\n",
		},
	}
	host := &fakeUnidirUDPHost{}

	if err := newUnidirUDPFreezeAction()(t.Context(), host, gw); err != nil {
		t.Fatalf("clean burst action returned error: %v", err)
	}

	if len(gw.restoredFlows) != 1 {
		t.Fatalf("restoredFlows = %v, want 1 flow", gw.restoredFlows)
	}
}

func TestUnidirUDPFreezeActionFailsOnEchoLoss(t *testing.T) {
	t.Parallel()

	gw := &fakeUnidirUDPGateway{
		origValue:       "false",
		dumpFlowsOutput: " cookie=0x1, duration=5s, table=0, n_packets=1, priority=200,ip,in_port=p1 actions=output:p0\n",
		logReplies: []string{
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\n",
		},
	}
	host := &fakeUnidirUDPHost{
		echoReport: runner.UDPEchoBurstReport{
			Attempted:     1000,
			Replied:       995,
			TimedOut:      5,
			RepliesPerSec: 66.3,
		},
	}

	err := newUnidirUDPFreezeAction()(t.Context(), host, gw)
	if !errors.Is(err, errUnidirUDPEchoLoss) {
		t.Fatalf("action error = %v, want %v", err, errUnidirUDPEchoLoss)
	}

	if len(gw.setCalls) != 2 || gw.setCalls[1] != [2]string{ovsKeyUnidirUDPOffload, "false"} {
		t.Fatalf("SetOVSOtherConfig calls = %v, want baseline restored to false", gw.setCalls)
	}
}

func TestUnidirUDPOffloadFreezeUses120sGracefulRestart(t *testing.T) {
	t.Parallel()

	tc := UnidirUDPOffloadFreeze()
	if !strings.Contains(string(tc.BIRDConfig), "graceful restart time 120;") {
		t.Fatalf("BIRDConfig missing 120s graceful restart timer:\n%s", tc.BIRDConfig)
	}

	if !strings.Contains(string(tc.Gateway.ConfigTOML), "restart_time = 120") {
		t.Fatalf("ConfigTOML missing 120s graceful restart timer:\n%s", tc.Gateway.ConfigTOML)
	}
}
