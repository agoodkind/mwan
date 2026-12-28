package ovs

// Unit tests verify OpenFlow group dump normalization, 6-core PMD and VXLAN
// multi-ISP configuration, clean refutation with startup ovs_rcu warnings
// ignored, freeze detection, echo-timeout failure, and mandatory baseline
// restoration for m14-unidir-udp-echo-6core-vxlan.
//
// Example:
//
//	A fake gateway returning a new "CQE ERR" line after the 6-core multi-ISP
//	UDP echo burst fails the action with errUnidirUDPFreezeSignals and still
//	restores hw-offload-ct-unidir-udp-enabled, pmd-cpu-mask, and n_rxq=1.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeM14Gateway struct {
	runner.Gateway
	origValues       map[string]string
	setOtherCalls    [][2]string
	setPMDCalls      []pmdCall
	dumpGroupsOutput string
	dumpFlowsOutput  string
	restoredGroups   []string
	restoredFlows    []string
	restoreOrder     []string
	logReplies       []string
	logIdx           int
	stopCalls        int
	restartOVSCalls  int
	restartDaemon    int
	healthyCalls     int
}

type pmdCall struct {
	mask string
	rxq  int
}

func (g *fakeM14Gateway) GetOVSOtherConfig(_ context.Context, key string) (string, error) {
	return g.origValues[key], nil
}

func (g *fakeM14Gateway) SetOVSOtherConfig(_ context.Context, key, value string) error {
	g.setOtherCalls = append(g.setOtherCalls, [2]string{key, value})

	return nil
}

func (g *fakeM14Gateway) SetPMDCores(_ context.Context, mask string, rxq int) error {
	g.setPMDCalls = append(g.setPMDCalls, pmdCall{mask: mask, rxq: rxq})

	return nil
}

func (g *fakeM14Gateway) DumpGroups(context.Context, string) (string, error) {
	return g.dumpGroupsOutput, nil
}

func (g *fakeM14Gateway) DumpFlows(context.Context, string) (string, error) {
	return g.dumpFlowsOutput, nil
}

func (g *fakeM14Gateway) RestoreOVSGroups(
	_ context.Context,
	_ string,
	groupLines []string,
) error {
	g.restoreOrder = append(g.restoreOrder, "groups")
	g.restoredGroups = append(g.restoredGroups, groupLines...)

	return nil
}

func (g *fakeM14Gateway) RestoreOVSFlows(
	_ context.Context,
	_ string,
	flowLines []string,
) error {
	g.restoreOrder = append(g.restoreOrder, "flows")
	g.restoredFlows = append(g.restoredFlows, flowLines...)

	return nil
}

func (g *fakeM14Gateway) ReadOVSLogTail(context.Context, int) (string, error) {
	if g.logIdx >= len(g.logReplies) {
		return "", nil
	}

	reply := g.logReplies[g.logIdx]
	g.logIdx++

	return reply, nil
}

func (g *fakeM14Gateway) StopDaemon(context.Context) error {
	g.stopCalls++

	return nil
}

func (g *fakeM14Gateway) RestartOVS(context.Context) error {
	g.restartOVSCalls++

	return nil
}

func (g *fakeM14Gateway) RestartDaemon(context.Context) error {
	g.restartDaemon++

	return nil
}

func (g *fakeM14Gateway) WaitHealthy(context.Context) error {
	g.healthyCalls++

	return nil
}

func TestNormalizeDumpGroupsForAdd(t *testing.T) {
	t.Parallel()

	raw := strings.Join(
		[]string{
			"OFPST_GROUP_DESC reply (OF1.5) (xid=0x2):",
			" group_id=1,type=select,bucket=bucket_id:0,weight:2,actions=resubmit(,31),bucket=bucket_id:1,weight:1,actions=resubmit(,32)",
			" group_id=2,type=select,bucket=bucket_id:0,weight:2,actions=resubmit(,41),bucket=bucket_id:1,weight:1,actions=resubmit(,42)",
		},
		"\n",
	)

	got := normalizeDumpGroupsForAdd(raw)
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2 (%v)", len(got), got)
	}

	if !strings.HasPrefix(got[0], "group_id=1,type=select,") {
		t.Fatalf("got[0] = %q, want group_id=1 select group", got[0])
	}
}

func TestM14UnidirUDPFreezeActionDetectsFreezeAndRestoresBaseline(t *testing.T) {
	t.Parallel()

	gw := &fakeM14Gateway{
		origValues: map[string]string{
			ovsKeyUnidirUDPOffload: "false",
			ovsKeyPMDCPUMask:       "0x80",
		},
		dumpGroupsOutput: "OFPST_GROUP_DESC reply (OF1.5) (xid=0x2):\n group_id=1,type=select,bucket=weight:2,actions=resubmit(,31),bucket=weight:1,actions=resubmit(,32)\n",
		dumpFlowsOutput:  " cookie=0x1, duration=5s, table=20, n_packets=1, priority=100,ip actions=group:1\n",
		logReplies: []string{
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\nmlx5_core: CQE ERR syndrome=0x32\n",
		},
	}
	host := &fakeUnidirUDPHost{}

	err := newM14UnidirUDPFreezeAction()(t.Context(), host, gw)
	if !errors.Is(err, errUnidirUDPFreezeSignals) {
		t.Fatalf("action error = %v, want %v", err, errUnidirUDPFreezeSignals)
	}

	if len(gw.setOtherCalls) != 2 ||
		gw.setOtherCalls[0] != [2]string{ovsKeyUnidirUDPOffload, "true"} ||
		gw.setOtherCalls[1] != [2]string{ovsKeyUnidirUDPOffload, "false"} {
		t.Fatalf("setOtherCalls = %v, want enable then restore false", gw.setOtherCalls)
	}

	wantPMD := []pmdCall{
		{mask: m14PMDCPUMask, rxq: m14PMDRXQueues},
		{mask: "0x80", rxq: pmdBaselineRXQ},
	}
	if !slices.Equal(gw.setPMDCalls, wantPMD) {
		t.Fatalf("setPMDCalls = %+v, want %+v", gw.setPMDCalls, wantPMD)
	}

	if !slices.Equal(gw.restoreOrder, []string{"groups", "flows"}) {
		t.Fatalf("restoreOrder = %v, want [groups flows]", gw.restoreOrder)
	}

	if gw.stopCalls != 1 || gw.restartOVSCalls != 2 || gw.restartDaemon != 1 ||
		gw.healthyCalls != 1 {
		t.Fatalf(
			"lifecycle calls stop=%d restartOVS=%d restartDaemon=%d healthy=%d, want 1/2/1/1",
			gw.stopCalls,
			gw.restartOVSCalls,
			gw.restartDaemon,
			gw.healthyCalls,
		)
	}

	if len(host.echoSpecs) != 1 ||
		host.echoSpecs[0].RecvNS != ispANamespace ||
		!slices.Equal(host.echoSpecs[0].ExtraRecvNS, []string{ispBNamespace}) ||
		host.echoSpecs[0].Dst.Addr().String() != m14SharedEchoTargetV4 ||
		host.echoSpecs[0].Concurrency != unidirUDPBurstConcurrency {
		t.Fatalf(
			"echoSpecs = %+v, want multi-ISP echo burst on %s",
			host.echoSpecs,
			m14SharedEchoTargetV4,
		)
	}
}

func TestM14UnidirUDPFreezeActionIgnoresStartupRCUAndPassesWhenClean(t *testing.T) {
	t.Parallel()

	gw := &fakeM14Gateway{
		origValues: map[string]string{
			ovsKeyUnidirUDPOffload: "false",
			ovsKeyPMDCPUMask:       "",
		},
		dumpGroupsOutput: " group_id=1,type=select,bucket=weight:2,actions=resubmit(,31)\n",
		dumpFlowsOutput:  " cookie=0x1, duration=5s, table=20, n_packets=1, priority=100,ip actions=group:1\n",
		logReplies: []string{
			"Conntrack unidirectional UDP offloading is enabled\novs_rcu: blocked 1000 ms during startup\n",
			"Conntrack unidirectional UDP offloading is enabled\novs_rcu: blocked 1000 ms during startup\n",
			"Conntrack unidirectional UDP offloading is enabled\novs_rcu: blocked 1000 ms during startup\n",
		},
	}
	host := &fakeUnidirUDPHost{}

	if err := newM14UnidirUDPFreezeAction()(t.Context(), host, gw); err != nil {
		t.Fatalf("clean m14 burst action returned error: %v", err)
	}

	if len(gw.restoredGroups) != 1 || len(gw.restoredFlows) != 1 {
		t.Fatalf(
			"restored groups=%d flows=%d, want 1/1",
			len(gw.restoredGroups),
			len(gw.restoredFlows),
		)
	}
}

func TestM14UnidirUDPFreezeActionFailsOnEchoLoss(t *testing.T) {
	t.Parallel()

	gw := &fakeM14Gateway{
		origValues: map[string]string{
			ovsKeyUnidirUDPOffload: "false",
			ovsKeyPMDCPUMask:       "",
		},
		dumpGroupsOutput: " group_id=1,type=select,bucket=weight:2,actions=resubmit(,31)\n",
		dumpFlowsOutput:  " cookie=0x1, duration=5s, table=20, n_packets=1, priority=100,ip actions=group:1\n",
		logReplies: []string{
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\n",
			"Conntrack unidirectional UDP offloading is enabled\n",
		},
	}
	host := &fakeUnidirUDPHost{
		echoReport: runner.UDPEchoBurstReport{
			Attempted:     1000,
			Replied:       990,
			TimedOut:      10,
			RepliesPerSec: 66.0,
		},
	}

	err := newM14UnidirUDPFreezeAction()(t.Context(), host, gw)
	if !errors.Is(err, errUnidirUDPEchoLoss) {
		t.Fatalf("action error = %v, want %v", err, errUnidirUDPEchoLoss)
	}

	if len(gw.setPMDCalls) != 2 || gw.setPMDCalls[1] != (pmdCall{mask: "", rxq: pmdBaselineRXQ}) {
		t.Fatalf("setPMDCalls = %+v, want baseline restored", gw.setPMDCalls)
	}
}

func TestM14UnidirUDPEcho6CoreVXLANConfig(t *testing.T) {
	t.Parallel()

	tc := M14UnidirUDPEcho6CoreVXLAN()
	if tc.ID != m14UnidirUDPEcho6CoreVXLANID {
		t.Fatalf("ID = %q, want %q", tc.ID, m14UnidirUDPEcho6CoreVXLANID)
	}

	if !strings.Contains(string(tc.BIRDConfig), "graceful restart time 120;") {
		t.Fatalf("BIRDConfig missing 120s graceful restart timer:\n%s", tc.BIRDConfig)
	}

	if !strings.Contains(string(tc.Gateway.ConfigTOML), "restart_time = 120") {
		t.Fatalf("ConfigTOML missing 120s graceful restart timer:\n%s", tc.Gateway.ConfigTOML)
	}

	hasVXLAN := false

	for _, port := range tc.Ports {
		if port.Namespace == ispBNamespace && port.Tunnel != nil && port.Tunnel.Type == "vxlan" {
			hasVXLAN = true
		}
	}

	if !hasVXLAN {
		t.Fatal("M14UnidirUDPEcho6CoreVXLAN missing vxlan0 tunnel port in isp-b")
	}
}
