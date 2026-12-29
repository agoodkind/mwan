package ovs

import (
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeGroupAllHost struct {
	runner.Host

	reports []runner.WeightedLBReport
	specs   []runner.WeightedLBSpec
}

func (h *fakeGroupAllHost) RunWeightedLB(
	_ context.Context,
	spec runner.WeightedLBSpec,
) (runner.WeightedLBReport, error) {
	idx := len(h.specs)
	h.specs = append(h.specs, spec)

	return h.reports[min(idx, len(h.reports)-1)], nil
}

type fakeGroupAllGateway struct {
	runner.Gateway

	groupsOutput string
}

func (g *fakeGroupAllGateway) DumpGroups(context.Context, string) (string, error) {
	return g.groupsOutput, nil
}

func TestOVSGroupAllSpec(t *testing.T) {
	t.Parallel()

	tc := GroupAll()
	if tc.ID != ovsGroupAllID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsGroupAllID)
	}

	if tc.Action == nil || tc.Offload == nil || !tc.Offload.RequireOffloadedFlows {
		t.Fatalf(
			"Action=%t Offload=%+v, want non-nil action and RequireOffloadedFlows",
			tc.Action != nil,
			tc.Offload,
		)
	}
}

func TestOVSGroupAllActionHappyPath(t *testing.T) {
	t.Parallel()

	const sent = uint64(groupAllFlowCount * groupAllPacketsPerFlow)
	dupReport := runner.WeightedLBReport{
		TotalSent:       sent,
		TotalReceived:   sent * groupAllBucketCount,
		RepliesReceived: sent * groupAllBucketCount,
		Targets: []runner.WeightedLBTargetReport{
			{Namespace: ispANamespace, Flows: groupAllFlowCount, Packets: sent},
			{Namespace: ispBNamespace, Flows: groupAllFlowCount, Packets: sent},
		},
	}

	host := &fakeGroupAllHost{
		reports: []runner.WeightedLBReport{dupReport, dupReport},
	}
	gw := &fakeGroupAllGateway{
		groupsOutput: "OFPST_GROUP_DESC reply (OF1.5):\n" +
			" " + groupAllGroup1Token + ",bucket=bucket_id:1,actions=resubmit(,31)\n" +
			" " + groupAllGroup2Token + ",bucket=bucket_id:1,actions=resubmit(,41)\n",
	}

	if err := ovsGroupAllAction(t.Context(), host, gw); err != nil {
		t.Fatalf("ovsGroupAllAction() unexpected error: %v", err)
	}

	if len(host.specs) != 2 || !host.specs[0].DstIP.Is4() || !host.specs[1].DstIP.Is6() {
		t.Fatalf("specs = %+v, want IPv4 then IPv6 RunWeightedLB calls", host.specs)
	}
}

func TestOVSGroupAllRejectsMissingGroupOrPartialDuplication(t *testing.T) {
	t.Parallel()

	gwMissing := &fakeGroupAllGateway{groupsOutput: "group_id=1836515329,type=select"}
	if err := verifyGroupAllInstalled(t.Context(), gwMissing); !errors.Is(
		err,
		errGroupAllMissingGroups,
	) {
		t.Fatalf("verifyGroupAllInstalled() error = %v, want %v", err, errGroupAllMissingGroups)
	}

	const sent = uint64(groupAllFlowCount * groupAllPacketsPerFlow)
	partial := runner.WeightedLBReport{
		TotalSent:       sent,
		TotalReceived:   sent,
		RepliesReceived: sent,
		Targets: []runner.WeightedLBTargetReport{
			{Namespace: ispANamespace, Flows: groupAllFlowCount, Packets: sent},
			{Namespace: ispBNamespace, Flows: 0, Packets: 0},
		},
	}
	if err := validateGroupAllReport("ipv4", groupAllFlowCount, partial); !errors.Is(
		err,
		errGroupAllDuplication,
	) {
		t.Fatalf("validateGroupAllReport() error = %v, want %v", err, errGroupAllDuplication)
	}
}
