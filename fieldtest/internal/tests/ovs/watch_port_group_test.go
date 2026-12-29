package ovs

import (
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestSelectWatchPortGroupSpec(t *testing.T) {
	t.Parallel()

	tc := SelectWatchPortGroup()
	if tc.ID != ovsSelectWatchPortGroupID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsSelectWatchPortGroupID)
	}

	if !slices.Equal(tc.MTUs, []int{mtuStandard, mtuJumbo}) {
		t.Fatalf("MTUs = %v, want [1500 1600]", tc.MTUs)
	}

	if tc.Action == nil || tc.Offload == nil || !tc.Offload.RequireOffloadedFlows {
		t.Fatalf(
			"Action=%t Offload=%+v, want non-nil Action and RequireOffloadedFlows",
			tc.Action != nil,
			tc.Offload,
		)
	}

	cfg := string(tc.Gateway.NetworkJSON)

	for _, token := range []string{
		`"watch-port": "en3f0pf0sf12"`,
		`"watch-port": "en3f0pf0sf13"`,
		`"watch-group": 1`,
		`"watch-group": 3`,
	} {
		if !strings.Contains(cfg, token) {
			t.Fatalf("embedded network.json missing %q", token)
		}
	}
}

func TestValidateSelectWatchGroups(t *testing.T) {
	t.Parallel()

	good := strings.Join(
		[]string{
			"OFPST_GROUP_DESC reply (OF1.5) (xid=0x2):",
			" group_id=1836515329,type=ff,bucket=bucket_id:1,watch_port:9,actions=resubmit(,31)",
			" group_id=1836515330,type=select,bucket=bucket_id:1,watch_group:1836515329,actions=resubmit(,31),bucket=bucket_id:2,watch_port:10,actions=resubmit(,32)",
			" group_id=1836515331,type=ff,bucket=bucket_id:1,watch_port:10,actions=resubmit(,42)",
			" group_id=1836515332,type=select,bucket=bucket_id:1,watch_port:9,actions=resubmit(,41),bucket=bucket_id:2,watch_group:1836515331,actions=resubmit(,42)",
		},
		"\n",
	)
	if err := ValidateSelectWatchGroups(good); err != nil {
		t.Fatalf("ValidateSelectWatchGroups(good) = %v, want nil", err)
	}

	missing := strings.Replace(good, "watch_group:1836515329", "", 1)
	if err := ValidateSelectWatchGroups(missing); err == nil {
		t.Fatal("ValidateSelectWatchGroups(missing) = nil, want error")
	}
}

func TestValidateSelectWatchTraffic(t *testing.T) {
	t.Parallel()

	onlyISPB := runner.WeightedLBReport{
		TotalSent:       3000,
		TotalReceived:   3000,
		RepliesReceived: 3000,
		Targets: []runner.WeightedLBTargetReport{
			{Namespace: ispANamespace, Flows: 0, Packets: 0},
			{Namespace: ispBNamespace, Flows: 30, Packets: 3000},
		},
	}
	if err := ValidateSelectWatchTraffic(onlyISPB, ispBNamespace, "isp-a-down-v4"); err != nil {
		t.Fatalf("ValidateSelectWatchTraffic(onlyISPB) = %v, want nil", err)
	}

	leaked := onlyISPB
	leaked.Targets = []runner.WeightedLBTargetReport{
		{Namespace: ispANamespace, Flows: 1, Packets: 100},
		{Namespace: ispBNamespace, Flows: 29, Packets: 2900},
	}
	if err := ValidateSelectWatchTraffic(leaked, ispBNamespace, "isp-a-down-v4"); err == nil {
		t.Fatal("ValidateSelectWatchTraffic(leaked) = nil, want error")
	}

	variants, err := buildInvalidSelectWatchVariants(ovsSelectWatchPortGroupNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidSelectWatchVariants: %v", err)
	}

	if len(variants) != 2 {
		t.Fatalf("len(variants) = %d, want 2", len(variants))
	}
}
