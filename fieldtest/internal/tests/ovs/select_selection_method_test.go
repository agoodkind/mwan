package ovs

import (
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestSelectSelectionMethodSpec(t *testing.T) {
	t.Parallel()

	tc := SelectSelectionMethod()
	if tc.ID != ovsSelectSelectionMethodID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsSelectSelectionMethodID)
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
		`"selection-method": "hash"`,
		`"selection-parameter": "42"`,
		`"selection-method": "dp_hash"`,
		`"selection-parameter": "0"`,
	} {
		if !strings.Contains(cfg, token) {
			t.Fatalf("embedded network.json missing %q", token)
		}
	}
}

func TestValidateSelectMethodGroups(t *testing.T) {
	t.Parallel()

	good := strings.Join(
		[]string{
			"OFPST_GROUP_DESC reply (OF1.5) (xid=0x2):",
			" group_id=1836515329,type=select,selection_method=hash,selection_method_param=42,bucket=bucket_id:1,actions=resubmit(,31),bucket=bucket_id:2,actions=resubmit(,32)",
			" group_id=1836515330,type=select,selection_method=dp_hash,bucket=bucket_id:1,actions=resubmit(,41),bucket=bucket_id:2,actions=resubmit(,42)",
		},
		"\n",
	)
	if err := ValidateSelectMethodGroups(good, selectMethodParam42Token, ""); err != nil {
		t.Fatalf("ValidateSelectMethodGroups(good) = %v, want nil", err)
	}

	if err := ValidateSelectMethodGroups(good, selectMethodParam99Token, ""); err == nil {
		t.Fatal("ValidateSelectMethodGroups with mismatched param returned nil, want error")
	}

	reloaded := strings.Join(
		[]string{
			"OFPST_GROUP_DESC reply (OF1.5) (xid=0x2):",
			" group_id=1836515329,type=select,selection_method=hash,selection_method_param=99,bucket=bucket_id:1,actions=resubmit(,31),bucket=bucket_id:2,actions=resubmit(,32)",
			" group_id=1836515330,type=select,selection_method=dp_hash,selection_method_param=7,bucket=bucket_id:1,actions=resubmit(,41),bucket=bucket_id:2,actions=resubmit(,42)",
		},
		"\n",
	)
	if err := ValidateSelectMethodGroups(
		reloaded,
		selectMethodParam99Token,
		selectMethodParam7Token,
	); err != nil {
		t.Fatalf("ValidateSelectMethodGroups(reloaded) = %v, want nil", err)
	}

	if err := ValidateSelectMethodGroups(
		good,
		selectMethodParam42Token,
		selectMethodParam7Token,
	); err == nil {
		t.Fatal("ValidateSelectMethodGroups missing group 2 param returned nil, want error")
	}
}

func TestBuildSelectMethodVariants(t *testing.T) {
	t.Parallel()

	reloaded, err := buildSelectMethodReloadConfig(ovsSelectSelectionMethodNetworkJSON)
	if err != nil {
		t.Fatalf("buildSelectMethodReloadConfig: %v", err)
	}

	if !strings.Contains(string(reloaded), `"selection-parameter": "99"`) ||
		!strings.Contains(string(reloaded), `"selection-parameter": "7"`) {
		t.Fatal("reloaded config missing selection-parameter 99 or 7")
	}

	variants, err := buildInvalidSelectMethodVariants(ovsSelectSelectionMethodNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidSelectMethodVariants: %v", err)
	}

	if len(variants) != 2 {
		t.Fatalf("len(variants) = %d, want 2", len(variants))
	}
}

func TestValidateEqualSelectBalance(t *testing.T) {
	t.Parallel()

	balanced := runner.WeightedLBReport{
		TotalSent:       4500,
		TotalReceived:   4500,
		RepliesReceived: 4500,
		Targets: []runner.WeightedLBTargetReport{
			{Namespace: ispANamespace, Flows: 16, Packets: 2400},
			{Namespace: ispBNamespace, Flows: 14, Packets: 2100},
		},
	}
	if err := validateEqualSelectBalance(balanced, "hash-42"); err != nil {
		t.Fatalf("validateEqualSelectBalance(balanced) = %v, want nil", err)
	}

	skewed := balanced
	skewed.Targets = []runner.WeightedLBTargetReport{
		{Namespace: ispANamespace, Flows: 29, Packets: 4350},
		{Namespace: ispBNamespace, Flows: 1, Packets: 150},
	}
	if err := validateEqualSelectBalance(skewed, "hash-42"); err == nil {
		t.Fatal("validateEqualSelectBalance(skewed) = nil, want error")
	}

	balancedTCP := runner.ColdTCPReport{
		Attempted: 30,
		Succeeded: 30,
		Targets: []runner.ColdTCPTargetReport{
			{Namespace: ispANamespace, Accepted: 16, Completed: 16},
			{Namespace: ispBNamespace, Accepted: 14, Completed: 14},
		},
	}
	if err := validateEqualSelectTCPShare(balancedTCP, "hash-42"); err != nil {
		t.Fatalf("validateEqualSelectTCPShare(balanced) = %v, want nil", err)
	}

	skewedTCP := balancedTCP
	skewedTCP.Targets = []runner.ColdTCPTargetReport{
		{Namespace: ispANamespace, Accepted: 28, Completed: 28},
		{Namespace: ispBNamespace, Accepted: 2, Completed: 2},
	}
	if err := validateEqualSelectTCPShare(skewedTCP, "hash-42"); err == nil {
		t.Fatal("validateEqualSelectTCPShare(skewed) = nil, want error")
	}
}
