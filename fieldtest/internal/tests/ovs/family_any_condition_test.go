package ovs

import (
	"slices"
	"strings"
	"testing"
)

func TestConditionFamilyAnySpec(t *testing.T) {
	t.Parallel()

	tc := ConditionFamilyAny()
	if tc.ID != ovsConditionFamilyAnyID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsConditionFamilyAnyID)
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
		`"family": "any"`,
		`"healthy-connection": "isp-a"`,
		`"unhealthy-connection": "isp-a"`,
	} {
		if !strings.Contains(cfg, token) {
			t.Fatalf("embedded network.json missing %q", token)
		}
	}

	if strings.Contains(cfg, `"family": "ipv4"`) || strings.Contains(cfg, `"family": "ipv6"`) {
		t.Fatal("embedded network.json unexpectedly uses single-family health conditions")
	}

	variants, err := buildInvalidFamilyAnyVariants(ovsConditionFamilyAnyNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidFamilyAnyVariants: %v", err)
	}

	if len(variants) != 2 {
		t.Fatalf("len(variants) = %d, want 2", len(variants))
	}
}
