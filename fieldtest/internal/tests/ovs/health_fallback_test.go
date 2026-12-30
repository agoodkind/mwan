package ovs

import (
	"slices"
	"strings"
	"testing"
)

func TestConditionUnhealthyConnectionSpec(t *testing.T) {
	t.Parallel()

	tc := ConditionUnhealthyConnection()
	if tc.ID != ovsConditionUnhealthyConnectionID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsConditionUnhealthyConnectionID)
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
		`"healthy-connection": "isp-a"`,
		`"unhealthy-connection": "isp-a"`,
		`"name": "fallback-v4-new"`,
		`"name": "fallback-v6"`,
		`"name": "fallback-v4-isp-b-new"`,
		`"name": "fallback-v6-isp-b"`,
	} {
		if !strings.Contains(cfg, token) {
			t.Fatalf("embedded network.json missing %q", token)
		}
	}

	if strings.Contains(cfg, `"group":`) {
		t.Fatal("embedded network.json unexpectedly defines OpenFlow groups")
	}
}

func TestValidateUnhealthyConditionFlows(t *testing.T) {
	t.Parallel()

	healthyDump := strings.Join(
		[]string{
			" cookie=0x1, table=0, priority=200,ipv6,in_port=2 actions=resubmit(,41)",
			" cookie=0x2, table=20, priority=100,ct_state=+new+trk,ip actions=resubmit(,31)",
			" cookie=0x3, table=31, priority=100,ip actions=ct(commit,zone=4,nat(src=203.0.113.10:1024-65535))",
			" cookie=0x4, table=41, priority=100,ipv6 actions=resubmit(,200)",
		},
		"\n",
	)
	if err := ValidateUnhealthyConditionFlows(healthyDump, false); err != nil {
		t.Fatalf("ValidateUnhealthyConditionFlows(healthy, false) = %v, want nil", err)
	}

	if err := ValidateUnhealthyConditionFlows(healthyDump, true); err == nil {
		t.Fatal("ValidateUnhealthyConditionFlows(healthy, true) = nil, want error")
	}

	unhealthyDump := strings.Join(
		[]string{
			" cookie=0x5, table=0, priority=200,ipv6,in_port=2 actions=resubmit(,42)",
			" cookie=0x6, table=20, priority=100,ct_state=+new+trk,ip actions=resubmit(,32)",
			" cookie=0x7, table=32, priority=100,ip actions=ct(commit,zone=4,nat(src=198.51.101.10:1024-65535))",
			" cookie=0x8, table=42, priority=100,ipv6 actions=resubmit(,201)",
		},
		"\n",
	)
	if err := ValidateUnhealthyConditionFlows(unhealthyDump, true); err != nil {
		t.Fatalf("ValidateUnhealthyConditionFlows(unhealthy, true) = %v, want nil", err)
	}

	if err := ValidateUnhealthyConditionFlows(unhealthyDump, false); err == nil {
		t.Fatal("ValidateUnhealthyConditionFlows(unhealthy, false) = nil, want error")
	}

	variants, err := buildInvalidUnhealthyCondVariants(ovsConditionUnhealthyConnectionNetworkJSON)
	if err != nil {
		t.Fatalf("buildInvalidUnhealthyCondVariants: %v", err)
	}

	if len(variants) != 3 {
		t.Fatalf("len(variants) = %d, want 3", len(variants))
	}
}
