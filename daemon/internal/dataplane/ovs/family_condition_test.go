package ovs

// Per-family condition tests verify that OpenFlow rules and group buckets
// evaluate IPv4, IPv6, and combined health verdicts independently, that BFD
// failure gates both families, and that startup deferral checks the
// condition's configured family verdict.
//
// Example:
//
//	isp-a V4Verdict=unhealthy, V6Verdict=healthy -> IPv4 switches to isp-b, IPv6 stays on isp-a

import (
	"slices"
	"testing"

	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/core/wanstate"
	"goodkind.io/mwan/daemon/internal/backends/ovsdb"
)

func TestPerFamilyConditionsSwitchOnlyFailedFamily(t *testing.T) {
	t.Parallel()

	ports := map[string]uint32{"lan": 1, "wan-a": 2, "wan-b": 3}
	cfg := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:     "v4-primary",
				Priority: 200,
				Match:    &ovsconfig.Match{InPort: "lan", Protocol: ovsconfig.ProtocolIP},
				Condition: &ovsconfig.Condition{
					Family:            ovsconfig.ConditionFamilyIPv4,
					HealthyConnection: "isp-a",
				},
				Actions: []ovsconfig.Action{{ID: 1, Output: "wan-a"}},
			},
			{
				Name:     "v4-backup",
				Priority: 200,
				Match:    &ovsconfig.Match{InPort: "lan", Protocol: ovsconfig.ProtocolIP},
				Condition: &ovsconfig.Condition{
					Family:              ovsconfig.ConditionFamilyIPv4,
					UnhealthyConnection: "isp-a",
				},
				Actions: []ovsconfig.Action{{ID: 1, Output: "wan-b"}},
			},
			{
				Name:     "v6-primary",
				Priority: 100,
				Match:    &ovsconfig.Match{InPort: "lan", Protocol: ovsconfig.ProtocolIPv6},
				Condition: &ovsconfig.Condition{
					Family:            ovsconfig.ConditionFamilyIPv6,
					HealthyConnection: "isp-a",
				},
				Actions: []ovsconfig.Action{{ID: 1, Output: "wan-a"}},
			},
			{
				Name:     "v6-backup",
				Priority: 100,
				Match:    &ovsconfig.Match{InPort: "lan", Protocol: ovsconfig.ProtocolIPv6},
				Condition: &ovsconfig.Condition{
					Family:              ovsconfig.ConditionFamilyIPv6,
					UnhealthyConnection: "isp-a",
				},
				Actions: []ovsconfig.Action{{ID: 1, Output: "wan-b"}},
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 1,
						Condition: &ovsconfig.Condition{
							Family:            ovsconfig.ConditionFamilyIPv4,
							HealthyConnection: "isp-a",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan-a"}},
					},
					{
						ID: 2,
						Condition: &ovsconfig.Condition{
							Family:              ovsconfig.ConditionFamilyIPv4,
							UnhealthyConnection: "isp-a",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan-b"}},
					},
					{
						ID: 3,
						Condition: &ovsconfig.Condition{
							Family:            ovsconfig.ConditionFamilyIPv6,
							HealthyConnection: "isp-a",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan-a"}},
					},
					{
						ID: 4,
						Condition: &ovsconfig.Condition{
							Family:              ovsconfig.ConditionFamilyIPv6,
							UnhealthyConnection: "isp-a",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan-b"}},
					},
					{
						ID: 5,
						Condition: &ovsconfig.Condition{
							Family:            ovsconfig.ConditionFamilyAny,
							HealthyConnection: "isp-a",
						},
						Actions: []ovsconfig.Action{{ID: 1, Output: "wan-a"}},
					},
				},
			},
		},
	}

	v4PrimaryCookie := cfg.Flows[0].Cookie()
	v4BackupCookie := cfg.Flows[1].Cookie()
	v6PrimaryCookie := cfg.Flows[2].Cookie()
	v6BackupCookie := cfg.Flows[3].Cookie()

	cases := []struct {
		name        string
		member      wanstate.MemberHealth
		wantCookies []uint64
		wantBuckets []uint32
	}{
		{
			name: "ipv4 down and ipv6 up switches only ipv4",
			member: wanstate.MemberHealth{
				Verdict:   wanstate.HealthHealthy,
				V4:        wanstate.ProbeFail,
				V4Verdict: wanstate.HealthUnhealthy,
				V6:        wanstate.ProbePass,
				V6Verdict: wanstate.HealthHealthy,
			},
			wantCookies: []uint64{v4BackupCookie, v6PrimaryCookie},
			wantBuckets: []uint32{2, 3, 5},
		},
		{
			name: "ipv6 down and ipv4 up switches only ipv6",
			member: wanstate.MemberHealth{
				Verdict:   wanstate.HealthHealthy,
				V4:        wanstate.ProbePass,
				V4Verdict: wanstate.HealthHealthy,
				V6:        wanstate.ProbeFail,
				V6Verdict: wanstate.HealthUnhealthy,
			},
			wantCookies: []uint64{v4PrimaryCookie, v6BackupCookie},
			wantBuckets: []uint32{1, 4, 5},
		},
		{
			name: "both families down switches ipv4, ipv6, and any",
			member: wanstate.MemberHealth{
				Verdict:   wanstate.HealthUnhealthy,
				V4:        wanstate.ProbeFail,
				V4Verdict: wanstate.HealthUnhealthy,
				V6:        wanstate.ProbeFail,
				V6Verdict: wanstate.HealthUnhealthy,
			},
			wantCookies: []uint64{v4BackupCookie, v6BackupCookie},
			wantBuckets: []uint32{2, 4},
		},
	}

	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				t.Parallel()

				flows, groups, _, err := compileOpenFlow(
					t.Context(),
					&cfg,
					ports,
					map[string]wanstate.MemberHealth{"isp-a": testCase.member},
					&installedEntries{},
				)
				if err != nil {
					t.Fatalf("compileOpenFlow: %v", err)
				}

				gotCookies := make([]uint64, 0, len(flows))
				for _, flow := range flows {
					gotCookies = append(gotCookies, flow.Cookie)
				}

				gotBuckets := make([]uint32, 0, len(groups[0].Buckets))
				for _, bucket := range groups[0].Buckets {
					gotBuckets = append(gotBuckets, bucket.BucketId)
				}

				if !slices.Equal(gotCookies, testCase.wantCookies) {
					t.Fatalf("flow cookies = %v, want %v", gotCookies, testCase.wantCookies)
				}

				if !slices.Equal(gotBuckets, testCase.wantBuckets) {
					t.Fatalf("bucket IDs = %v, want %v", gotBuckets, testCase.wantBuckets)
				}
			},
		)
	}
}

func TestBFDDownGatesIPv4AndIPv6Conditions(t *testing.T) {
	t.Parallel()

	health := map[string]wanstate.MemberHealth{
		"isp-a": {
			Verdict:   wanstate.HealthHealthy,
			V4:        wanstate.ProbePass,
			V4Verdict: wanstate.HealthHealthy,
			V6:        wanstate.ProbePass,
			V6Verdict: wanstate.HealthHealthy,
		},
	}
	ports := []ovsconfig.Port{
		{
			Name: "wan-a",
			Type: "system",
			BFD:  &ovsconfig.BFD{Connection: "isp-a"},
		},
	}
	interfaces := []*interfaceRow{
		{
			Name: "wan-a",
			BFDStatus: map[string]string{
				ovsdb.BFDStatusStateKey:      "down",
				ovsdb.BFDStatusForwardingKey: "false",
			},
		},
	}

	applyBFD(health, ports, map[string]uint32{"wan-a": 2}, interfaces)

	member := health["isp-a"]
	if member.Verdict != wanstate.HealthUnhealthy ||
		member.V4Verdict != wanstate.HealthUnhealthy ||
		member.V6Verdict != wanstate.HealthUnhealthy {
		t.Fatalf("applyBFD health = %+v, want all verdicts unhealthy", member)
	}

	v4Cond := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyIPv4,
		HealthyConnection: "isp-a",
	}
	v6Cond := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyIPv6,
		HealthyConnection: "isp-a",
	}
	if entryActive(v4Cond, health, true) || entryActive(v6Cond, health, true) {
		t.Fatal("BFD down left ipv4 or ipv6 healthy-connection rule active")
	}

	if !isUnhealthyGated(v4Cond, health) || !isUnhealthyGated(v6Cond, health) {
		t.Fatal("BFD down did not gate ipv4 and ipv6 conditions in startup deferral")
	}
}

func TestMutuallyExclusiveConditionsRequireMatchingFamily(t *testing.T) {
	t.Parallel()

	v4Healthy := &ovsconfig.Condition{
		Family:            ovsconfig.ConditionFamilyIPv4,
		HealthyConnection: "isp-a",
	}
	v4Unhealthy := &ovsconfig.Condition{
		Family:              ovsconfig.ConditionFamilyIPv4,
		UnhealthyConnection: "isp-a",
	}
	v6Unhealthy := &ovsconfig.Condition{
		Family:              ovsconfig.ConditionFamilyIPv6,
		UnhealthyConnection: "isp-a",
	}

	if !mutuallyExclusiveConditions(v4Healthy, v4Unhealthy) {
		t.Fatal("same-family healthy and unhealthy conditions should be mutually exclusive")
	}

	if mutuallyExclusiveConditions(v4Healthy, v6Unhealthy) {
		t.Fatal("different-family conditions must not be treated as mutually exclusive")
	}
}
