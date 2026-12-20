package ovs

// Lease resolution prepares OpenFlow rules from WAN assignments. With current
// assignments it can substitute a delegated IPv6 prefix in a match and an IPv4
// address inside a clone action. Without the assignments it omits the affected
// flows and buckets while retaining fixed entries.

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func TestOpenFlowOmitsEntriesWithMissingLeases(t *testing.T) {
	fixed := []ovsconfig.Action{{ID: 1, Name: "output", Argument: "wan0"}}
	wantFixed := slices.Clone(fixed)
	leased := []ovsconfig.Action{{ID: 1, Name: "set_field", Argument: "${dhcpv4:uplink-a}->ip_src"}}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{Name: "fixed", Actions: fixed},
			{Name: "leased-action", Actions: leased},
			{
				Name:    "delegated-match",
				Match:   []ovsconfig.Match{{Field: "ipv6_dst", Value: "${dhcpv6-pd:uplink-a}"}},
				Actions: fixed,
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:      1,
				Type:    ovsconfig.GroupIndirect,
				Buckets: []ovsconfig.Bucket{{ID: 7, Actions: fixed}},
			},
			{
				ID:   2,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{ID: 7, Actions: leased},
					{ID: 8, Actions: fixed},
				},
			},
			{
				ID:      3,
				Type:    ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{{ID: 7, Actions: leased}},
			},
		},
	}
	values := leaseValues{now: time.Unix(1_700_000_000, 0)}
	got, err := values.openFlow(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}

	if len(got.Flows) != 1 || got.Flows[0].Name != "fixed" ||
		!slices.Equal(got.Flows[0].Actions, wantFixed) {
		t.Errorf("flows = %+v, want only the fixed flow with actions %+v", got.Flows, wantFixed)
	}

	if len(got.Groups) != 3 {
		t.Fatalf("groups = %+v, want one indirect and two select groups", got.Groups)
	}

	if indirect := got.Groups[0]; indirect.ID != 1 || len(indirect.Buckets) != 1 ||
		!slices.Equal(indirect.Buckets[0].Actions, wantFixed) {
		t.Errorf("indirect group = %+v, want group 1 retaining its fixed bucket", indirect)
	}

	selected := got.Groups[1]
	if selected.ID != 2 || len(selected.Buckets) != 1 || selected.Buckets[0].ID != 8 ||
		!slices.Equal(selected.Buckets[0].Actions, wantFixed) {
		t.Errorf(
			"select group = %+v, want group 2 with only bucket 8 and actions %+v",
			selected,
			wantFixed,
		)
	}

	if selected := got.Groups[2]; selected.ID != 3 || len(selected.Buckets) != 0 {
		t.Errorf("select group = %+v, want group 3 without buckets", selected)
	}
}

func TestOpenFlowRejectsIndirectBucketLeasePlaceholders(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	withLeases := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			"uplink-a": {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
		},
	}
	withoutLeases := leaseValues{now: now}

	config := ovsconfig.OpenFlowConfig{
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupIndirect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 7,
						Actions: []ovsconfig.Action{
							{ID: 1, Name: "set_field", Argument: "${dhcpv4:uplink-a}->ip_src"},
						},
					},
				},
			},
		},
	}

	for _, test := range []struct {
		name   string
		values leaseValues
	}{
		{"missing lease", withoutLeases},
		{"present lease", withLeases},
	} {
		t.Run(
			test.name,
			func(t *testing.T) {
				_, err := test.values.openFlow(t.Context(), config)
				if !errors.Is(err, errIndirectLeaseBucket) {
					t.Fatalf("openFlow error = %v, want errIndirectLeaseBucket", err)
				}
			},
		)
	}
}

func TestOpenFlowExpandsColonAndSlashLeaseOperands(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	values := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			"uplink-a": {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
		},
	}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name: "nat-port-range-and-mask",
				Actions: []ovsconfig.Action{
					{
						ID:       1,
						Name:     "ct",
						Argument: "commit,nat(src=${dhcpv4:uplink-a}:1024-65535)",
					},
					{
						ID:       2,
						Name:     "set_field",
						Argument: "${dhcpv4:uplink-a}/32->ip_src",
					},
				},
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 7,
						Actions: []ovsconfig.Action{
							{
								ID:       1,
								Name:     "ct",
								Argument: "commit,nat(src=${dhcpv4:uplink-a}:2000-2999)",
							},
						},
					},
				},
			},
		},
	}

	got, err := values.openFlow(t.Context(), config)
	if err != nil {
		t.Fatalf("openFlow rejected colon or slash operand: %v", err)
	}

	wantFlowActions := []ovsconfig.Action{
		{ID: 1, Name: "ct", Argument: "commit,nat(src=192.0.2.23:1024-65535)"},
		{ID: 2, Name: "set_field", Argument: "192.0.2.23/32->ip_src"},
	}
	if len(got.Flows) != 1 || !slices.Equal(got.Flows[0].Actions, wantFlowActions) {
		t.Fatalf("flow actions = %+v, want %+v", got.Flows, wantFlowActions)
	}

	wantBucketActions := []ovsconfig.Action{
		{ID: 1, Name: "ct", Argument: "commit,nat(src=192.0.2.23:2000-2999)"},
	}
	if len(got.Groups) != 1 || len(got.Groups[0].Buckets) != 1 ||
		!slices.Equal(got.Groups[0].Buckets[0].Actions, wantBucketActions) {
		t.Fatalf("group buckets = %+v, want %+v", got.Groups, wantBucketActions)
	}
}

func TestOpenFlowBindsCurrentLeases(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	const connectionID = "uplink-a"
	values := leaseValues{
		now: now,
		connections: map[string]wanstate.ConnectionState{
			connectionID: {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
				IPv6: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv6IAPD,
							Value:      netip.MustParsePrefix("2001:db8:1::/48"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
		},
	}
	config := ovsconfig.OpenFlowConfig{
		Flows: []ovsconfig.Flow{
			{
				Name:    "delegated-match",
				Match:   []ovsconfig.Match{{Field: "ipv6_dst", Value: "${dhcpv6-pd:uplink-a}"}},
				Actions: []ovsconfig.Action{{ID: 1, Name: "output", Argument: "wan0"}},
			},
		},
		Groups: []ovsconfig.Group{
			{
				ID:   1,
				Type: ovsconfig.GroupSelect,
				Buckets: []ovsconfig.Bucket{
					{
						ID: 7,
						Actions: []ovsconfig.Action{
							{
								ID:       1,
								Name:     "clone",
								Argument: "set_field:${dhcpv4:uplink-a}->ip_src,output:wan0",
							},
						},
					},
				},
			},
		},
	}
	got, err := values.openFlow(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}

	wantMatch := []ovsconfig.Match{{Field: "ipv6_dst", Value: "2001:db8:1::/48"}}
	if len(got.Flows) != 1 || !slices.Equal(got.Flows[0].Match, wantMatch) {
		t.Errorf("flows = %+v, want a flow with match %+v", got.Flows, wantMatch)
	}

	wantActions := []ovsconfig.Action{
		{
			ID:       1,
			Name:     "clone",
			Argument: "set_field:192.0.2.23->ip_src,output:wan0",
		},
	}
	if len(got.Groups) != 1 || len(got.Groups[0].Buckets) != 1 ||
		!slices.Equal(got.Groups[0].Buckets[0].Actions, wantActions) {
		t.Errorf(
			"groups = %+v, want a group with one bucket and actions %+v",
			got.Groups,
			wantActions,
		)
	}
}

func TestResolveLeaseSnapshot(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	validUntil := now.Add(time.Hour)
	snapshot := resolveLeaseSnapshot(
		map[string]wanstate.ConnectionState{
			"empty": {},
			"active": {
				IPv4: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:       interfaceintent.AssignmentDHCPv4,
							Value:      netip.MustParsePrefix("192.0.2.23/24"),
							Valid:      true,
							ValidUntil: &validUntil,
						},
					},
				},
			},
			"ambiguous": {
				IPv6: wanstate.FamilyState{
					Assignments: []interfaceintent.Assignment{
						{
							Kind:  interfaceintent.AssignmentDHCPv6IAPD,
							Value: netip.MustParsePrefix("2001:db8:1::/48"),
							Valid: true,
						},
						{
							Kind:  interfaceintent.AssignmentDHCPv6IAPD,
							Value: netip.MustParsePrefix("2001:db8:2::/48"),
							Valid: true,
						},
					},
				},
			},
		},
		now,
	)

	if _, exists := snapshot["empty"]; exists {
		t.Fatalf("snapshot retained empty lease entry: %+v", snapshot["empty"])
	}

	active := snapshot["active"]
	if active.ipv4.status != leaseResolutionValid ||
		active.ipv4.prefix != netip.MustParsePrefix("192.0.2.23/32") ||
		active.ipv6PD.status != leaseResolutionMissing {
		t.Fatalf("active lease entry = %+v", active)
	}

	ambiguous := snapshot["ambiguous"]
	if ambiguous.ipv6PD.status != leaseResolutionAmbiguous ||
		ambiguous.ipv4.status != leaseResolutionMissing {
		t.Fatalf("ambiguous lease entry = %+v", ambiguous)
	}
}
