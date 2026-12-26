//go:build cgo

package ovs_test

// Pre-install OpenFlow validation tests exercise ovs.ValidateConfig with
// deterministic placeholder sampling, libopenvswitch wire compilation, and
// duplicate table/priority/match detection.
//
// Example:
//
//	Input:  ovsconfig.Config with ${dhcpv4:isp}, ${dhcpv6-pd:isp}, and ${link-mtu:wan0}
//	Output: ValidateConfig returns nil without mutating the input config

import (
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/controller/modules/ovs"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func validationConfig(flows []ovsconfig.Flow) ovsconfig.Config {
	return ovsconfig.Config{
		Bridge:       "br-validate",
		DatapathType: "netdev",
		Ports: []ovsconfig.Port{
			{Name: "lan0", Type: "system"},
			{Name: "wan0", Type: "system"},
		},
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Socket:              "/run/openvswitch/br-validate.mgmt",
			UpdateTimeoutMillis: 1000,
			ReconnectMaxMillis:  1000,
			Flows:               flows,
		},
	}
}

func TestValidateConfigAcceptsPlaceholdersAndMutuallyExclusiveConditions(t *testing.T) {
	t.Parallel()

	cfg := validationConfig([]ovsconfig.Flow{
		{
			Name:     "uplink-a-v4",
			Table:    0,
			Priority: 200,
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  "${dhcpv4:uplink-a}",
			},
			Actions: []ovsconfig.Action{
				{ID: 1, SetEthSrc: "${local-mac:uplink-a}"},
				{ID: 2, SetEthDst: "${ipv4-next-hop-mac:uplink-a}"},
				{
					ID: 3,
					CheckPktLarger: &ovsconfig.CheckPktLarger{
						Bytes:    ovsconfig.FrameSize{LinkMTU: "${link-mtu:wan0}"},
						Register: 0,
						Bit:      0,
					},
				},
				{ID: 4, Output: "lan0"},
			},
		},
		{
			Name:     "uplink-b-v4",
			Table:    0,
			Priority: 200,
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  "${dhcpv4:uplink-b}",
			},
			Actions: []ovsconfig.Action{{ID: 1, Output: "lan0"}},
		},
		{
			Name:     "uplink-a-v6",
			Table:    0,
			Priority: 200,
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				Protocol: ovsconfig.ProtocolIPv6,
				IPv6Dst:  "${dhcpv6-pd:uplink-a}",
			},
			Actions: []ovsconfig.Action{
				{ID: 1, SetEthDst: "${ipv6-next-hop-mac:uplink-a}"},
				{ID: 2, Output: "lan0"},
			},
		},
		{
			Name:     "primary-when-healthy",
			Table:    1,
			Priority: 100,
			Condition: &ovsconfig.Condition{
				Family:            ovsconfig.ConditionFamilyIPv4,
				HealthyConnection: "uplink-a",
			},
			Match:   &ovsconfig.Match{InPort: "lan0", Protocol: ovsconfig.ProtocolIP},
			Actions: []ovsconfig.Action{{ID: 1, Output: "wan0"}},
		},
		{
			Name:     "fallback-when-unhealthy",
			Table:    1,
			Priority: 100,
			Condition: &ovsconfig.Condition{
				Family:              ovsconfig.ConditionFamilyIPv4,
				UnhealthyConnection: "uplink-a",
			},
			Match:   &ovsconfig.Match{InPort: "lan0", Protocol: ovsconfig.ProtocolIP},
			Actions: []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
		},
	})

	if err := ovs.ValidateConfig(t.Context(), cfg); err != nil {
		t.Fatalf("ValidateConfig rejected valid config: %v", err)
	}

	if cfg.OpenFlow.Flows[0].Match.IPv4Dst != "${dhcpv4:uplink-a}" {
		t.Fatalf("ValidateConfig mutated flow match: %q", cfg.OpenFlow.Flows[0].Match.IPv4Dst)
	}

	if cfg.OpenFlow.Flows[0].Actions[2].CheckPktLarger.Bytes.LinkMTU != "${link-mtu:wan0}" {
		t.Fatal("ValidateConfig mutated link-mtu placeholder")
	}
}

func TestValidateConfigRejectsInvalidRulesAndDuplicates(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		flows []ovsconfig.Flow
		want  string
	}{
		{
			name: "unknown in-port",
			flows: []ovsconfig.Flow{
				{
					Name:     "bad-in-port",
					Priority: 100,
					Match:    &ovsconfig.Match{InPort: "ghost0"},
					Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
				},
			},
			want: "compile OpenFlow rule",
		},
		{
			name: "unknown output port",
			flows: []ovsconfig.Flow{
				{
					Name:     "bad-output",
					Priority: 100,
					Match:    &ovsconfig.Match{InPort: "lan0"},
					Actions:  []ovsconfig.Action{{ID: 1, Output: "ghost0"}},
				},
			},
			want: "compile OpenFlow rule",
		},
		{
			name: "backward goto-table",
			flows: []ovsconfig.Flow{
				{
					Name:     "backward-goto",
					Table:    5,
					Priority: 100,
					Match:    &ovsconfig.Match{InPort: "lan0"},
					Actions:  []ovsconfig.Action{{ID: 1, GotoTable: new(uint8(3))}},
				},
			},
			want: "compile OpenFlow rule",
		},
		{
			name: "missing protocol prerequisite on set-field",
			flows: []ovsconfig.Flow{
				{
					Name:     "missing-prereq",
					Priority: 100,
					Match:    &ovsconfig.Match{InPort: "lan0"},
					Actions: []ovsconfig.Action{
						{ID: 1, SetField: &ovsconfig.SetField{IPv4Src: "192.0.2.1"}},
					},
				},
			},
			want: "compile OpenFlow rule",
		},
		{
			name: "duplicate literal match",
			flows: []ovsconfig.Flow{
				{
					Name:     "rule-a",
					Table:    0,
					Priority: 100,
					Match:    &ovsconfig.Match{InPort: "lan0", Protocol: ovsconfig.ProtocolIP},
					Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
				},
				{
					Name:     "rule-b",
					Table:    0,
					Priority: 100,
					Match:    &ovsconfig.Match{InPort: "lan0", Protocol: ovsconfig.ProtocolIP},
					Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
				},
			},
			want: "identical tables, priorities, and matches",
		},
		{
			name: "duplicate placeholder match on same connection",
			flows: []ovsconfig.Flow{
				{
					Name:     "lease-a",
					Table:    0,
					Priority: 100,
					Match: &ovsconfig.Match{
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  "${dhcpv4:uplink-a}",
					},
					Actions: []ovsconfig.Action{{ID: 1, Output: "lan0"}},
				},
				{
					Name:     "lease-b",
					Table:    0,
					Priority: 100,
					Match: &ovsconfig.Match{
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  "${dhcpv4:uplink-a}",
					},
					Actions: []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
				},
			},
			want: "identical tables, priorities, and matches",
		},
		{
			name: "malformed placeholder syntax",
			flows: []ovsconfig.Flow{
				{
					Name:     "bad-placeholder",
					Priority: 100,
					Match: &ovsconfig.Match{
						Protocol: ovsconfig.ProtocolIP,
						IPv4Dst:  "${broken}",
					},
					Actions: []ovsconfig.Action{{ID: 1, Output: "lan0"}},
				},
			},
			want: "bind sample OpenFlow placeholders",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				err := ovs.ValidateConfig(t.Context(), validationConfig(tc.flows))
				if err == nil {
					t.Fatalf("ValidateConfig(%s) succeeded, want error %q", tc.name, tc.want)
				}

				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf(
						"ValidateConfig(%s) error = %v, want substring %q",
						tc.name,
						err,
						tc.want,
					)
				}
			},
		)
	}
}

func TestValidateConfigForEachRouteTemplates(t *testing.T) {
	t.Parallel()

	cfg := validationConfig([]ovsconfig.Flow{
		{
			Name:     "v4-community-a",
			Table:    0,
			Priority: 200,
			ForEachRoute: &ovsconfig.ForEachRoute{
				Family:    ovsconfig.RouteFamilyIPv4,
				Community: "65000:101",
			},
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  ovsconfig.PlaceholderRoutePrefix,
			},
			Actions: []ovsconfig.Action{
				{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
				{ID: 2, Output: "lan0"},
			},
		},
		{
			Name:     "v4-community-b",
			Table:    0,
			Priority: 200,
			ForEachRoute: &ovsconfig.ForEachRoute{
				Family:    ovsconfig.RouteFamilyIPv4,
				Community: "65000:102",
			},
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  ovsconfig.PlaceholderRoutePrefix,
			},
			Actions: []ovsconfig.Action{
				{
					ID: 1,
					CT: &ovsconfig.CTAction{
						Commit: true,
						Zone:   new(uint16(10)),
						NAT: &ovsconfig.CTNAT{
							Direction: "dst",
							Address:   ovsconfig.PlaceholderRouteAddr,
						},
					},
				},
				{ID: 2, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
				{ID: 3, Output: "lan0"},
			},
		},
		{
			Name:     "v6-large-community",
			Table:    0,
			Priority: 200,
			ForEachRoute: &ovsconfig.ForEachRoute{
				Family:         ovsconfig.RouteFamilyIPv6,
				LargeCommunity: "4200000001:100:200",
			},
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				Protocol: ovsconfig.ProtocolIPv6,
				IPv6Dst:  ovsconfig.PlaceholderRoutePrefix,
			},
			Actions: []ovsconfig.Action{
				{ID: 1, SetEthDst: ovsconfig.PlaceholderRouteNextHopMAC},
				{ID: 2, Output: "lan0"},
			},
		},
	})

	if err := ovs.ValidateConfig(t.Context(), cfg); err != nil {
		t.Fatalf("ValidateConfig rejected valid for-each-route config: %v", err)
	}

	if cfg.OpenFlow.Flows[0].Match.IPv4Dst != ovsconfig.PlaceholderRoutePrefix {
		t.Fatalf(
			"ValidateConfig mutated route-prefix placeholder: %q",
			cfg.OpenFlow.Flows[0].Match.IPv4Dst,
		)
	}

	invalid := validationConfig([]ovsconfig.Flow{
		{
			Name:     "plain-with-route-placeholder",
			Table:    0,
			Priority: 200,
			Match: &ovsconfig.Match{
				InPort:   "wan0",
				Protocol: ovsconfig.ProtocolIP,
				IPv4Dst:  ovsconfig.PlaceholderRoutePrefix,
			},
			Actions: []ovsconfig.Action{{ID: 1, Output: "lan0"}},
		},
	})

	if err := ovs.ValidateConfig(t.Context(), invalid); err == nil {
		t.Fatal("ValidateConfig accepted route placeholder without for-each-route")
	}
}
