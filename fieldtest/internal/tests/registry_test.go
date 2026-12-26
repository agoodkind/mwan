package tests_test

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
	"goodkind.io/mwan/fieldtest/internal/tests"
)

type ovsFlowAction struct {
	ID        int       `json:"id"`
	StripVLAN *struct{} `json:"strip-vlan"`
	GotoTable int       `json:"goto-table"`
	Output    string    `json:"output"`
}

type ovsFlow struct {
	Name       string `json:"name"`
	Table      int    `json:"table"`
	Priority   int    `json:"priority"`
	Connection string `json:"connection"`
	Condition  *struct {
		Family string `json:"family"`
	} `json:"condition"`
	ForEachRoute *struct {
		Family string `json:"family"`
	} `json:"for-each-route"`
	Match struct {
		InPort   string `json:"in-port"`
		VLANID   int    `json:"vlan-id"`
		Protocol string `json:"protocol"`
		IPv6Dst  string `json:"ipv6-dst"`
		CTMark   *int   `json:"ct-mark"`
		CTState  *struct {
			Trk bool `json:"trk"`
			New bool `json:"new"`
			Est bool `json:"est"`
		} `json:"ct-state"`
	} `json:"match"`
	Action []ovsFlowAction `json:"action"`
}

type ovsDocument struct {
	Interfaces struct {
		Dataplane string `json:"goodkind-mwan-steering:dataplane"`
		OVS       struct {
			OpenFlow struct {
				Flow []ovsFlow `json:"flow"`
			} `json:"openflow"`
		} `json:"goodkind-mwan-steering:ovs"`
	} `json:"ietf-interfaces:interfaces"`
}

func TestRegistryContainsAllTests(t *testing.T) {
	t.Parallel()

	wantIDs := []string{
		"bf2-clean-restart",
		"bgp-return-routing",
		"bgp-community-pinning",
		"dscp-vlan-steering",
		"ipv4-1to1-dnat",
		"bridge-ceiling",
		"udp-both-ways",
		"tcp-both-ways",
	}

	all := tests.All()
	if len(all) != len(wantIDs) {
		t.Fatalf("len(All()) = %d, want %d", len(all), len(wantIDs))
	}

	for _, id := range wantIDs {
		tc, ok := tests.Find(id)
		if !ok {
			t.Fatalf("Find(%q) returned false", id)
		}

		if tc.ID != id {
			t.Fatalf("Find(%q).ID = %q", id, tc.ID)
		}
	}
}

func TestEmbeddedConfigsAndSpecsValid(t *testing.T) {
	t.Parallel()

	for _, tc := range tests.All() {
		t.Run(
			tc.ID,
			func(t *testing.T) {
				t.Parallel()

				for _, port := range tc.Ports {
					if err := runner.ValidateHostPort(port); err != nil {
						t.Fatalf("%s invalid host port %q: %v", tc.ID, port.Link, err)
					}
				}

				for _, stream := range tc.Streams {
					if _, err := runner.DSCPToTrafficClass(stream.Packet.DSCP); err != nil {
						t.Fatalf("%s invalid stream %q DSCP: %v", tc.ID, stream.Name, err)
					}
				}

				if tc.SkipGateway {
					if tc.Throughput == nil {
						t.Fatalf("%s with SkipGateway must configure Throughput", tc.ID)
					}

					if tc.Offload != nil {
						t.Fatalf("%s with SkipGateway must leave Offload nil", tc.ID)
					}

					return
				}

				if len(tc.Gateway.ConfigTOML) == 0 {
					t.Fatalf("%s has empty ConfigTOML", tc.ID)
				}

				tomlText := string(tc.Gateway.ConfigTOML)
				if strings.Contains(tomlText, "dynamic_neighbors") &&
					!strings.Contains(tomlText, "learned_route_iface") {
					t.Fatalf(
						"%s ConfigTOML configures dynamic_neighbors without learned_route_iface",
						tc.ID,
					)
				}

				if len(tc.BIRDConfig) == 0 {
					t.Fatalf("%s has empty BIRDConfig", tc.ID)
				}

				var doc ovsDocument
				if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
					t.Fatalf("%s NetworkJSON invalid JSON: %v", tc.ID, err)
				}

				if doc.Interfaces.Dataplane != "ovs" {
					t.Fatalf("%s dataplane = %q, want ovs", tc.ID, doc.Interfaces.Dataplane)
				}

				for _, flow := range doc.Interfaces.OVS.OpenFlow.Flow {
					if flow.Condition != nil && flow.Condition.Family == "" {
						t.Fatalf("%s flow %q omits condition.family", tc.ID, flow.Name)
					}

					if flow.Match.CTState != nil && flow.Match.CTState.New &&
						flow.Match.CTMark != nil && *flow.Match.CTMark == 0 {
						t.Fatalf(
							"%s flow %q restricts ct-state.new with ct-mark 0",
							tc.ID,
							flow.Name,
						)
					}
				}

				if tc.Offload == nil || !tc.Offload.RequireOffloadedFlows {
					t.Fatalf("%s must enable Offload with RequireOffloadedFlows", tc.ID)
				}

				if tc.ID == "ipv4-1to1-dnat" &&
					!slices.Contains(tc.Offload.AllowAlerts, "ovs_route_conflict") {
					t.Fatalf("%s must allow ovs_route_conflict alert", tc.ID)
				}
			},
		)
	}
}

func TestDSCPVLANSteeringUsesDSCPAndVLAN(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("dscp-vlan-steering")
	if !ok {
		t.Fatal("dscp-vlan-steering not registered")
	}

	hasDSCP10 := false

	for _, stream := range tc.Streams {
		if stream.Packet.DSCP == 10 {
			hasDSCP10 = true
		}
	}

	if !hasDSCP10 {
		t.Fatal("dscp-vlan-steering missing stream with DSCP 10")
	}

	hasVLAN100 := false
	wantNeighbors := []runner.HostNeighbor{
		{IP: netip.MustParseAddr("10.100.0.1"), MAC: "00:00:5e:00:53:04"},
		{IP: netip.MustParseAddr("fd00:100::1"), MAC: "00:00:5e:00:53:04"},
	}

	for _, port := range tc.Ports {
		if port.VLANID == 100 && port.ParentLink == "nic0" {
			hasVLAN100 = true
			if !slices.Equal(port.Neighbors, wantNeighbors) {
				t.Fatalf("nic0.100 neighbors = %+v, want %+v", port.Neighbors, wantNeighbors)
			}
		}
	}

	if !hasVLAN100 {
		t.Fatal("dscp-vlan-steering missing VLAN 100 port on nic0")
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal dscp-vlan-steering NetworkJSON: %v", err)
	}

	flows := indexOVSFlows(doc.Interfaces.OVS.OpenFlow.Flow)

	for _, want := range []struct {
		name  string
		table int
	}{
		{name: "isp-a-new", table: 21},
		{name: "isp-b-new", table: 22},
	} {
		flow, ok := flows[want.name]
		if !ok {
			t.Fatalf("dscp-vlan-steering missing flow %q", want.name)
		}

		if flow.Table != want.table {
			t.Fatalf("%s table = %d, want %d", want.name, flow.Table, want.table)
		}

		if flow.Match.CTMark != nil {
			t.Fatalf("%s ct-mark = %d, want unset", want.name, *flow.Match.CTMark)
		}

		if flow.Match.CTState == nil || !flow.Match.CTState.Trk ||
			!flow.Match.CTState.New || flow.Match.CTState.Est {
			t.Fatalf(
				"%s ct-state = %+v, want trk=true new=true est=false",
				want.name,
				flow.Match.CTState,
			)
		}
	}

	for _, want := range []struct {
		name   string
		table  int
		ctMark int
	}{
		{name: "isp-a-known", table: 21, ctMark: 1},
		{name: "isp-b-known", table: 22, ctMark: 2},
	} {
		flow, ok := flows[want.name]
		if !ok {
			t.Fatalf("dscp-vlan-steering missing flow %q", want.name)
		}

		if flow.Table != want.table {
			t.Fatalf("%s table = %d, want %d", want.name, flow.Table, want.table)
		}

		if flow.Match.CTMark == nil || *flow.Match.CTMark != want.ctMark {
			t.Fatalf("%s ct-mark = %v, want %d", want.name, flow.Match.CTMark, want.ctMark)
		}

		if flow.Match.CTState == nil || !flow.Match.CTState.Trk ||
			!flow.Match.CTState.Est || flow.Match.CTState.New {
			t.Fatalf(
				"%s ct-state = %+v, want trk=true new=false est=true",
				want.name,
				flow.Match.CTState,
			)
		}
	}
}

func TestBGPCommunityPinningSplitsIPv6ReturnNPT(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("bgp-community-pinning")
	if !ok {
		t.Fatal("bgp-community-pinning not registered")
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal bgp-community-pinning NetworkJSON: %v", err)
	}

	flows := indexOVSFlows(doc.Interfaces.OVS.OpenFlow.Flow)

	for _, oldName := range []string{"isp-a-return-v6", "isp-b-return-v6"} {
		if _, exists := flows[oldName]; exists {
			t.Fatalf("bgp-community-pinning must not contain legacy flow %q", oldName)
		}
	}

	for _, want := range []struct {
		name       string
		connection string
		vlanID     int
		ipv6Dst    string
	}{
		{
			name:       "isp-a-return-v6-npt",
			connection: "isp-a",
			vlanID:     101,
			ipv6Dst:    "2001:db8:10::/48",
		},
		{
			name:       "isp-b-return-v6-npt",
			connection: "isp-b",
			vlanID:     102,
			ipv6Dst:    "2001:db8:11::/48",
		},
	} {
		flow, exists := flows[want.name]
		if !exists {
			t.Fatalf("bgp-community-pinning missing flow %q", want.name)
		}

		if flow.Table != 0 || flow.Priority != 200 || flow.Connection != want.connection {
			t.Fatalf(
				"%s metadata = %+v, want table=0 priority=200 connection=%q",
				want.name,
				flow,
				want.connection,
			)
		}

		if flow.Match.InPort != "p0" || flow.Match.VLANID != want.vlanID ||
			flow.Match.Protocol != "ipv6" || flow.Match.IPv6Dst != want.ipv6Dst {
			t.Fatalf(
				"%s match = %+v, want p0 vlan=%d ipv6 dst=%q",
				want.name,
				flow.Match,
				want.vlanID,
				want.ipv6Dst,
			)
		}

		if len(flow.Action) != 2 || flow.Action[0].StripVLAN == nil ||
			flow.Action[1].GotoTable != 24 {
			t.Fatalf("%s actions = %+v, want strip-vlan then goto-table 24", want.name, flow.Action)
		}
	}

	ret, exists := flows["return-v6"]
	if !exists {
		t.Fatal("bgp-community-pinning missing flow return-v6")
	}

	if ret.Table != 24 || ret.Priority != 100 ||
		ret.ForEachRoute == nil || ret.ForEachRoute.Family != "ipv6" {
		t.Fatalf("return-v6 = %+v, want table=24 priority=100 for-each-route ipv6", ret)
	}

	if ret.Match.Protocol != "ipv6" || ret.Match.IPv6Dst != "${route-prefix}" {
		t.Fatalf("return-v6 match = %+v, want ipv6 dst ${route-prefix}", ret.Match)
	}

	if len(ret.Action) != 4 || ret.Action[3].Output != "p1" {
		t.Fatalf("return-v6 actions = %+v, want 4 actions ending with output p1", ret.Action)
	}
}

func indexOVSFlows(flows []ovsFlow) map[string]ovsFlow {
	indexed := make(map[string]ovsFlow, len(flows))
	for _, flow := range flows {
		indexed[flow.Name] = flow
	}

	return indexed
}
