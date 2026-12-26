package tests_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
	"goodkind.io/mwan/fieldtest/internal/tests"
)

type ovsDocument struct {
	Interfaces struct {
		Dataplane string `json:"goodkind-mwan-steering:dataplane"`
		OVS       struct {
			OpenFlow struct {
				Flow []struct {
					Name      string `json:"name"`
					Condition *struct {
						Family string `json:"family"`
					} `json:"condition"`
				} `json:"flow"`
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

	for _, port := range tc.Ports {
		if port.VLANID == 100 && port.ParentLink == "nic0" {
			hasVLAN100 = true
		}
	}

	if !hasVLAN100 {
		t.Fatal("dscp-vlan-steering missing VLAN 100 port on nic0")
	}
}
