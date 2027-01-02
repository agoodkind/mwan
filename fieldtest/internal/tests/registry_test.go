package tests_test

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
	"goodkind.io/mwan/fieldtest/internal/tests"
)

type ovsFlowAction struct {
	ID        int       `json:"id"`
	StripVLAN *struct{} `json:"strip-vlan"`
	PushVLAN  *struct {
		VLANID int `json:"vlan-id"`
	} `json:"push-vlan"`
	CT *struct {
		Zone  int `json:"zone"`
		Table int `json:"table"`
		NAT   *struct {
			Direction string `json:"direction"`
			Address   string `json:"address"`
		} `json:"nat"`
	} `json:"ct"`
	GotoTable int `json:"goto-table"`
	Resubmit  *struct {
		Table int `json:"table"`
	} `json:"resubmit"`
	Output string `json:"output"`
}

type ovsFlow struct {
	Name       string `json:"name"`
	Table      int    `json:"table"`
	Priority   int    `json:"priority"`
	Connection string `json:"connection"`
	Condition  *struct {
		Family            string `json:"family"`
		HealthyConnection string `json:"healthy-connection"`
	} `json:"condition"`
	ForEachRoute *struct {
		Family string `json:"family"`
	} `json:"for-each-route"`
	Match struct {
		InPort   string `json:"in-port"`
		VLANID   int    `json:"vlan-id"`
		Protocol string `json:"protocol"`
		TPSrc    int    `json:"tp-src"`
		TPDst    int    `json:"tp-dst"`
		IPv4Dst  string `json:"ipv4-dst"`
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
			StartupTimeoutMillis uint32 `json:"startup-timeout-millis"`
			Metrics              *struct {
				IntervalMillis uint32 `json:"interval-millis"`
				ConntrackLimit uint32 `json:"conntrack-limit"`
				Alerts         *struct {
					ConntrackUtilizationPercent uint8 `json:"conntrack-utilization-percent"`
				} `json:"alerts"`
			} `json:"metrics"`
			Port []struct {
				Name    string `json:"name"`
				Type    string `json:"type"`
				Options []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"options"`
			} `json:"port"`
			PacketTrap *struct {
				RateLimitPPS uint32 `json:"rate-limit-pps"`
				Port         []struct {
					Connection  string `json:"connection"`
					EgressPort  string `json:"egress-port"`
					IngressPort string `json:"ingress-port"`
				} `json:"port"`
			} `json:"packet-trap"`
			OpenFlow struct {
				Group []struct {
					ID     uint32 `json:"id"`
					Type   string `json:"type"`
					Bucket []struct {
						ID         uint32 `json:"id"`
						Weight     *int   `json:"weight"`
						Connection string `json:"connection"`
						Condition  *struct {
							Family              string `json:"family"`
							HealthyConnection   string `json:"healthy-connection"`
							UnhealthyConnection string `json:"unhealthy-connection"`
						} `json:"condition"`
						Action []ovsFlowAction `json:"action"`
					} `json:"bucket"`
				} `json:"group"`
				Flow []ovsFlow `json:"flow"`
			} `json:"openflow"`
		} `json:"goodkind-mwan-steering:ovs"`
		SteeringGroup *struct {
			HashMode       string   `json:"hash-mode"`
			ReservedTables []uint32 `json:"reserved-tables"`
			Routes         *struct {
				InternalInterface []string `json:"internal-interface"`
				InternalNetworkV4 []string `json:"internal-network-v4"`
			} `json:"routes"`
			Firewall *struct {
				ManagementInterface string `json:"management-interface"`
			} `json:"firewall"`
			Policy []struct {
				Name              string   `json:"name"`
				ConnectionID      string   `json:"connection-id"`
				Protocol          string   `json:"protocol"`
				SourceAddress     []string `json:"source-address"`
				SourcePort        uint16   `json:"source-port"`
				DestinationPort   uint16   `json:"destination-port"`
				DestinationPrefix []string `json:"destination-prefix"`
				Community         string   `json:"community"`
				LargeCommunity    string   `json:"large-community"`
				DSCP              *uint8   `json:"dscp"`
				InInterface       string   `json:"in-interface"`
			} `json:"policy"`
		} `json:"goodkind-mwan-steering:steering-group"`
		Interface []struct {
			Name string `json:"name"`
			IPv4 *struct {
				Enabled bool  `json:"enabled"`
				DHCP    *bool `json:"goodkind-mwan-steering:dhcp"`
			} `json:"ietf-ip:ipv4"`
			IPv6 *struct {
				Enabled      bool  `json:"enabled"`
				DHCP         *bool `json:"goodkind-mwan-steering:dhcp"`
				DHCPv6Client *struct {
					DUID          string `json:"duid"`
					PrefixIAID    uint32 `json:"prefix-iaid"`
					RequestPrefix bool   `json:"request-prefix"`
					WithoutRA     string `json:"without-ra"`
				} `json:"goodkind-mwan-steering:dhcpv6-client"`
				Translation *struct {
					Mode  string `json:"mode"`
					NPTv6 *struct {
						InternalPrefix string `json:"internal-prefix"`
						ExternalSource string `json:"external-source"`
					} `json:"nptv6"`
				} `json:"goodkind-mwan-steering:translation"`
			} `json:"ietf-ip:ipv6"`
		} `json:"interface"`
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
		"ipv4-1to1-dnat-speed",
		"single-isp-vxlan-speed",
		"bridge-ceiling",
		"hw-rule-and-prefix-pipe-ceiling",
		"udp-both-ways",
		"tcp-both-ways",
		"icmpv6-error-offload",
		"ip-fragmentation",
		"table0-refresh-vlan",
		"table0-refresh-tunnel",
		"ovs-tunnel-neighbor-recovery",
		"slow-dhcp-restart",
		"dhcp-lease-prefix-change",
		"ct-flush-active-tcp-lease-change",
		"ct-flush-two-isp-isolation",
		"ct-flush-foreign-zone-isolation",
		"ct-flush-no-op-on-renewal-or-flap",
		"ct-flush-offline-change-on-startup",
		"bfd-frozen-card",
		"card-alerts",
		"multi-isp-weighted-lb",
		"ovs-group-all",
		"ovs-group-indirect",
		"ovs-group-indirect-reject-dhcp",
		"ovs-select-selection-method",
		"ovs-select-watch-port-group",
		"ovs-fast-failover-watch-group",
		"ovs-fast-failover-watch-port",
		"ovs-condition-unhealthy-connection",
		"ovs-condition-family-any",
		"ovs-ct-force-and-nat-range",
		"ovs-ct-nat-flags",
		"multi-isp-failover",
		"multi-isp-failback",
		"multi-isp-failback-cohorts",
		"multi-isp-degraded-speed",
		"per-family-failover",
		"inbound-return-pinning",
		"multi-isp-port-forwarding",
		"multi-isp-port-forwarding-bgp-vxlan-lb",
		"connection-churn-nat-ports",
		"ipv6-nptv6-tcp-speed",
		"ipv6-nptv6-udp-speed",
		"ipv4-tcp-unidirectional-speed",
		"ipv4-udp-unidirectional-speed",
		"packet-size-mix-speed",
		"sustained-soak",
		"sustained-soak-midrun-outage",
		"bgp-prefix-withdrawal",
		"bgp-community-removal",
		"bfd-sigkill-crash",
		"ovs-vswitchd-restart",
		"live-binary-upgrade",
		"unhealthy-isp-restart",
		"full-card-reboot",
		"pmd-core-scaling",
		"pmd-scaling-5-6-cores",
		"unidir-udp-offload-freeze",
		"m14-unidir-udp-echo-6core-vxlan",
		"shared-ipv4-nat-port-exhaustion",
		"cold-tcp-dp-hash-vs-sym-l4",
		"physical-wire-egress-tx-phy",
		"ovs-control-plane-isolation-max-idle-gpr",
		"ovs-mixed-nat64-siit",
		"ovs-mixed-nat64-dynamic-pool",
		"ovs-mixed-nat64-stateful-bib",
		"kernel-dual-stack-tcp-udp-speed",
		"kernel-multi-isp-failover-recovery",
		"kernel-weighted-lb-exclusion",
		"kernel-per-family-failover",
		"kernel-ibgp-return-community-pinning",
		"kernel-inbound-return-fwmark-reflect",
		"kernel-clean-daemon-restart",
		"kernel-policy-l4-and-address-filters",
		"kernel-wan-forced-dscp-precedence",
		"kernel-steering-disabled-and-tier",
		"kernel-hash-modes",
		"kernel-policy-large-community",
		"kernel-dhcpv4-dhcpv6-prefix-change",
		"kernel-icmpv6-ptb-and-fragmentation",
		"kernel-sighup-reload-invalid-reject",
		"kernel-startup-firewall-self-heal",
		"kernel-1to1-dnat-native-v6-masq",
		"kernel-two-gw-bgp-backup-failover",
		"kernel-ipv6-slaac-ra-dns",
		"kernel-static-routes-and-onlink",
		"kernel-reserved-tables-and-link-match",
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

				if doc.Interfaces.Dataplane == "kernel" {
					if doc.Interfaces.SteeringGroup == nil {
						t.Fatalf("%s kernel NetworkJSON missing steering-group", tc.ID)
					}

					if len(doc.Interfaces.Interface) == 0 {
						t.Fatalf("%s kernel NetworkJSON missing interfaces", tc.ID)
					}

					if len(doc.Interfaces.OVS.Port) > 0 ||
						len(doc.Interfaces.OVS.OpenFlow.Flow) > 0 {
						t.Fatalf("%s kernel NetworkJSON must not configure OVS block", tc.ID)
					}

					for _, pol := range doc.Interfaces.SteeringGroup.Policy {
						if pol.Name == "" || pol.ConnectionID == "" {
							t.Fatalf("%s kernel policy missing name or connection-id", tc.ID)
						}

						if doc.Interfaces.SteeringGroup.Firewall == nil {
							t.Fatalf(
								"%s kernel policy %q requires firewall ownership",
								tc.ID,
								pol.Name,
							)
						}

						if pol.Community != "" && pol.LargeCommunity != "" {
							t.Fatalf(
								"%s kernel policy %q sets both community and large-community",
								tc.ID,
								pol.Name,
							)
						}

						hasL4 := pol.Protocol != "" || len(pol.SourceAddress) > 0 ||
							pol.SourcePort != 0 || pol.DestinationPort != 0 ||
							len(pol.DestinationPrefix) > 0
						hasSteer := pol.Community != "" || pol.LargeCommunity != "" ||
							pol.DSCP != nil || pol.InInterface != ""
						if hasL4 && hasSteer {
							t.Fatalf(
								"%s kernel policy %q mixes L4/address fields with steering filter fields",
								tc.ID,
								pol.Name,
							)
						}
					}

					if tc.Offload != nil {
						t.Fatalf("%s kernel dataplane test must leave Offload nil", tc.ID)
					}

					return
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

				if tc.ID == "bfd-frozen-card" {
					if tc.Offload != nil {
						t.Fatalf("%s must leave Offload nil", tc.ID)
					}

					return
				}

				if tc.ID == "card-alerts" {
					if tc.Offload == nil ||
						!slices.Contains(tc.Offload.RequireAlerts, "conntrack-utilization") {
						t.Fatalf("%s must require conntrack-utilization alert", tc.ID)
					}

					return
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

	assertDSCPVLANSteeringReplyStreams(t, tc.Streams)
	assertDSCPVLANSteeringReturnFlows(t, flows)
}

func assertDSCPVLANSteeringReplyStreams(t *testing.T, streams []runner.Stream) {
	t.Helper()

	byName := make(map[string]runner.Stream, len(streams))
	for _, stream := range streams {
		byName[stream.Name] = stream
	}

	for _, want := range []struct {
		name    string
		sendNS  string
		recvNS  string
		replyTo string
		src     string
		dst     string
		expDst  string
	}{
		{
			name:    "dscp10-ipv4-reply",
			sendNS:  "isp-a",
			recvNS:  "probe",
			replyTo: "dscp10-ipv4-out",
			src:     "198.51.100.2:42301",
			dst:     "203.0.113.10:0",
			expDst:  "10.0.0.2:41301",
		},
		{
			name:    "vlan100-ipv4-reply",
			sendNS:  "isp-b",
			recvNS:  "probe-vlan100",
			replyTo: "vlan100-ipv4-out",
			src:     "198.51.102.2:42303",
			dst:     "198.51.101.10:0",
			expDst:  "10.100.0.2:41303",
		},
	} {
		stream, ok := byName[want.name]
		if !ok {
			t.Fatalf("dscp-vlan-steering missing stream %q", want.name)
		}

		if stream.SendNS != want.sendNS || stream.RecvNS != want.recvNS ||
			stream.ReplyTo != want.replyTo {
			t.Fatalf(
				"%s routing = (%q -> %q, replyTo=%q), want (%q -> %q, replyTo=%q)",
				want.name,
				stream.SendNS,
				stream.RecvNS,
				stream.ReplyTo,
				want.sendNS,
				want.recvNS,
				want.replyTo,
			)
		}

		if stream.Packet.Src.String() != want.src || stream.Packet.Dst.String() != want.dst ||
			stream.Expected.Src.String() != want.src ||
			stream.Expected.Dst.String() != want.expDst {
			t.Fatalf(
				"%s endpoints = (pkt %s->%s, exp %s->%s), want (pkt %s->%s, exp %s->%s)",
				want.name,
				stream.Packet.Src,
				stream.Packet.Dst,
				stream.Expected.Src,
				stream.Expected.Dst,
				want.src,
				want.dst,
				want.src,
				want.expDst,
			)
		}
	}
}

func assertDSCPVLANSteeringReturnFlows(t *testing.T, flows map[string]ovsFlow) {
	t.Helper()

	for _, name := range []string{"isp-a-icmp-in", "isp-b-icmp-in"} {
		flow, ok := flows[name]
		if !ok {
			t.Fatalf("dscp-vlan-steering missing flow %q", name)
		}

		if flow.Table != 0 || flow.Priority != 300 {
			t.Fatalf(
				"%s metadata = table %d priority %d, want table 0 priority 300",
				name,
				flow.Table,
				flow.Priority,
			)
		}
	}

	for _, want := range []struct {
		name    string
		vlanID  int
		ipv4Dst string
		ctZone  int
	}{
		{name: "isp-a-return-v4", vlanID: 101, ipv4Dst: "203.0.113.10", ctZone: 4},
		{name: "isp-b-return-v4", vlanID: 102, ipv4Dst: "198.51.101.10", ctZone: 5},
	} {
		flow, ok := flows[want.name]
		if !ok {
			t.Fatalf("dscp-vlan-steering missing flow %q", want.name)
		}

		if flow.Table != 0 || flow.Priority != 200 || flow.Match.InPort != "p0" ||
			flow.Match.VLANID != want.vlanID || flow.Match.Protocol != "ip" ||
			flow.Match.IPv4Dst != want.ipv4Dst {
			t.Fatalf(
				"%s flow = %+v, want table=0 priority=200 p0 vlan=%d ipv4-dst=%q",
				want.name,
				flow,
				want.vlanID,
				want.ipv4Dst,
			)
		}

		if len(flow.Action) != 2 || flow.Action[0].StripVLAN == nil ||
			flow.Action[1].CT == nil || flow.Action[1].CT.Zone != want.ctZone ||
			flow.Action[1].CT.Table != 23 || flow.Action[1].CT.NAT == nil {
			t.Fatalf(
				"%s actions = %+v, want strip-vlan then ct(zone=%d,table=23,nat)",
				want.name,
				flow.Action,
				want.ctZone,
			)
		}
	}

	for _, want := range []struct {
		name      string
		ipv4Dst   string
		pushVLAN  int
		actionLen int
	}{
		{name: "return-dscp-est", ipv4Dst: "10.0.0.2/32", pushVLAN: 0, actionLen: 4},
		{name: "return-vlan100-est", ipv4Dst: "10.100.0.2/32", pushVLAN: 100, actionLen: 5},
	} {
		flow, ok := flows[want.name]
		if !ok {
			t.Fatalf("dscp-vlan-steering missing flow %q", want.name)
		}

		if flow.Table != 23 || flow.Priority != 100 || flow.Match.Protocol != "ip" ||
			flow.Match.IPv4Dst != want.ipv4Dst || flow.Match.CTState == nil ||
			!flow.Match.CTState.Trk || !flow.Match.CTState.Est || flow.Match.CTState.New {
			t.Fatalf(
				"%s flow = %+v, want table=23 priority=100 ipv4-dst=%q trk+est",
				want.name,
				flow,
				want.ipv4Dst,
			)
		}

		if len(flow.Action) != want.actionLen || flow.Action[want.actionLen-1].Output != "p1" {
			t.Fatalf(
				"%s actions = %+v, want %d actions ending with output p1",
				want.name,
				flow.Action,
				want.actionLen,
			)
		}

		if want.pushVLAN > 0 &&
			(flow.Action[3].PushVLAN == nil || flow.Action[3].PushVLAN.VLANID != want.pushVLAN) {
			t.Fatalf(
				"%s action[3] = %+v, want push-vlan %d",
				want.name,
				flow.Action[3],
				want.pushVLAN,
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

func TestICMPv6ErrorOffloadConfiguresPacketTrap(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("icmpv6-error-offload")
	if !ok {
		t.Fatal("icmpv6-error-offload not registered")
	}

	if tc.Action == nil {
		t.Fatal("icmpv6-error-offload missing Action")
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal icmpv6-error-offload NetworkJSON: %v", err)
	}

	trap := doc.Interfaces.OVS.PacketTrap
	if trap == nil {
		t.Fatal("icmpv6-error-offload missing ovs.packet-trap")
	}

	if trap.RateLimitPPS != 1000 {
		t.Fatalf("packet-trap rate-limit-pps = %d, want 1000", trap.RateLimitPPS)
	}

	if len(trap.Port) != 1 || trap.Port[0].Connection != "isp" ||
		trap.Port[0].EgressPort != "trap-isp-e" || trap.Port[0].IngressPort != "trap-isp-i" {
		t.Fatalf("packet-trap ports = %+v, want isp trap-isp-e/trap-isp-i", trap.Port)
	}

	ports := make(map[string]string, len(doc.Interfaces.OVS.Port))
	for _, port := range doc.Interfaces.OVS.Port {
		ports[port.Name] = port.Type
	}

	for _, name := range []string{"trap-isp-e", "trap-isp-i"} {
		if ports[name] != "system" {
			t.Fatalf("ovs.port[%q].type = %q, want system", name, ports[name])
		}
	}

	probeLoopback := netip.MustParsePrefix("fd00:10::3/128")
	ispLoopback := netip.MustParsePrefix("2001:db8:20::3/128")
	hasProbeLoopback := false
	hasISPLoopback := false

	for _, port := range tc.Ports {
		if port.Namespace == "probe" && slices.Contains(port.LoopbackAddrs, probeLoopback) {
			hasProbeLoopback = true
		}

		if port.Namespace == "isp" && slices.Contains(port.LoopbackAddrs, ispLoopback) {
			hasISPLoopback = true
		}
	}

	if !hasProbeLoopback || !hasISPLoopback {
		t.Fatalf(
			"icmpv6-error-offload dedicated PTB loopbacks = (probe=%t isp=%t), want both true",
			hasProbeLoopback,
			hasISPLoopback,
		)
	}
}

func TestIPFragmentationRegistersActionAndDualStackStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("ip-fragmentation")
	if !ok {
		t.Fatal("ip-fragmentation not registered")
	}

	if tc.Action == nil {
		t.Fatal("ip-fragmentation missing Action")
	}

	if len(tc.Streams) != 4 {
		t.Fatalf("ip-fragmentation streams = %d, want 4", len(tc.Streams))
	}
}

func TestTable0RefreshVLANRequiresZeroRefreshes(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("table0-refresh-vlan")
	if !ok {
		t.Fatal("table0-refresh-vlan not registered")
	}

	if tc.Action == nil {
		t.Fatal("table0-refresh-vlan missing Action")
	}

	if tc.Offload == nil || tc.Offload.MaxTable0RefreshDelta == nil ||
		*tc.Offload.MaxTable0RefreshDelta != 0 {
		t.Fatalf("table0-refresh-vlan Offload = %+v, want MaxTable0RefreshDelta == 0", tc.Offload)
	}

	for _, port := range tc.Ports {
		if port.Tunnel != nil {
			t.Fatalf("table0-refresh-vlan must not configure tunnel port %q", port.Link)
		}
	}
}

func TestTable0RefreshTunnelConfiguresVXLANAndMinRefresh(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("table0-refresh-tunnel")
	if !ok {
		t.Fatal("table0-refresh-tunnel not registered")
	}

	if tc.Action == nil {
		t.Fatal("table0-refresh-tunnel missing Action")
	}

	if !tc.ActionBeforeTraffic {
		t.Fatal("table0-refresh-tunnel must set ActionBeforeTraffic = true")
	}

	macHost := &recordingMACHost{}
	if err := tc.Action(t.Context(), macHost, nil); err != nil {
		t.Fatalf("first table0-refresh-tunnel Action failed: %v", err)
	}

	if err := tc.Action(t.Context(), macHost, nil); err != nil {
		t.Fatalf("second table0-refresh-tunnel Action failed: %v", err)
	}

	wantMACs := []string{"00:00:5e:00:53:22", "00:00:5e:00:53:23"}
	if !slices.Equal(macHost.macs, wantMACs) {
		t.Fatalf("rotated MACs = %v, want %v", macHost.macs, wantMACs)
	}

	if tc.Offload == nil || tc.Offload.MinTable0RefreshDelta < 1 {
		t.Fatalf("table0-refresh-tunnel Offload = %+v, want MinTable0RefreshDelta >= 1", tc.Offload)
	}

	hasHostVXLAN := false

	for _, port := range tc.Ports {
		if port.Tunnel != nil && port.Tunnel.Type == "vxlan" && port.Namespace == "isp" {
			hasHostVXLAN = true
		}
	}

	if !hasHostVXLAN {
		t.Fatal("table0-refresh-tunnel missing VXLAN HostPort in isp namespace")
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal table0-refresh-tunnel NetworkJSON: %v", err)
	}

	var vxlanOptions map[string]string

	for _, port := range doc.Interfaces.OVS.Port {
		if port.Name == "vxlan0" && port.Type == "vxlan" {
			vxlanOptions = make(map[string]string, len(port.Options))
			for _, opt := range port.Options {
				vxlanOptions[opt.Name] = opt.Value
			}
		}
	}

	if vxlanOptions == nil {
		t.Fatal("table0-refresh-tunnel NetworkJSON missing vxlan0 port with type vxlan")
	}

	for key, want := range map[string]string{
		"local_ip":  "203.0.113.10",
		"remote_ip": "203.0.113.1",
		"key":       "100",
		"dst_port":  "4789",
	} {
		if got := vxlanOptions[key]; got != want {
			t.Fatalf("vxlan0 option %q = %q, want %q", key, got, want)
		}
	}
}

func TestSlowDHCPRestartConfiguresDHCPAndStartupTimeout(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("slow-dhcp-restart")
	if !ok {
		t.Fatal("slow-dhcp-restart not registered")
	}

	if tc.Action == nil {
		t.Fatal("slow-dhcp-restart missing Action")
	}

	if tc.DHCPv4Server == nil {
		t.Fatal("slow-dhcp-restart missing DHCPv4Server")
	}

	if tc.DHCPv4Server.Namespace != "isp" || tc.DHCPv4Server.Link != "nic1" ||
		tc.DHCPv4Server.ClientIP != netip.MustParseAddr("203.0.113.10") ||
		tc.DHCPv4Server.ServerIP != netip.MustParseAddr("203.0.113.1") ||
		tc.DHCPv4Server.RouterIP != netip.MustParseAddr("203.0.113.1") ||
		tc.DHCPv4Server.PrefixLen != 24 ||
		tc.DHCPv4Server.LeaseDuration != 5*time.Minute ||
		tc.DHCPv4Server.InitialDelay != 0 {
		t.Fatalf("slow-dhcp-restart DHCPv4Server = %+v", tc.DHCPv4Server)
	}

	tomlText := string(tc.Gateway.ConfigTOML)
	if strings.Contains(tomlText, "dynamic_neighbors") {
		t.Fatal("slow-dhcp-restart ConfigTOML must use static BGP neighbors, not dynamic_neighbors")
	}

	if !strings.Contains(tomlText, "[[bgp.neighbors]]") ||
		!strings.Contains(tomlText, "[[bgp.neighbors_v6]]") {
		t.Fatal("slow-dhcp-restart ConfigTOML missing static IPv4/IPv6 BGP neighbors")
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal slow-dhcp-restart NetworkJSON: %v", err)
	}

	if doc.Interfaces.OVS.StartupTimeoutMillis != 3000 {
		t.Fatalf("startup-timeout-millis = %d, want 3000", doc.Interfaces.OVS.StartupTimeoutMillis)
	}

	flows := indexOVSFlows(doc.Interfaces.OVS.OpenFlow.Flow)

	dhcpIn, ok := flows["isp-dhcpv4-in"]
	if !ok || dhcpIn.Match.InPort != "p0" || dhcpIn.Match.Protocol != "udp" ||
		dhcpIn.Match.TPSrc != 67 || dhcpIn.Match.TPDst != 68 {
		t.Fatalf("isp-dhcpv4-in = %+v, want p0 udp 67->68", dhcpIn)
	}

	dhcpOut, ok := flows["isp-dhcpv4-out"]
	if !ok || dhcpOut.Match.InPort != "en3f0pf0sf12" || dhcpOut.Match.Protocol != "udp" ||
		dhcpOut.Match.TPSrc != 68 || dhcpOut.Match.TPDst != 67 {
		t.Fatalf("isp-dhcpv4-out = %+v, want en3f0pf0sf12 udp 68->67", dhcpOut)
	}

	sharedRet, ok := flows["shared-return"]
	if !ok || sharedRet.Match.IPv4Dst != "${dhcpv4:isp}" {
		t.Fatalf("shared-return = %+v, want ipv4-dst ${dhcpv4:isp}", sharedRet)
	}

	sharedNew, ok := flows["shared-new"]
	if !ok || len(sharedNew.Action) == 0 || sharedNew.Action[0].CT == nil ||
		sharedNew.Action[0].CT.NAT == nil || sharedNew.Action[0].CT.NAT.Address != "${dhcpv4:isp}" {
		t.Fatalf("shared-new = %+v, want ct.nat.address ${dhcpv4:isp}", sharedNew)
	}

	foundISP := false

	for _, iface := range doc.Interfaces.Interface {
		if iface.Name == "enp3s0f0s12" {
			foundISP = true
			if iface.IPv4 == nil || !iface.IPv4.Enabled ||
				iface.IPv4.DHCP == nil || !*iface.IPv4.DHCP {
				t.Fatalf("enp3s0f0s12 ipv4 = %+v, want enabled=true dhcp=true", iface.IPv4)
			}
		}
	}

	if !foundISP {
		t.Fatal("slow-dhcp-restart NetworkJSON missing interface enp3s0f0s12")
	}
}

func TestDHCPLeasePrefixChangeConfiguresDualStackDHCPAndNPTv6(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("dhcp-lease-prefix-change")
	if !ok {
		t.Fatal("dhcp-lease-prefix-change not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || !tc.WatchAfterAction {
		t.Fatalf(
			"dhcp-lease-prefix-change Action=%v ActionBeforeTraffic=%t WatchAfterAction=%t, want non-nil and true",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if tc.DHCPv4Server == nil ||
		tc.DHCPv4Server.ClientIP != netip.MustParseAddr("203.0.113.10") ||
		tc.DHCPv4Server.LeaseDuration != 12*time.Second {
		t.Fatalf("dhcp-lease-prefix-change DHCPv4Server = %+v", tc.DHCPv4Server)
	}

	if tc.DHCPv6Server == nil ||
		tc.DHCPv6Server.DelegatedPrefix != netip.MustParsePrefix("2001:db8:10::/48") ||
		tc.DHCPv6Server.T1 != 6*time.Second {
		t.Fatalf("dhcp-lease-prefix-change DHCPv6Server = %+v", tc.DHCPv6Server)
	}

	wantV6Routes := []netip.Prefix{
		netip.MustParsePrefix("2001:db8:10::/48"),
		netip.MustParsePrefix("2001:db8:11::/48"),
	}
	foundRoutes := 0

	for _, port := range tc.Ports {
		if port.Namespace == "isp" && port.Link == "nic1" {
			for _, route := range port.Routes {
				if slices.Contains(wantV6Routes, route.Dst) {
					foundRoutes++
				}
			}
		}
	}

	if foundRoutes != len(wantV6Routes) {
		t.Fatalf("isp nic1 IPv6 prefix routes = %d, want %d", foundRoutes, len(wantV6Routes))
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal dhcp-lease-prefix-change NetworkJSON: %v", err)
	}

	flows := indexOVSFlows(doc.Interfaces.OVS.OpenFlow.Flow)

	dhcpv6In, ok := flows["isp-dhcpv6-in"]
	if !ok || dhcpv6In.Match.InPort != "p0" || dhcpv6In.Match.Protocol != "udp6" ||
		dhcpv6In.Match.TPSrc != 547 || dhcpv6In.Match.TPDst != 546 {
		t.Fatalf("isp-dhcpv6-in = %+v, want p0 udp6 547->546", dhcpv6In)
	}

	dhcpv6Out, ok := flows["isp-dhcpv6-out"]
	if !ok || dhcpv6Out.Match.InPort != "en3f0pf0sf12" || dhcpv6Out.Match.Protocol != "udp6" ||
		dhcpv6Out.Match.TPSrc != 546 || dhcpv6Out.Match.TPDst != 547 {
		t.Fatalf("isp-dhcpv6-out = %+v, want en3f0pf0sf12 udp6 546->547", dhcpv6Out)
	}

	prefixRet, ok := flows["prefix-return"]
	if !ok || prefixRet.Match.IPv6Dst != "${dhcpv6-pd:isp}" {
		t.Fatalf("prefix-return = %+v, want ipv6-dst ${dhcpv6-pd:isp}", prefixRet)
	}

	foundISP := false

	for _, iface := range doc.Interfaces.Interface {
		if iface.Name != "enp3s0f0s12" {
			continue
		}

		foundISP = true
		if iface.IPv6 == nil || iface.IPv6.DHCP == nil || !*iface.IPv6.DHCP ||
			iface.IPv6.DHCPv6Client == nil || !iface.IPv6.DHCPv6Client.RequestPrefix ||
			iface.IPv6.DHCPv6Client.WithoutRA != "solicit" {
			t.Fatalf("enp3s0f0s12 ipv6 DHCPv6 = %+v", iface.IPv6)
		}

		if iface.IPv6.Translation == nil || iface.IPv6.Translation.NPTv6 == nil ||
			iface.IPv6.Translation.NPTv6.ExternalSource != "delegated" {
			t.Fatalf("enp3s0f0s12 ipv6 translation = %+v", iface.IPv6.Translation)
		}
	}

	if !foundISP {
		t.Fatal("dhcp-lease-prefix-change NetworkJSON missing interface enp3s0f0s12")
	}
}

func TestBFDFrozenCardConfiguresBFDAndGracefulRestart(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("bfd-frozen-card")
	if !ok {
		t.Fatal("bfd-frozen-card not registered")
	}

	if tc.Action == nil {
		t.Fatal("bfd-frozen-card missing Action")
	}

	if tc.ExpectRouteRemovalWithin != 5*time.Second {
		t.Fatalf("ExpectRouteRemovalWithin = %s, want 5s", tc.ExpectRouteRemovalWithin)
	}

	if len(tc.Streams) != 0 || tc.Throughput != nil {
		t.Fatalf(
			"bfd-frozen-card must be action-only (streams=%d throughput=%v)",
			len(tc.Streams),
			tc.Throughput,
		)
	}

	birdText := string(tc.BIRDConfig)

	for _, want := range []string{
		"protocol bfd",
		"min rx interval 300 ms;",
		"min tx interval 300 ms;",
		"multiplier 3;",
		"bfd on;",
	} {
		if !strings.Contains(birdText, want) {
			t.Fatalf("bfd-frozen-card BIRDConfig missing %q", want)
		}
	}

	if strings.Contains(birdText, "bfd graceful") {
		t.Fatal("bfd-frozen-card BIRDConfig must not enable bfd graceful")
	}

	tomlText := string(tc.Gateway.ConfigTOML)

	for _, want := range []string{
		"[bgp.graceful_restart]",
		"[[bgp.neighbors]]",
		"[bgp.neighbors.bfd]",
		"[[bgp.neighbors_v6]]",
		"[bgp.neighbors_v6.bfd]",
		"min_tx_millis = 300",
		"min_rx_millis = 300",
		"multiplier = 3",
	} {
		if !strings.Contains(tomlText, want) {
			t.Fatalf("bfd-frozen-card ConfigTOML missing %q", want)
		}
	}
}

func TestCardAlertsConfiguresConntrackLimitAndAlert(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("card-alerts")
	if !ok {
		t.Fatal("card-alerts not registered")
	}

	if tc.Action == nil {
		t.Fatal("card-alerts missing Action")
	}

	if len(tc.Streams) != 0 || tc.Throughput != nil {
		t.Fatalf(
			"card-alerts must be action-only (streams=%d throughput=%v)",
			len(tc.Streams),
			tc.Throughput,
		)
	}

	if tc.Offload == nil || tc.Offload.MinChipSharePercent != 0 ||
		!slices.Equal(tc.Offload.RequireAlerts, []string{"conntrack-utilization"}) {
		t.Fatalf("card-alerts Offload = %+v", tc.Offload)
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal card-alerts NetworkJSON: %v", err)
	}

	metrics := doc.Interfaces.OVS.Metrics
	if metrics == nil || metrics.ConntrackLimit != 10 || metrics.Alerts == nil ||
		metrics.Alerts.ConntrackUtilizationPercent != 50 {
		t.Fatalf("card-alerts ovs.metrics = %+v, want conntrack-limit=10 alert=50", metrics)
	}
}

type recordingMACHost struct {
	runner.Host
	macs []string
}

func (h *recordingMACHost) SetLinkMAC(
	_ context.Context,
	_ string,
	_ string,
	mac string,
) error {
	h.macs = append(h.macs, mac)

	return nil
}

func TestMultiISPWeightedLBConfiguresSelectGroups(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("multi-isp-weighted-lb")
	if !ok {
		t.Fatal("multi-isp-weighted-lb not registered")
	}

	if tc.Action == nil {
		t.Fatal("multi-isp-weighted-lb missing Action")
	}

	if tc.Offload == nil || !tc.Offload.RequireOffloadedFlows ||
		tc.Offload.MinChipSharePercent != 90 {
		t.Fatalf(
			"multi-isp-weighted-lb Offload = %+v, want RequireOffloadedFlows and >= 90%%",
			tc.Offload,
		)
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal multi-isp-weighted-lb NetworkJSON: %v", err)
	}

	groups := doc.Interfaces.OVS.OpenFlow.Group
	if len(groups) != 2 {
		t.Fatalf("multi-isp-weighted-lb group count = %d, want 2", len(groups))
	}

	wantTables := [2][2]int{{31, 32}, {41, 42}}

	for groupIdx, grp := range groups {
		if grp.Type != "select" {
			t.Fatalf("group %d type = %q, want select", grp.ID, grp.Type)
		}

		if len(grp.Bucket) != 2 {
			t.Fatalf("group %d bucket count = %d, want 2", grp.ID, len(grp.Bucket))
		}

		if grp.Bucket[0].Weight == nil || *grp.Bucket[0].Weight != 2 ||
			grp.Bucket[1].Weight == nil || *grp.Bucket[1].Weight != 1 {
			t.Fatalf(
				"group %d weights = (%v, %v), want (2, 1)",
				grp.ID,
				grp.Bucket[0].Weight,
				grp.Bucket[1].Weight,
			)
		}

		for bucketIdx, bucket := range grp.Bucket {
			if bucket.Connection != "" {
				t.Fatalf(
					"group %d bucket %d connection = %q, want empty",
					grp.ID,
					bucket.ID,
					bucket.Connection,
				)
			}

			if len(bucket.Action) != 1 || bucket.Action[0].Resubmit == nil ||
				bucket.Action[0].Resubmit.Table != wantTables[groupIdx][bucketIdx] {
				t.Fatalf(
					"group %d bucket %d actions = %+v, want resubmit table %d",
					grp.ID,
					bucket.ID,
					bucket.Action,
					wantTables[groupIdx][bucketIdx],
				)
			}
		}
	}

	assertMultiISPResubmitFlows(t, doc.Interfaces.OVS.OpenFlow.Flow, "lb")
}

func assertMultiISPResubmitFlows(t *testing.T, flowList []ovsFlow, prefix string) {
	t.Helper()

	flows := indexOVSFlows(flowList)

	for _, want := range []struct {
		name       string
		table      int
		family     string
		healthy    string
		connection string
	}{
		{name: prefix + "-v4-isp-a-new", table: 31, family: "ipv4", healthy: "isp-a"},
		{name: prefix + "-v4-isp-b-new", table: 32, family: "ipv4", healthy: "isp-b"},
		{
			name:       prefix + "-v6-isp-a",
			table:      41,
			family:     "ipv6",
			healthy:    "isp-a",
			connection: "isp-a",
		},
		{
			name:       prefix + "-v6-isp-b",
			table:      42,
			family:     "ipv6",
			healthy:    "isp-b",
			connection: "isp-b",
		},
	} {
		flow, ok := flows[want.name]
		if !ok {
			t.Fatalf("missing resubmit target flow %q", want.name)
		}

		if flow.Table != want.table || flow.Connection != want.connection ||
			flow.Condition == nil || flow.Condition.Family != want.family ||
			flow.Condition.HealthyConnection != want.healthy {
			t.Fatalf(
				"%s = table=%d conn=%q cond=%+v, want table=%d conn=%q family=%q healthy=%q",
				want.name,
				flow.Table,
				flow.Connection,
				flow.Condition,
				want.table,
				want.connection,
				want.family,
				want.healthy,
			)
		}
	}
}

func TestMultiISPFailoverAndFailbackConfigureHealthBuckets(t *testing.T) {
	t.Parallel()

	for _, want := range []struct {
		id     string
		recvNS string
	}{
		{id: "multi-isp-failover", recvNS: "isp-b"},
		{id: "multi-isp-failback", recvNS: "isp-a"},
	} {
		tc, ok := tests.Find(want.id)
		if !ok {
			t.Fatalf("%s not registered", want.id)
		}

		if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
			t.Fatalf(
				"%s Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
				want.id,
				tc.Action != nil,
				tc.ActionBeforeTraffic,
				tc.WatchAfterAction,
			)
		}

		if len(tc.Streams) != 4 || tc.Streams[0].RecvNS != want.recvNS {
			t.Fatalf(
				"%s streams = %d first RecvNS=%q, want 4 and %q",
				want.id,
				len(tc.Streams),
				tc.Streams[0].RecvNS,
				want.recvNS,
			)
		}

		var doc ovsDocument
		if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
			t.Fatalf("unmarshal %s NetworkJSON: %v", want.id, err)
		}

		groups := doc.Interfaces.OVS.OpenFlow.Group
		if len(groups) != 2 {
			t.Fatalf("%s group count = %d, want 2", want.id, len(groups))
		}

		wantTables := [2][2]int{{31, 32}, {41, 42}}

		for groupIdx, grp := range groups {
			if len(grp.Bucket) != 2 ||
				grp.Bucket[0].Condition == nil ||
				grp.Bucket[0].Condition.HealthyConnection != "isp-a" ||
				grp.Bucket[1].Condition == nil ||
				grp.Bucket[1].Condition.UnhealthyConnection != "isp-a" {
				t.Fatalf(
					"%s group %d buckets = %+v, want healthy/unhealthy isp-a",
					want.id,
					grp.ID,
					grp.Bucket,
				)
			}

			for bucketIdx, bucket := range grp.Bucket {
				if bucket.Connection != "" || len(bucket.Action) != 1 ||
					bucket.Action[0].Resubmit == nil ||
					bucket.Action[0].Resubmit.Table != wantTables[groupIdx][bucketIdx] {
					t.Fatalf(
						"%s group %d bucket %d = conn=%q actions=%+v, want resubmit table %d",
						want.id,
						grp.ID,
						bucket.ID,
						bucket.Connection,
						bucket.Action,
						wantTables[groupIdx][bucketIdx],
					)
				}
			}
		}

		assertMultiISPResubmitFlows(t, doc.Interfaces.OVS.OpenFlow.Flow, "failover")
	}
}

func TestPerFamilyFailoverConfiguresIndependentFamilyStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("per-family-failover")
	if !ok {
		t.Fatal("per-family-failover not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"per-family-failover Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 {
		t.Fatalf("per-family-failover streams = %d, want 4", len(tc.Streams))
	}

	if tc.Streams[0].RecvNS != "isp-b" || tc.Streams[2].RecvNS != "isp-a" {
		t.Fatalf(
			"per-family-failover Phase 3 targets = (v4=%q, v6=%q), want (isp-b, isp-a)",
			tc.Streams[0].RecvNS,
			tc.Streams[2].RecvNS,
		)
	}
}

func TestInboundReturnPinningConfiguresCTMarkAndDualStackStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("inbound-return-pinning")
	if !ok {
		t.Fatal("inbound-return-pinning not registered")
	}

	if tc.Action != nil {
		t.Fatal("inbound-return-pinning must not require a runtime Action")
	}

	if len(tc.Streams) != 8 {
		t.Fatalf("inbound-return-pinning streams = %d, want 8", len(tc.Streams))
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal inbound-return-pinning NetworkJSON: %v", err)
	}

	flows := indexOVSFlows(doc.Interfaces.OVS.OpenFlow.Flow)

	for _, name := range []string{
		"isp-a-arp-in",
		"isp-b-arp-in",
		"isp-a-icmp-in",
		"isp-b-icmp-in",
		"isp-a-icmp6-in",
		"isp-b-icmp6-in",
	} {
		flow, exists := flows[name]
		if !exists || flow.Table != 0 || flow.Priority != 300 {
			t.Fatalf("%s = %+v, want table=0 priority=300", name, flow)
		}
	}

	for _, want := range []struct {
		name   string
		table  int
		prio   int
		ctMark int
	}{
		{name: "outbound-v4-isp-b-est", table: 20, prio: 200, ctMark: 2},
		{name: "outbound-v4-isp-a-est", table: 20, prio: 100, ctMark: 1},
		{name: "outbound-v6-isp-b-est", table: 21, prio: 200, ctMark: 2},
		{name: "outbound-v6-isp-a-est", table: 21, prio: 100, ctMark: 1},
	} {
		flow, exists := flows[want.name]
		if !exists {
			t.Fatalf("inbound-return-pinning missing flow %q", want.name)
		}

		if flow.Table != want.table || flow.Priority != want.prio ||
			flow.Match.CTMark == nil || *flow.Match.CTMark != want.ctMark ||
			flow.Match.CTState == nil || !flow.Match.CTState.Trk || !flow.Match.CTState.Est {
			t.Fatalf(
				"%s = table=%d prio=%d ct-mark=%v ct-state=%+v",
				want.name,
				flow.Table,
				flow.Priority,
				flow.Match.CTMark,
				flow.Match.CTState,
			)
		}
	}

	for _, name := range []string{"outbound-v4-new", "outbound-v6-new"} {
		flow, exists := flows[name]
		if !exists {
			t.Fatalf("inbound-return-pinning missing flow %q", name)
		}

		if flow.Match.CTMark != nil {
			t.Fatalf("%s must omit ct-mark filter on new flows", name)
		}
	}

	for _, want := range []struct {
		name  string
		table int
		gotoT int
	}{
		{name: "isp-a-return-v6-npt", table: 0, gotoT: 24},
		{name: "isp-b-return-v6-npt", table: 0, gotoT: 26},
	} {
		flow, exists := flows[want.name]
		if !exists || flow.Table != want.table || len(flow.Action) != 2 ||
			flow.Action[0].StripVLAN == nil || flow.Action[1].GotoTable != want.gotoT {
			t.Fatalf("%s = %+v, want strip-vlan then goto-table %d", want.name, flow, want.gotoT)
		}
	}
}

func TestConnectionChurnNATPortsConfiguresFailoverAndStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("connection-churn-nat-ports")
	if !ok {
		t.Fatal("connection-churn-nat-ports not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"connection-churn-nat-ports Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 || tc.Streams[0].RecvNS != "isp-b" {
		t.Fatalf(
			"connection-churn-nat-ports streams = %d first RecvNS=%q, want 4 and isp-b",
			len(tc.Streams),
			tc.Streams[0].RecvNS,
		)
	}

	if !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf("connection-churn-nat-ports MTUs = %v, want [1500 1600]", tc.MTUs)
	}
}

func TestBGPPrefixWithdrawalConfiguresDynamicPrefixesAndAction(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("bgp-prefix-withdrawal")
	if !ok {
		t.Fatal("bgp-prefix-withdrawal not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"bgp-prefix-withdrawal Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	birdText := string(tc.BIRDConfig)

	for _, want := range []string{
		"10.10.0.0/24",
		"10.10.2.0/24",
		"fd00:10:0:1::/64",
		"fd00:10:0:2::/64",
	} {
		if !strings.Contains(birdText, want) {
			t.Fatalf("bgp-prefix-withdrawal BIRDConfig missing %q", want)
		}
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"bgp-prefix-withdrawal streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}
}

func TestBGPCommunityRemovalConfiguresPinnedAndDefaultFlows(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("bgp-community-removal")
	if !ok {
		t.Fatal("bgp-community-removal not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"bgp-community-removal Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 || tc.Streams[0].RecvNS != "isp-b" {
		t.Fatalf(
			"bgp-community-removal streams=%d first RecvNS=%q, want 4 and isp-b",
			len(tc.Streams),
			tc.Streams[0].RecvNS,
		)
	}

	var doc ovsDocument
	if err := json.Unmarshal(tc.Gateway.NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal bgp-community-removal NetworkJSON: %v", err)
	}

	flows := indexOVSFlows(doc.Interfaces.OVS.OpenFlow.Flow)

	for _, want := range []struct {
		name     string
		priority int
		family   string
	}{
		{name: "pin-v4-isp-a", priority: 250, family: "ipv4"},
		{name: "pin-v6-isp-a", priority: 250, family: "ipv6"},
		{name: "default-v4-isp-b", priority: 150, family: "ipv4"},
		{name: "default-v6-isp-b", priority: 150, family: "ipv6"},
	} {
		flow, exists := flows[want.name]
		if !exists {
			t.Fatalf("bgp-community-removal missing flow %q", want.name)
		}

		if flow.Table != 0 || flow.Priority != want.priority ||
			flow.ForEachRoute == nil || flow.ForEachRoute.Family != want.family {
			t.Fatalf(
				"%s = table=%d priority=%d for-each-route=%+v, want table=0 priority=%d family=%q",
				want.name,
				flow.Table,
				flow.Priority,
				flow.ForEachRoute,
				want.priority,
				want.family,
			)
		}
	}
}

func TestBFDSigkillCrashConfiguresBFDActionAndDualStackStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("bfd-sigkill-crash")
	if !ok {
		t.Fatal("bfd-sigkill-crash not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || !tc.WatchAfterAction {
		t.Fatalf(
			"bfd-sigkill-crash Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/true",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if !strings.Contains(string(tc.BIRDConfig), "protocol bfd") {
		t.Fatal("bfd-sigkill-crash BIRDConfig missing protocol bfd")
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"bfd-sigkill-crash streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}
}

func TestOVSVSwitchdRestartConfiguresActionAndDualStackStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("ovs-vswitchd-restart")
	if !ok {
		t.Fatal("ovs-vswitchd-restart not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || !tc.WatchAfterAction {
		t.Fatalf(
			"ovs-vswitchd-restart Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/true",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"ovs-vswitchd-restart streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}
}

func TestLiveBinaryUpgradeConfiguresActionDuringStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("live-binary-upgrade")
	if !ok {
		t.Fatal("live-binary-upgrade not registered")
	}

	if tc.Action == nil || tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"live-binary-upgrade Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/false/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if strings.Contains(string(tc.Gateway.ConfigTOML), "dynamic_neighbors") {
		t.Fatal("live-binary-upgrade ConfigTOML must use static BGP neighbors for graceful restart")
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"live-binary-upgrade streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}
}

func TestUnhealthyISPRestartConfiguresStaticBGPAndBackupStreams(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("unhealthy-isp-restart")
	if !ok {
		t.Fatal("unhealthy-isp-restart not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"unhealthy-isp-restart Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if strings.Contains(string(tc.Gateway.ConfigTOML), "dynamic_neighbors") {
		t.Fatal(
			"unhealthy-isp-restart ConfigTOML must use static BGP neighbors for graceful restart",
		)
	}

	if len(tc.Streams) != 4 || tc.Streams[0].RecvNS != "isp-b" ||
		!slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"unhealthy-isp-restart streams=%d first RecvNS=%q MTUs=%v, want 4, isp-b, [1500 1600]",
			len(tc.Streams),
			tc.Streams[0].RecvNS,
			tc.MTUs,
		)
	}
}

func TestFullCardRebootConfiguresPreTrafficRebootAndPostWatch(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("full-card-reboot")
	if !ok {
		t.Fatal("full-card-reboot not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || !tc.WatchAfterAction {
		t.Fatalf(
			"full-card-reboot Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/true",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"full-card-reboot streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}
}

func TestPMDCoreScalingConfiguresPreTrafficSweepAndRouteWatch(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("pmd-core-scaling")
	if !ok {
		t.Fatal("pmd-core-scaling not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || !tc.WatchAfterAction {
		t.Fatalf(
			"pmd-core-scaling Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/true",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"pmd-core-scaling streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}
}

func TestUnidirUDPOffloadFreezeRegistered(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("unidir-udp-offload-freeze")
	if !ok {
		t.Fatal("unidir-udp-offload-freeze not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || !tc.WatchAfterAction {
		t.Fatalf(
			"unidir-udp-offload-freeze Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/true",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}
}

func TestSharedIPv4NATPortExhaustionRegistered(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("shared-ipv4-nat-port-exhaustion")
	if !ok {
		t.Fatal("shared-ipv4-nat-port-exhaustion not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"shared-ipv4-nat-port-exhaustion Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"shared-ipv4-nat-port-exhaustion streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}

	if tc.Offload == nil || !tc.Offload.RequireOffloadedFlows ||
		tc.Offload.MinChipSharePercent < 90 {
		t.Fatalf(
			"shared-ipv4-nat-port-exhaustion Offload = %+v, want RequireOffloadedFlows=true MinChipSharePercent>=90",
			tc.Offload,
		)
	}

	if !strings.Contains(string(tc.Gateway.NetworkJSON), `"port-min": 40000`) ||
		!strings.Contains(string(tc.Gateway.NetworkJSON), `"port-max": 40063`) {
		t.Fatal(
			"shared-ipv4-nat-port-exhaustion NetworkJSON must configure bounded NAT44 ports 40000..40063",
		)
	}
}

func TestColdTCPDPHashVsSymL4Registered(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("cold-tcp-dp-hash-vs-sym-l4")
	if !ok {
		t.Fatal("cold-tcp-dp-hash-vs-sym-l4 not registered")
	}

	if tc.Action == nil || tc.Offload == nil {
		t.Fatalf(
			"cold-tcp-dp-hash-vs-sym-l4 Action=%t Offload=%t, want true/true",
			tc.Action != nil,
			tc.Offload != nil,
		)
	}

	if !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf("cold-tcp-dp-hash-vs-sym-l4 MTUs = %v, want [1500 1600]", tc.MTUs)
	}

	if strings.Contains(string(tc.Gateway.NetworkJSON), "selection-method") {
		t.Fatal("cold-tcp-dp-hash-vs-sym-l4 network.json must omit selection-method for sym_l4")
	}
}

func TestOVSControlPlaneIsolationMaxIdleGPRRegistered(t *testing.T) {
	t.Parallel()

	tc, ok := tests.Find("ovs-control-plane-isolation-max-idle-gpr")
	if !ok {
		t.Fatal("ovs-control-plane-isolation-max-idle-gpr not registered")
	}

	if tc.Action == nil || !tc.ActionBeforeTraffic || tc.WatchAfterAction {
		t.Fatalf(
			"ovs-control-plane-isolation-max-idle-gpr Action=%t ActionBeforeTraffic=%t WatchAfterAction=%t, want true/true/false",
			tc.Action != nil,
			tc.ActionBeforeTraffic,
			tc.WatchAfterAction,
		)
	}

	if len(tc.Streams) != 4 || !slices.Equal(tc.MTUs, []int{1500, 1600}) {
		t.Fatalf(
			"ovs-control-plane-isolation-max-idle-gpr streams=%d MTUs=%v, want 4 and [1500 1600]",
			len(tc.Streams),
			tc.MTUs,
		)
	}

	if tc.Offload == nil || !tc.Offload.RequireOffloadedFlows ||
		tc.Offload.MinChipSharePercent < 90 {
		t.Fatalf(
			"ovs-control-plane-isolation-max-idle-gpr Offload = %+v, want RequireOffloadedFlows=true MinChipSharePercent>=90",
			tc.Offload,
		)
	}
}

func TestRegistryThroughputRequirements(t *testing.T) {
	t.Parallel()

	nonThroughputTestIDs := map[string]bool{
		"bf2-clean-restart":                        true,
		"bgp-return-routing":                       true,
		"bgp-community-pinning":                    true,
		"dscp-vlan-steering":                       true,
		"ipv4-1to1-dnat":                           true,
		"hw-rule-and-prefix-pipe-ceiling":          true,
		"icmpv6-error-offload":                     true,
		"ip-fragmentation":                         true,
		"table0-refresh-vlan":                      true,
		"table0-refresh-tunnel":                    true,
		"ovs-tunnel-neighbor-recovery":             true,
		"slow-dhcp-restart":                        true,
		"dhcp-lease-prefix-change":                 true,
		"ct-flush-active-tcp-lease-change":         true,
		"ct-flush-two-isp-isolation":               true,
		"ct-flush-foreign-zone-isolation":          true,
		"ct-flush-no-op-on-renewal-or-flap":        true,
		"ct-flush-offline-change-on-startup":       true,
		"bfd-frozen-card":                          true,
		"card-alerts":                              true,
		"multi-isp-weighted-lb":                    true,
		"ovs-group-all":                            true,
		"ovs-group-indirect":                       true,
		"ovs-group-indirect-reject-dhcp":           true,
		"ovs-select-selection-method":              true,
		"ovs-select-watch-port-group":              true,
		"ovs-fast-failover-watch-group":            true,
		"ovs-fast-failover-watch-port":             true,
		"ovs-condition-unhealthy-connection":       true,
		"ovs-condition-family-any":                 true,
		"ovs-ct-force-and-nat-range":               true,
		"ovs-ct-nat-flags":                         true,
		"multi-isp-failover":                       true,
		"multi-isp-failback":                       true,
		"per-family-failover":                      true,
		"multi-isp-port-forwarding":                true,
		"connection-churn-nat-ports":               true,
		"sustained-soak":                           true,
		"sustained-soak-midrun-outage":             true,
		"bgp-prefix-withdrawal":                    true,
		"bgp-community-removal":                    true,
		"bfd-sigkill-crash":                        true,
		"ovs-vswitchd-restart":                     true,
		"live-binary-upgrade":                      true,
		"unhealthy-isp-restart":                    true,
		"full-card-reboot":                         true,
		"pmd-core-scaling":                         true,
		"pmd-scaling-5-6-cores":                    true,
		"unidir-udp-offload-freeze":                true,
		"m14-unidir-udp-echo-6core-vxlan":          true,
		"shared-ipv4-nat-port-exhaustion":          true,
		"cold-tcp-dp-hash-vs-sym-l4":               true,
		"physical-wire-egress-tx-phy":              true,
		"ovs-control-plane-isolation-max-idle-gpr": true,
	}

	for _, tc := range tests.All() {
		if tc.Throughput == nil {
			if !nonThroughputTestIDs[tc.ID] {
				t.Errorf(
					"%s sets Throughput=nil without an explicit non-throughput exemption",
					tc.ID,
				)
			}

			continue
		}

		if nonThroughputTestIDs[tc.ID] {
			t.Errorf("%s defines Throughput and must be removed from nonThroughputTestIDs", tc.ID)
		}

		if len(tc.Throughput.Phases) == 0 {
			assertUncappedThroughputSpec(t, tc.ID, "base", *tc.Throughput, nil)
		}

		for _, phase := range tc.Throughput.Phases {
			spec := *tc.Throughput
			if phase.Spec != nil {
				spec = *phase.Spec
			}

			assertUncappedThroughputSpec(t, tc.ID, phase.Name, spec, phase.Driver)
		}
	}

	fullThroughputIDs := []string{"inbound-return-pinning", "multi-isp-failback-cohorts"}

	for _, tc := range tests.All() {
		if strings.HasPrefix(tc.ID, "kernel-") && tc.Throughput != nil {
			fullThroughputIDs = append(fullThroughputIDs, tc.ID)
		}
	}

	for _, id := range fullThroughputIDs {
		tc, ok := tests.Find(id)
		if !ok || tc.Throughput == nil {
			t.Fatalf("%s missing Throughput spec", id)
		}

		var hasTCP, hasUDP, hasSustained bool

		for _, phase := range tc.Throughput.Phases {
			spec := *tc.Throughput
			if phase.Spec != nil {
				spec = *phase.Spec
			}

			if spec.Protocol == "tcp" {
				hasTCP = true
			}

			if spec.Protocol == "udp" {
				hasUDP = true
			}

			if spec.Duration >= 60*time.Second {
				hasSustained = true
			}
		}

		if !hasTCP || !hasUDP || !hasSustained {
			t.Fatalf(
				"%s throughput phases must include TCP, UDP, and >=60s sustained (got tcp=%t udp=%t sustained=%t)",
				id,
				hasTCP,
				hasUDP,
				hasSustained,
			)
		}
	}
}

func assertUncappedThroughputSpec(
	t *testing.T,
	testID string,
	phaseName string,
	spec runner.ThroughputSpec,
	driver runner.ThroughputDriver,
) {
	t.Helper()

	if spec.Protocol == "tcp" && spec.Bitrate != "" {
		t.Errorf(
			"%s (%s) TCP bitrate = %q, want uncapped empty string",
			testID,
			phaseName,
			spec.Bitrate,
		)
	}

	if spec.Protocol == "udp" && spec.Bitrate != "0" {
		t.Errorf("%s (%s) UDP bitrate = %q, want uncapped \"0\"", testID, phaseName, spec.Bitrate)
	}

	if spec.Protocol == "udp" && spec.ParallelStreams <= 0 && driver == nil {
		t.Errorf(
			"%s (%s) UDP throughput must set ParallelStreams > 0 or a custom Driver (e.g. UDPGSOThroughputDriver)",
			testID,
			phaseName,
		)
	}
}
