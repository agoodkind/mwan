package networkload_test

// Typed OpenFlow schema tests verify that libyang and networkjson accept every
// typed match field and action choice while rejecting the removed free-text
// list format and invalid typed values.
//
// Example:
//
//	Input:  OVS document with removed free-text action name and argument fields
//	Output: LoadOVS and Decode reject the document with schema or validation errors

import (
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestTypedOpenFlowYANGValidation(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	document := []byte(
		`{
		"ietf-interfaces:interfaces": {
			"interface": [
				{
					"name": "wan0",
					"type": "iana-if-type:other",
					"goodkind-mwan-steering:connection-id": "uplink-a",
					"goodkind-mwan-steering:owner": "mwan",
					"goodkind-mwan-steering:link": {"mtu": 1500},
					"goodkind-mwan-steering:wan": {"name": "provider-a"},
					"ietf-ip:ipv4": {
						"enabled": true,
						"goodkind-mwan-steering:dhcp": true,
						"goodkind-mwan-steering:route-metric": 100
					}
				},
				{
					"name": "lan0",
					"type": "iana-if-type:other"
				}
			],
			"goodkind-mwan-steering:dataplane": "ovs",
			"goodkind-mwan-steering:ovs": {
				"database-socket": "/run/openvswitch/db.sock",
				"bridge": "br-typed",
				"datapath-type": "netdev",
				"port": [
					{"name": "wan0", "type": "system"},
					{"name": "lan0", "type": "system"}
				],
				"openflow": {
					"socket": "/run/openvswitch/br-typed.mgmt",
					"group": [
						{
							"id": 1,
							"type": "select",
							"bucket": [
								{
									"id": 1,
									"weight": 100,
									"action": [
										{
											"id": 1,
											"push-vlan": {
												"vlan-id": 200,
												"ethertype": "0x88a8"
											}
										},
										{
											"id": 2,
											"set-eth-dst": "${ipv4-next-hop-mac:uplink-a}"
										},
										{"id": 3, "output": "wan0"}
									]
								}
							]
						}
					],
					"flow": [
						{
							"name": "full-match-and-actions",
							"table": 0,
							"priority": 200,
							"match": {
								"in-port": "lan0",
								"protocol": "tcp",
								"vlan-id": 100,
								"eth-src": "02:00:00:00:00:01",
								"eth-src-mask": "ff:ff:ff:00:00:00",
								"ipv4-src": "10.0.0.0/24",
								"ipv4-dst": "${dhcpv4:uplink-a}",
								"ip-dscp": 46,
								"tp-dst": 443,
								"ct-state": {"trk": true, "new": true},
								"ct-mark": 3,
								"ct-mark-mask": 15,
								"ct-zone": 10,
								"tunnel-id": "42",
								"metadata": "7",
								"register": [{"index": 0, "value": 1, "mask": 1}]
							},
							"action": [
								{"id": 1, "strip-vlan": {}},
								{"id": 2, "dec-ttl": {}},
								{
									"id": 3,
									"check-pkt-larger": {
										"bytes": "${link-mtu:wan0}",
										"register": 1,
										"bit": 0
									}
								},
								{
									"id": 4,
									"ct": {
										"commit": true,
										"zone": 10,
										"nat": {
											"direction": "src",
											"address": "${dhcpv4:uplink-a}",
											"port-min": 1024,
											"port-max": 65535
										},
										"exec": [
											{
												"id": 1,
												"set-field": {"ct-mark": {"value": 1}}
											}
										]
									}
								},
								{
									"id": 5,
									"clone": {"action": [{"id": 1, "output": "lan0"}]}
								},
								{
									"id": 6,
									"learn": {
										"table": 20,
										"priority": 100,
										"idle-timeout": 60,
										"cookie": "16",
										"delete-learned": true,
										"match": [
											{
												"id": 1,
												"field": "eth-dst",
												"from-field": "eth-src"
											}
										],
										"load": [{"id": 1, "field": "reg0", "value": "1"}],
										"output-field": "in-port"
									}
								},
								{"id": 7, "set-queue": 2},
								{"id": 8, "controller": {"max-len": 128}},
								{"id": 9, "resubmit": {"table": 5}},
								{"id": 10, "goto-table": 6}
							]
						},
						{
							"name": "drop-rule",
							"table": 6,
							"priority": 10,
							"action": [{"id": 1, "drop": {}}]
						}
					]
				}
			}
		}
	}`,
	)

	loaded, err := networkload.LoadOVS(writeDocument(t, document), schema)
	if err != nil {
		t.Fatalf("LoadOVS failed: %v", err)
	}

	flow := findOVSFlow(t, loaded.OpenFlow.Flows, "full-match-and-actions")
	if flow.Match.Protocol != ovsconfig.ProtocolTCP || *flow.Match.VLANID != 100 ||
		*flow.Match.TunnelID != 42 || *flow.Match.Metadata != 7 {
		t.Fatalf("unexpected decoded match: %+v", flow.Match)
	}

	if flow.Actions[2].CheckPktLarger.Bytes.Bytes != 1514 {
		t.Fatalf(
			"check-pkt-larger bytes = %d, want 1514",
			flow.Actions[2].CheckPktLarger.Bytes.Bytes,
		)
	}

	bucketPush := loaded.OpenFlow.Groups[0].Buckets[0].Actions[0].PushVLAN
	if bucketPush.VLANID != 200 || bucketPush.EtherType != ovsconfig.VLANEtherType8021A {
		t.Fatalf("unexpected decoded push-vlan: %+v", bucketPush)
	}
}

func TestTypedOpenFlowRejectsRemovedFreeTextAndInvalidValues(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs-openflow.json")
	matchAnchor := `"match": {"in-port": "mwan-of-in", "protocol": "ipv6"}`
	actionAnchor := `"action": [{"id": 1, "group": 17}]`

	cases := []struct {
		name       string
		document   []byte
		decodeWant string
	}{
		{
			name: "removed free-text match list",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": [{"field": "in_port", "value": "mwan-of-in"}]`,
			),
			decodeWant: "cannot unmarshal array",
		},
		{
			name: "removed free-text action name and argument",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "name": "output", "argument": "mwan-of-a"}]`,
			),
			decodeWant: "exactly one operation",
		},
		{
			name: "vlan-id zero",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "mwan-of-in", "vlan-id": 0}`,
			),
			decodeWant: "1..4094",
		},
		{
			name: "vlan-id above 4094",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "mwan-of-in", "vlan-id": 4095}`,
			),
			decodeWant: "1..4094",
		},
		{
			name:       "empty ct-state",
			document:   replaceOnce(t, base, matchAnchor, `"match": {"ct-state": {}}`),
			decodeWant: "ct-state",
		},
		{
			name: "unsupported push-vlan ethertype",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "push-vlan": {"vlan-id": 200, "ethertype": "0x0800"}}]`,
			),
			decodeWant: "ethertype",
		},
		{
			name: "action with two operations",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "output": "mwan-of-a", "drop": {}}]`,
			),
			decodeWant: "exactly one operation",
		},
		{
			name: "ct force without commit",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "ct": {"force": true, "zone": 1}}]`,
			),
			decodeWant: "ct action",
		},
		{
			name:       "resubmit missing in-port and table",
			document:   replaceOnce(t, base, actionAnchor, `"action": [{"id": 1, "resubmit": {}}]`),
			decodeWant: "resubmit",
		},
		{
			name: "ct exec with non-set-field action",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "ct": {"commit": true, `+
					`"exec": [{"id": 1, "output": "mwan-of-a"}]}}]`,
			),
			decodeWant: "ct action",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				if _, err := networkload.LoadOVS(
					writeDocument(t, tc.document),
					schema,
				); err == nil {
					t.Fatalf("LoadOVS(%s) succeeded, want error", tc.name)
				}

				_, decodeErr := networkjson.Decode(tc.document)
				if decodeErr == nil {
					t.Fatalf("networkjson.Decode(%s) succeeded, want error", tc.name)
				}

				if !strings.Contains(decodeErr.Error(), tc.decodeWant) {
					t.Fatalf(
						"networkjson.Decode(%s) error = %v, want substring %q",
						tc.name,
						decodeErr,
						tc.decodeWant,
					)
				}
			},
		)
	}
}

func TestLoadOVSNAT64ValidAndInvalid(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"

	validDoc := []byte(
		`{
		"ietf-interfaces:interfaces": {
			"interface": [
				{
					"name": "wan0",
					"type": "iana-if-type:other",
					"goodkind-mwan-steering:connection-id": "uplink-a",
					"goodkind-mwan-steering:owner": "mwan",
					"goodkind-mwan-steering:link": {"mtu": 1500},
					"goodkind-mwan-steering:wan": {"name": "provider-a"},
					"ietf-ip:ipv4": {
						"enabled": true,
						"goodkind-mwan-steering:dhcp": true,
						"goodkind-mwan-steering:route-metric": 100
					}
				},
				{"name": "lan0", "type": "iana-if-type:other"}
			],
			"goodkind-mwan-steering:dataplane": "ovs",
			"goodkind-mwan-steering:ovs": {
				"database-socket": "/run/openvswitch/db.sock",
				"bridge": "br-typed",
				"datapath-type": "netdev",
				"port": [
					{"name": "lan0", "type": "system"},
					{"name": "wan0", "type": "system"}
				],
				"openflow": {
					"socket": "/run/openvswitch/br-typed.mgmt",
					"flow": [
						{
							"name": "nat64-bib",
							"table": 0,
							"priority": 200,
							"match": {
								"in-port": "lan0",
								"protocol": "ipv6",
								"ipv6-dst": "64:ff9b::/96"
							},
							"action": [
								{
									"id": 1,
									"nat64": {
										"mode": "bib",
										"direction": "6to4",
										"prefix": "64:ff9b::/96",
										"zone": 11,
										"pool-start": "203.0.113.10",
										"pool-end": "203.0.113.10",
										"port-min": 40000,
										"port-max": 49999
									}
								},
								{"id": 2, "output": "wan0"}
							]
						}
					]
				}
			}
		}
	}`,
	)

	cfg, err := networkload.LoadOVS(writeDocument(t, validDoc), schema)
	if err != nil {
		t.Fatalf("LoadOVS(valid nat64) failed: %v", err)
	}

	got := cfg.OpenFlow.Flows[0].Actions[0].NAT64
	if got == nil || got.Mode != ovsconfig.NAT64ModeBIB || got.Prefix != "64:ff9b::/96" {
		t.Fatalf("decoded NAT64 action = %+v, want bib 64:ff9b::/96", got)
	}

	invalidDoc := replaceOnce(t, validDoc, `"prefix": "64:ff9b::/96"`, `"prefix": "64:ff9b::/64"`)
	if _, err := networkjson.Decode(invalidDoc); err == nil {
		t.Fatal("networkjson.Decode(nat64 /64 prefix) succeeded, want error")
	}

	missingPortDoc := replaceOnce(t, validDoc, `"port-min": 40000,`, ``)
	missingPortDoc = replaceOnce(t, missingPortDoc, `"port-max": 49999`, ``)
	if _, err := networkload.LoadOVS(writeDocument(t, missingPortDoc), schema); err == nil {
		t.Fatal("LoadOVS(nat64 bib without port-min) succeeded, want YANG error")
	}

	kernelDoc := replaceOnce(
		t,
		validDoc,
		`"goodkind-mwan-steering:dataplane": "ovs"`,
		`"goodkind-mwan-steering:dataplane": "kernel"`,
	)
	if _, err := networkload.LoadOVS(writeDocument(t, kernelDoc), schema); err == nil {
		t.Fatal("LoadOVS(kernel dataplane with ovs nat64) succeeded, want YANG error")
	}
}

func TestForEachRouteYANGAndJSONValidation(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	document := []byte(
		`{
		"ietf-interfaces:interfaces": {
			"interface": [
				{
					"name": "wan0",
					"type": "iana-if-type:other",
					"goodkind-mwan-steering:connection-id": "uplink-a",
					"goodkind-mwan-steering:owner": "mwan",
					"goodkind-mwan-steering:wan": {"name": "provider-a"},
					"ietf-ip:ipv4": {
						"enabled": true,
						"goodkind-mwan-steering:dhcp": true,
						"goodkind-mwan-steering:route-metric": 100
					}
				},
				{
					"name": "lan0",
					"type": "iana-if-type:other"
				}
			],
			"goodkind-mwan-steering:dataplane": "ovs",
			"goodkind-mwan-steering:ovs": {
				"database-socket": "/run/openvswitch/db.sock",
				"bridge": "br-route",
				"datapath-type": "netdev",
				"port": [
					{"name": "wan0", "type": "system"},
					{"name": "lan0", "type": "system"}
				],
				"openflow": {
					"socket": "/run/openvswitch/br-route.mgmt",
					"flow": [
						{
							"name": "v4-route-forward",
							"table": 0,
							"priority": 200,
							"for-each-route": {
								"family": "ipv4",
								"community": "65000:101"
							},
							"match": {
								"in-port": "wan0",
								"protocol": "ip",
								"ipv4-dst": "${route-prefix}"
							},
							"action": [
								{"id": 1, "set-eth-dst": "${route-next-hop-mac}"},
								{"id": 2, "output": "lan0"}
							]
						},
						{
							"name": "v4-inbound-dnat",
							"table": 0,
							"priority": 210,
							"for-each-route": {
								"family": "ipv4",
								"community": "65000:201"
							},
							"match": {
								"in-port": "wan0",
								"protocol": "ip",
								"ipv4-dst": "${dhcpv4:uplink-a}"
							},
							"action": [
								{
									"id": 1,
									"ct": {
										"commit": true,
										"zone": 10,
										"nat": {
											"direction": "dst",
											"address": "${route-addr}"
										}
									}
								},
								{"id": 2, "set-eth-dst": "${route-next-hop-mac}"},
								{"id": 3, "output": "lan0"}
							]
						},
						{
							"name": "v6-route-forward",
							"table": 0,
							"priority": 200,
							"for-each-route": {
								"family": "ipv6",
								"large-community": "4200000001:100:200"
							},
							"match": {
								"in-port": "wan0",
								"protocol": "ipv6",
								"ipv6-dst": "${route-prefix}"
							},
							"action": [
								{"id": 1, "set-eth-dst": "${route-next-hop-mac}"},
								{"id": 2, "output": "lan0"}
							]
						}
					]
				}
			}
		}
	}`,
	)

	loaded, err := networkload.LoadOVS(writeDocument(t, document), schema)
	if err != nil {
		t.Fatalf("LoadOVS failed for valid for-each-route config: %v", err)
	}

	if len(loaded.OpenFlow.Flows) != 3 {
		t.Fatalf("flow count = %d, want 3", len(loaded.OpenFlow.Flows))
	}

	v4Flow := findOVSFlow(t, loaded.OpenFlow.Flows, "v4-route-forward")
	if v4Flow.ForEachRoute == nil ||
		v4Flow.ForEachRoute.Family != ovsconfig.RouteFamilyIPv4 ||
		v4Flow.ForEachRoute.Community != "65000:101" {
		t.Fatalf("unexpected v4 for-each-route: %+v", v4Flow.ForEachRoute)
	}

	v6Flow := findOVSFlow(t, loaded.OpenFlow.Flows, "v6-route-forward")
	if v6Flow.ForEachRoute == nil ||
		v6Flow.ForEachRoute.Family != ovsconfig.RouteFamilyIPv6 ||
		v6Flow.ForEachRoute.LargeCommunity != "4200000001:100:200" {
		t.Fatalf("unexpected v6 for-each-route: %+v", v6Flow.ForEachRoute)
	}
}

func TestForEachRouteRejectsInvalidConfigs(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	base := []byte(
		`{
		"ietf-interfaces:interfaces": {
			"interface": [
				{
					"name": "wan0",
					"type": "iana-if-type:other",
					"goodkind-mwan-steering:connection-id": "uplink-a",
					"goodkind-mwan-steering:owner": "mwan",
					"goodkind-mwan-steering:wan": {"name": "provider-a"},
					"ietf-ip:ipv4": {
						"enabled": true,
						"goodkind-mwan-steering:dhcp": true,
						"goodkind-mwan-steering:route-metric": 100
					}
				},
				{
					"name": "lan0",
					"type": "iana-if-type:other"
				}
			],
			"goodkind-mwan-steering:dataplane": "ovs",
			"goodkind-mwan-steering:ovs": {
				"database-socket": "/run/openvswitch/db.sock",
				"bridge": "br-route",
				"datapath-type": "netdev",
				"port": [
					{"name": "wan0", "type": "system"},
					{"name": "lan0", "type": "system"}
				],
				"openflow": {
					"socket": "/run/openvswitch/br-route.mgmt",
					"group": [
						{
							"id": 1,
							"type": "select",
							"bucket": [
								{
									"id": 1,
									"weight": 100,
									"action": [{"id": 1, "output": "wan0"}]
								}
							]
						}
					],
					"flow": [
						{
							"name": "template-flow",
							"table": 0,
							"priority": 200,
							"for-each-route": {
								"family": "ipv4",
								"community": "65000:101"
							},
							"match": {
								"in-port": "wan0",
								"protocol": "ip",
								"ipv4-dst": "${route-prefix}"
							},
							"action": [
								{"id": 1, "set-eth-dst": "${route-next-hop-mac}"},
								{"id": 2, "output": "lan0"}
							]
						}
					]
				}
			}
		}
	}`,
	)

	cases := []struct {
		name       string
		document   []byte
		decodeWant string
	}{
		{
			name: "both community and large-community",
			document: replaceOnce(
				t,
				base,
				`"community": "65000:101"`,
				`"community": "65000:101", "large-community": "4200000001:1:2"`,
			),
			decodeWant: "at most one of community or large-community",
		},
		{
			name: "invalid community overflow",
			document: replaceOnce(
				t,
				base,
				`"community": "65000:101"`,
				`"community": "70000:101"`,
			),
			decodeWant: "canonical ASN:value",
		},
		{
			name: "invalid large-community leading zero",
			document: replaceOnce(
				t,
				base,
				`"community": "65000:101"`,
				`"large-community": "01:2:3"`,
			),
			decodeWant: "canonical global:data1:data2",
		},
		{
			name: "route-prefix on plain flow",
			document: replaceOnce(
				t,
				base,
				`"for-each-route": {
								"family": "ipv4",
								"community": "65000:101"
							},`,
				``,
			),
			decodeWant: "requires flow for-each-route",
		},
		{
			name: "route-next-hop-mac on group bucket",
			document: replaceOnce(
				t,
				base,
				`"action": [{"id": 1, "output": "wan0"}]`,
				`"action": [{"id": 1, "set-eth-dst": "${route-next-hop-mac}"}, {"id": 2, "output": "wan0"}]`,
			),
			decodeWant: "requires flow for-each-route",
		},
		{
			name:       "ipv6 for-each-route with ipv4-dst route-prefix",
			document:   replaceOnce(t, base, `"family": "ipv4"`, `"family": "ipv6"`),
			decodeWant: "does not match for-each-route family",
		},
		{
			name: "ipv4 for-each-route with ipv6-dst route-addr",
			document: replaceOnce(
				t,
				base,
				`"protocol": "ip",
								"ipv4-dst": "${route-prefix}"`,
				`"protocol": "ipv6",
								"ipv6-dst": "${route-addr}"`,
			),
			decodeWant: "does not match for-each-route family",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				if _, err := networkload.LoadOVS(
					writeDocument(t, tc.document),
					schema,
				); err == nil {
					t.Fatalf("LoadOVS(%s) succeeded, want error", tc.name)
				}

				_, decodeErr := networkjson.Decode(tc.document)
				if decodeErr == nil {
					t.Fatalf("networkjson.Decode(%s) succeeded, want error", tc.name)
				}

				if !strings.Contains(decodeErr.Error(), tc.decodeWant) {
					t.Fatalf(
						"networkjson.Decode(%s) error = %v, want substring %q",
						tc.name,
						decodeErr,
						tc.decodeWant,
					)
				}
			},
		)
	}
}
