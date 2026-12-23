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

	flow := loaded.OpenFlow.Flows[0]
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
