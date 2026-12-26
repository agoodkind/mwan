package networkload_test

// OpenFlow semantic validation tests verify that both networkload.LoadOVS and
// networkjson.Decode reject unknown port references, missing protocol
// prerequisites, and duplicate flow matches while allowing reserved ports and
// mutually exclusive health conditions.
//
// Example:
//
//	Input:  OVS document matching tp-dst without a TCP, UDP, or SCTP protocol
//	Output: LoadOVS and Decode both reject the document with a prerequisite error

import (
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestOVSOpenFlowSemanticsRejection(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs-openflow.json")
	matchAnchor := `"match": {"in-port": "mwan-of-in", "protocol": "ipv6"}`
	actionAnchor := `"action": [{"id": 1, "group": 17}]`

	cases := []struct {
		name     string
		document []byte
		want     string
	}{
		{
			name: "unknown in-port",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "ghost0", "protocol": "ipv6"}`,
			),
			want: "unknown OVS port",
		},
		{
			name: "unknown flow output port",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "output": "ghost0"}]`,
			),
			want: "unknown OVS port",
		},
		{
			name: "unknown bucket output port",
			document: replaceOnce(
				t,
				base,
				`{"id": 0, "action": [{"id": 1, "output": "mwan-of-b"}]}`,
				`{"id": 0, "action": [{"id": 1, "output": "ghost0"}]}`,
			),
			want: "unknown OVS port",
		},
		{
			name: "unknown resubmit in-port",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "resubmit": {"in-port": "ghost0", "table": 1}}]`,
			),
			want: "unknown OVS port",
		},
		{
			name: "ipv4-src without ipv4 protocol",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "mwan-of-in", "ipv4-src": "192.0.2.0/24"}`,
			),
			want: "required protocol match",
		},
		{
			name: "ipv6-dst without ipv6 protocol",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "mwan-of-in", "ipv6-dst": "2001:db8::/32"}`,
			),
			want: "required protocol match",
		},
		{
			name: "tp-dst without transport protocol",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "mwan-of-in", "protocol": "ip", "tp-dst": 443}`,
			),
			want: "required protocol match",
		},
		{
			name: "icmp-type without icmp protocol",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "mwan-of-in", "protocol": "ip", "icmp-type": 8}`,
			),
			want: "required protocol match",
		},
		{
			name: "arp-op without arp protocol",
			document: replaceOnce(
				t,
				base,
				matchAnchor,
				`"match": {"in-port": "mwan-of-in", "arp-op": 1}`,
			),
			want: "required protocol match",
		},
		{
			name: "set-field ipv4-src without ipv4 match",
			document: replaceOnce(
				t,
				base,
				actionAnchor,
				`"action": [{"id": 1, "set-field": {"ipv4-src": "192.0.2.1"}}]`,
			),
			want: "required protocol match",
		},
		{
			name: "duplicate table priority match",
			document: replaceOnce(
				t,
				base,
				`"name": "forward-ipv6",`,
				`"name": "duplicate-v4", "table": 1, "priority": 100, `+
					`"match": {"in-port": "mwan-of-in", "protocol": "ip"}, `+
					`"action": [{"id": 1, "drop": {}}]}, {"name": "forward-ipv6",`,
			),
			want: "identical tables, priorities, and matches",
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
				); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("LoadOVS(%s) error = %v, want %q", tc.name, err, tc.want)
				}

				if _, err := networkjson.Decode(tc.document); err == nil ||
					!strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Decode(%s) error = %v, want %q", tc.name, err, tc.want)
				}
			},
		)
	}
}

func TestOVSOpenFlowSemanticsAllowsLocalPortAndMutuallyExclusiveConditions(t *testing.T) {
	t.Parallel()

	const schema = "../yangpub/schema"
	base := readFile(t, "testdata/ovs-health.json")
	document := replaceOnce(
		t,
		base,
		`"action": [{"id": 1, "group": 1}]`,
		`"match": {"protocol": "ip"}, "action": [{"id": 1, "output": "LOCAL"}]`,
	)
	document = replaceOnce(
		t,
		document,
		`"flow": [{`,
		`"flow": [{"name": "fallback-uplink", "priority": 100, `+
			`"condition": {"family": "any", "unhealthy-connection": "uplink-a"}, `+
			`"match": {"protocol": "ip"}, `+
			`"action": [{"id": 1, "drop": {}}]}, {`,
	)

	if _, err := networkload.LoadOVS(writeDocument(t, document), schema); err != nil {
		t.Fatalf("LoadOVS rejected valid document: %v", err)
	}

	if _, err := networkjson.Decode(document); err != nil {
		t.Fatalf("Decode rejected valid document: %v", err)
	}
}
