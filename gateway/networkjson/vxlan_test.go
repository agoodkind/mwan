package networkjson_test

// These tests decode Linux VXLAN transport options. Two tunnels can share
// endpoints if their VNIs or destination ports differ. Changing only the
// source port range still conflicts with the same receiver.

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/interfaceintent"
	"goodkind.io/mwan/gateway/networkjson"
)

const vxlanSettings = `"options":[{"name":"vni","value":"0"},{"name":"source-port-min","value":"49152"},{"name":"source-port-max","value":"49153"},{"name":"destination-port","value":"4789"},{"name":"tos","value":"2"}],`

func vxlanDocument(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("testdata/vxlan-min.json")
	if err != nil {
		t.Fatal(err)
	}

	return string(raw)
}

func replaceVXLANInput(t *testing.T, document, target, replacement string) string {
	t.Helper()
	if count := strings.Count(document, target); count != 1 {
		t.Fatalf("edit target %q occurs %d times, want 1", target, count)
	}

	return strings.Replace(document, target, replacement, 1)
}

func TestDecodeVXLANIdentity(t *testing.T) {
	const internal = `{ "name": "enmwanbr0", "type": "iana-if-type:other" }`

	for _, entry := range []struct {
		name      string
		protocol  string
		settings  string
		accepted  bool
		rejection string
	}{
		{
			name:      "duplicate",
			protocol:  "vxlan",
			settings:  vxlanSettings,
			accepted:  false,
			rejection: "configure the same tunnel",
		},
		{
			name:     "different-VNI",
			protocol: "vxlan",
			settings: replaceVXLANInput(
				t,
				vxlanSettings,
				`{"name":"vni","value":"0"}`,
				`{"name":"vni","value":"1"}`,
			),
			accepted:  true,
			rejection: "",
		},
		{
			name:     "different-source-range",
			protocol: "vxlan",
			settings: replaceVXLANInput(
				t,
				vxlanSettings,
				`{"name":"source-port-max","value":"49153"}`,
				`{"name":"source-port-max","value":"49154"}`,
			),
			accepted:  false,
			rejection: "share VXLAN receiver",
		},
		{
			name:     "different-destination-port",
			protocol: "vxlan",
			settings: replaceVXLANInput(
				t,
				vxlanSettings,
				`{"name":"destination-port","value":"4789"}`,
				`{"name":"destination-port","value":"4790"}`,
			),
			accepted:  true,
			rejection: "",
		},
		{name: "different-protocol", protocol: "6in4", settings: "", accepted: true, rejection: ""},
	} {
		t.Run(
			entry.name,
			func(t *testing.T) {
				second := fmt.Sprintf(
					`{"name":"vxlan-other","type":"iana-if-type:tunnel","goodkind-mwan-steering:connection-id":"vxlan-other",
"goodkind-mwan-steering:owner":"mwan","goodkind-mwan-steering:link":{"tunnel":{
"protocol":%q,%s"underlay":"enatt0","remote-address":"198.51.100.1","local-address":"192.0.2.130"}}}`,
					entry.protocol,
					entry.settings,
				)
				document := replaceVXLANInput(t, vxlanDocument(t), internal, second+","+internal)
				_, err := networkjson.Decode([]byte(document))
				if (err == nil) != entry.accepted {
					t.Fatalf(
						"tunnel identity acceptance=%v expected=%v error=%v",
						err == nil,
						entry.accepted,
						err,
					)
				}

				if !entry.accepted && !strings.Contains(err.Error(), entry.rejection) {
					t.Fatalf("duplicate identity failed for another reason: %v", err)
				}
			},
		)
	}
}

func TestDecodeVXLANTransport(t *testing.T) {
	loaded, err := networkjson.Decode([]byte(vxlanDocument(t)))
	if err != nil {
		t.Fatal(err)
	}

	for _, connection := range loaded.Connections {
		if connection.Name != "vxlan0" {
			continue
		}

		tunnel := connection.Link.Tunnel
		if tunnel.Protocol != interfaceintent.TunnelProtocolVXLAN || tunnel.VXLAN == nil ||
			*tunnel.VXLAN != (interfaceintent.VXLAN{
				VNI:             0,
				SourcePortMin:   49152,
				SourcePortMax:   49153,
				DestinationPort: 4789,
				TOS:             2,
			}) {
			t.Fatalf("decoded VXLAN settings changed: %+v", tunnel)
		}

		return
	}

	t.Fatal("decoded configuration omitted the VXLAN connection")
}

func TestDecodeVXLANRequiresNamedOptions(t *testing.T) {
	for _, entry := range []struct{ name, before, after string }{
		{"missing-options", vxlanSettings, ""},
		{"missing-vni", `{"name":"vni","value":"0"},`, ""},
		{"missing-source-min", `{"name":"source-port-min","value":"49152"},`, ""},
		{"missing-source-max", `{"name":"source-port-max","value":"49153"},`, ""},
		{
			"unsupported-fixed-source",
			`{"name":"source-port-min","value":"49152"},{"name":"source-port-max","value":"49153"},`,
			`{"name":"source-port","value":"49152"},`,
		},
		{"missing-destination-port", `{"name":"destination-port","value":"4789"},`, ""},
		{"missing-tos", `,{"name":"tos","value":"2"}`, ""},
		{"vni-overflow", `{"name":"vni","value":"0"}`, `{"name":"vni","value":"16777216"}`},
		{
			"zero-source-min",
			`{"name":"source-port-min","value":"49152"}`,
			`{"name":"source-port-min","value":"0"}`,
		},
		{
			"zero-source-max",
			`{"name":"source-port-max","value":"49153"}`,
			`{"name":"source-port-max","value":"0"}`,
		},
		{
			"equal-source-limits",
			`{"name":"source-port-max","value":"49153"}`,
			`{"name":"source-port-max","value":"49152"}`,
		},
		{
			"reversed-source-limits",
			`{"name":"source-port-min","value":"49152"}`,
			`{"name":"source-port-min","value":"49154"}`,
		},
		{
			"zero-destination-port",
			`{"name":"destination-port","value":"4789"}`,
			`{"name":"destination-port","value":"0"}`,
		},
		{
			"source-min-overflow",
			`{"name":"source-port-min","value":"49152"}`,
			`{"name":"source-port-min","value":"65536"}`,
		},
		{
			"source-max-overflow",
			`{"name":"source-port-max","value":"49153"}`,
			`{"name":"source-port-max","value":"65536"}`,
		},
		{"tos-overflow", `{"name":"tos","value":"2"}`, `{"name":"tos","value":"256"}`},
		{"SIT-options", `"protocol":"vxlan"`, `"protocol":"6in4"`},
	} {
		t.Run(
			entry.name,
			func(t *testing.T) {
				document := replaceVXLANInput(t, vxlanDocument(t), entry.before, entry.after)
				if _, err := networkjson.Decode([]byte(document)); err == nil {
					t.Fatal("decoder accepted invalid VXLAN settings")
				}
			},
		)
	}
}
