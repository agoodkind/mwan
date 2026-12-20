package networkjson_test

// These tests decode Linux VXLAN transport options. Two tunnels can share
// endpoints if their VNIs or destination ports differ. Changing only the
// source port range still conflicts with the same receiver.

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/firewall"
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
	const internal = `{ "name": "enmwanbr0", "type": "iana-if-type:other" }`
	const underlay = `{ "name": "enunderlay0", "type": "iana-if-type:other" }`
	const management = `{ "name": "enmgmt0", "type": "iana-if-type:other" }`
	const vxlanPort = `"name":"destination-port","value":"4789"`
	const testPort = `"name":"destination-port","value":"8472"`
	const ruleHeader = `iifname "enunderlay0" meta nfproto ipv4 meta l4proto `
	const endpoints = ` ip saddr 198.51.100.1/32 ip daddr 192.0.2.130/32`

	document := replaceVXLANInput(
		t,
		vxlanDocument(t),
		internal,
		internal+","+underlay+","+management,
	)
	document = replaceVXLANInput(t, document, `"underlay":"enatt0"`, `"underlay":"enunderlay0"`)
	document = replaceVXLANInput(t, document, vxlanPort, testPort)
	document = replaceVXLANInput(
		t,
		document,
		`"interface": [`,
		`"goodkind-mwan-steering:dataplane":"ovs","goodkind-mwan-steering:ovs":{
		"database-socket":"/run/openvswitch/db.sock","startup-timeout-millis":1000,
		"status-poll-millis":50,"port-retry-max-millis":300000,
		"bridge":"br-mwan","datapath-type":"system","port":[{"name":"enatt0","type":"system"}]},
		"interface": [`,
	)
	document = replaceVXLANInput(
		t,
		document,
		`"health":{"probe-timeout":2000}`,
		`"health":{"probe-timeout":2000},"firewall":{"management-interface":"enmgmt0",
		"management-service":[{"protocol":"tcp","port":22}]}`,
	)

	loaded, err := networkjson.Decode([]byte(document))
	if err != nil {
		t.Fatal(err)
	}

	index := slices.IndexFunc(
		loaded.Connections,
		func(connection interfaceintent.Connection) bool {
			return connection.Name == "vxlan0"
		},
	)
	if index == -1 {
		t.Fatal("decoded configuration omitted the VXLAN connection")
	}

	tunnel := loaded.Connections[index].Link.Tunnel
	if tunnel.Protocol != interfaceintent.TunnelProtocolVXLAN || tunnel.VXLAN == nil ||
		*tunnel.VXLAN != (interfaceintent.VXLAN{
			VNI:             0,
			SourcePortMin:   49152,
			SourcePortMax:   49153,
			DestinationPort: 8472,
			TOS:             2,
		}) {
		t.Fatalf("decoded VXLAN settings changed: %+v", tunnel)
	}

	wantPermit := firewall.TransportPermit{
		InputInterface:  "enunderlay0",
		Family:          firewall.IPv4,
		Source:          netip.MustParsePrefix("198.51.100.1/32"),
		Destination:     netip.MustParsePrefix("192.0.2.130/32"),
		Protocol:        "udp",
		SourcePort:      0,
		DestinationPort: 8472,
	}
	wantRule := ruleHeader + "udp" + endpoints + " udp dport 8472 accept"
	requireUnderlayPermit(t, loaded.Firewall, wantPermit, wantRule)

	t.Run(
		"6in4",
		func(t *testing.T) {
			sit := replaceVXLANInput(t, document, `"protocol":"vxlan"`, `"protocol":"6in4"`)
			settings := strings.Replace(vxlanSettings, vxlanPort, testPort, 1)
			sit = replaceVXLANInput(t, sit, settings, "")
			loaded, err := networkjson.Decode([]byte(sit))
			if err != nil {
				t.Fatal(err)
			}

			wantSIT := wantPermit
			wantSIT.Protocol = firewall.ProtocolIPv6InIPv4
			wantSIT.DestinationPort = 0
			requireUnderlayPermit(t, loaded.Firewall, wantSIT, ruleHeader+"41"+endpoints+" accept")
		},
	)

	t.Run(
		"missing underlay",
		func(t *testing.T) {
			missing := replaceVXLANInput(t, document, underlay+`,`, "")
			if _, err := networkjson.Decode([]byte(missing)); err == nil ||
				!strings.Contains(err.Error(), "tunnel underlay enunderlay0 is not declared") {
				t.Fatalf("Decode error = %v, want undeclared underlay", err)
			}

			path := filepath.Join(t.TempDir(), "network.json")
			if err := os.WriteFile(path, []byte(missing), 0o600); err != nil {
				t.Fatal(err)
			}

			bootstrap, err := networkjson.LoadBaseline(path)
			if err != nil || bootstrap == nil {
				t.Fatalf("LoadBaseline = %+v, %v", bootstrap, err)
			}

			for _, permit := range bootstrap.LocalPermits {
				if permit.InputInterface == wantPermit.InputInterface {
					t.Fatalf("LoadBaseline allowed unvalidated tunnel ingress: %+v", permit)
				}
			}
		},
	)
}

func requireUnderlayPermit(
	t *testing.T,
	config firewall.Config,
	want firewall.TransportPermit,
	wantRule string,
) {
	t.Helper()
	baseline := config.HostBaseline
	if baseline == nil || !slices.Contains(baseline.LocalPermits, want) {
		t.Fatalf("host firewall baseline = %+v, want permit %+v", baseline, want)
	}

	if slices.Contains(baseline.ProviderInterfaces, want.InputInterface) {
		t.Fatalf("host firewall baseline treats %s as a provider", want.InputInterface)
	}

	compiled, err := config.Ruleset()
	if err != nil {
		t.Fatal(err)
	}

	var accepts []string

	for _, chain := range compiled.Chains {
		if chain.Hook != "input" {
			continue
		}

		if chain.Policy != "drop" {
			t.Fatalf("input policy = %q, want drop", chain.Policy)
		}

		for _, rule := range chain.Rules {
			if rule.Interface == want.InputInterface && rule.Action == firewall.ActionAccept {
				accepts = append(accepts, rule.Expression)
			}
		}
	}

	if !slices.Equal(accepts, []string{wantRule}) {
		t.Fatalf("underlay input accepts = %q, want only %q", accepts, wantRule)
	}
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
