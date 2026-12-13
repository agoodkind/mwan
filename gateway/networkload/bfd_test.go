package networkload_test

import (
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/internal/bfd"
	"goodkind.io/mwan/gateway/internal/bgpsession"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/networkload"
)

func TestOVSPortBFD(t *testing.T) {
	schema := loadEmbedded(t)
	base := readFile(t, "testdata/ovs-health.json")
	const port = `"name": "wan0", "type": "system"`
	const tunnel = `"name":"vxa", "type":"vxlan", "options":[{"name":"remote_ip","value":"192.0.2.2"}]`
	const enabled = `"bfd":{"connection":"uplink-a","min-tx-millis":100,"min-rx-millis":300,"multiplier":3}`
	document := replaceOnce(t, base, port, tunnel+","+enabled)
	document = replaceOnce(t, document, `"argument": "wan0"`, `"argument": "vxa"`)
	loaded, err := networkload.ValidateAndDecode(document, schema)
	if err != nil {
		t.Fatal(err)
	}

	want := ovsconfig.BFD{
		Connection: "uplink-a",
		Timers:     bfd.Timers{MinTxMillis: 100, MinRxMillis: 300, Multiplier: 3},
	}
	if actual := loaded.OVS.Ports[0].BFD; actual == nil || *actual != want {
		t.Fatalf("loaded BFD = %+v, want %+v", actual, want)
	}

	tests := []struct{ name, old, replacement, want string }{
		{"missing WAN", enabled, `"bfd":{}`, "connection"},
		{"unknown WAN", enabled, `"bfd":{"connection":"wan0"}`, `OVS port "vxa" BFD`},
		{"probe disabled", `"enabled": true`, `"enabled": false`, `OVS port "vxa" BFD`},
		{"zero interval", `"min-rx-millis":300`, `"min-rx-millis":0`, "out of the allowed range"},
		{
			"overflow",
			`"min-tx-millis":100`,
			`"min-tx-millis":2147483648`,
			"out of the allowed range",
		},
		{"zero multiplier", `"multiplier":3`, `"multiplier":0`, "out of the allowed range"},
		{
			"two ports",
			enabled,
			enabled + `},{"name":"other","type":"system",` + enabled,
			"connection",
		},
	}
	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				invalid := replaceOnce(t, document, tc.old, tc.replacement)
				if _, err := networkload.ValidateAndDecode(invalid, schema); err == nil ||
					!strings.Contains(err.Error(), tc.want) {
					t.Fatalf("BFD error = %v, want %q", err, tc.want)
				}
			},
		)
	}

	withoutRules := replaceOnce(
		t,
		readFile(t, "testdata/ovs.json"),
		`"name": "p0"`,
		`"name": "p0",`+enabled,
	)
	if _, err := networkload.ValidateAndDecode(withoutRules, schema); err == nil ||
		!strings.Contains(err.Error(), "OVS port BFD requires OpenFlow") {
		t.Fatalf("BFD without OpenFlow error = %v", err)
	}
}

func TestBGPBFD(t *testing.T) {
	schema := loadEmbedded(t)
	base := readFile(t, "../yang/instances/network-bgp-direct.json")
	const metric = `"route-metric": 300,`
	const enabled = `"bfd":{"min-tx-millis":100,"min-rx-millis":300,"multiplier":3}`
	document := replaceOnce(t, base, metric, metric+enabled+",")
	loaded, err := networkload.ValidateAndDecode(document, schema)
	if err != nil {
		t.Fatal(err)
	}

	session := loaded.WAN["transit-a"].BGPSessions[0].Session
	want := bgpsession.BFD{MinTxMillis: 100, MinRxMillis: 300, Multiplier: 3}
	if session.BFD == nil || *session.BFD != want ||
		loaded.WAN["transit-b"].BGPSessions[0].Session.BFD != nil {
		t.Fatalf("unexpected BFD settings for transit-a and transit-b: %+v", loaded.WAN)
	}

	copySession, err := bgpsession.Validated(session)
	if err != nil {
		t.Fatal(err)
	}

	copySession.BFD.MinTxMillis = 4294968
	if session.BFD.MinTxMillis != 100 {
		t.Fatal("validating a BGP session retained a pointer to the source BFD settings")
	}

	if _, err := bgpsession.Validated(copySession); err == nil {
		t.Fatal("BGP accepted a BFD interval that overflows the microsecond field")
	}

	for _, invalid := range []string{
		`"min-tx-millis":0`,
		`"min-rx-millis":4294968`,
		`"multiplier":256`,
	} {
		bad := replaceOnce(t, document, enabled, `"bfd":{`+invalid+`}`)
		if _, err := networkload.ValidateAndDecode(bad, schema); err == nil {
			t.Fatalf("accepted invalid BGP BFD field %s", invalid)
		}
	}
}

func TestBGPBFDListenerOwnership(t *testing.T) {
	schema := loadEmbedded(t)
	base := readFile(t, "../yang/instances/network-bgp-tunnel.json")
	const start = `"bgp-session": [`
	const extra = `{"name":"second","peer-address":"2001:db8:6::9","local-as":64512,
		"remote-as":64513,"keepalive":10,"hold":30,"route-metric":400,"bfd":{}},`
	one := replaceOnce(t, base, start, start+extra)
	loaded, err := networkload.ValidateAndDecode(one, schema)
	if err != nil {
		t.Fatal(err)
	}

	sessions := loaded.WAN["tunnel-6in4"].BGPSessions
	if len(sessions) != 2 || sessions[0].Session.BFD == nil || sessions[1].Session.BFD != nil {
		t.Fatalf("expected one BFD session alongside a plain BGP session, got %+v", sessions)
	}

	two := replaceOnce(t, one, `"name": "vps",`, `"name":"vps","bfd":{},`)
	if _, err := networkload.ValidateAndDecode(two, schema); err == nil ||
		!strings.Contains(err.Error(), "BFD listener ports") {
		t.Fatalf("two BFD sessions on one interface returned %v", err)
	}
}
