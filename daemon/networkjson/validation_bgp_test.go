package networkjson_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/networkjson"
)

func TestProviderBFDPermitsOnlyConfiguredPeers(t *testing.T) {
	const first = `"peer-address": "2001:db8:179:a::1"`
	const second = `"peer-address": "2001:db8:179:b::1"`

	compile := func(edits ...planEdit) []string {
		t.Helper()
		loaded := decodeBGPDocument(t, bgpDirectFixture, edits...)
		policy, err := firewall.Compile(loaded.Firewall)
		if err != nil {
			t.Fatal(err)
		}

		var rules []string

		for _, chain := range policy.Chains {
			for _, rule := range chain.Rules {
				if rule.Purpose == firewall.PurposeLocalPermit &&
					strings.HasPrefix(rule.Interface, "enbgp") {
					rules = append(rules, rule.Expression)
				}
			}
		}

		return rules
	}

	original := compile()
	updated := compile(
		planEdit{old: first, replacement: first + `, "bfd": {}`},
		planEdit{old: second, replacement: `"peer-address": "192.0.2.7", "bfd": {}`},
	)
	if len(updated) != len(original)+2 {
		t.Fatalf("provider permits before %v, after %v", original, updated)
	}

	for _, expected := range []string{
		`iifname "enbgp0" meta nfproto ipv6 meta l4proto udp ip6 saddr 2001:db8:179:a::1/128 ip6 daddr 2001:db8:179:a::2/128 udp dport 3784 accept`,
		`iifname "enbgp1" meta nfproto ipv4 meta l4proto udp ip saddr 192.0.2.7/32 udp dport 4784 accept`,
	} {
		if !slices.Contains(updated, expected) || slices.Contains(original, expected) {
			t.Fatalf(
				"expected %q only with BFD enabled, before %v, after %v",
				expected,
				original,
				updated,
			)
		}
	}
}

func requireCanonical(t *testing.T, input string, want string) {
	t.Helper()
	got, err := networkjson.Canonicalize([]byte(input))
	if err != nil {
		t.Fatalf("Canonicalize(%q): %v", input, err)
	}

	if string(got) != want {
		t.Fatalf("Canonicalize(%q) = %s, want %s", input, got, want)
	}
}

func jsonEscape(unit uint16) string {
	return fmt.Sprintf(`\`+"u%04x", unit)
}

func TestCanonicalizeIgnoresWhitespaceAndMemberOrder(t *testing.T) {
	want := `{"a":"value","b":[1,{"x":null,"y":true}],"c":{}}`

	for _, input := range []string{
		`{"b":[1,{"y":true,"x":null}],"a":"value","c":{}}`,
		"\n{ \"c\" : { } ,\n\t\"a\": \"value\",\r\n  \"b\": [ 1 , { \"x\": null, \"y\": true } ] }\n",
	} {
		requireCanonical(t, input, want)
	}
}

func TestCanonicalizeSortsMembersByDecodedName(t *testing.T) {
	requireCanonical(t, `{"b":1,"`+jsonEscape('a')+`":2,"C":3}`, `{"C":3,"a":2,"b":1}`)
}

func TestCanonicalizePreservesArrayOrder(t *testing.T) {
	requireCanonical(
		t,
		`[3, 1, 2, "b", "a", [{"z":1}, {"a":1}]]`,
		`[3,1,2,"b","a",[{"z":1},{"a":1}]]`,
	)
}

func TestCanonicalizePreservesNumberLiterals(t *testing.T) {
	requireCanonical(
		t,
		`{"n": [1.0, 1e2, 0, -0, 1E+2, 0.10, 18446744073709551616]}`,
		`{"n":[1.0,1e2,0,-0,1E+2,0.10,18446744073709551616]}`,
	)
}

func TestCanonicalizePreservesStringValues(t *testing.T) {
	escapedHTML := jsonEscape('<') + jsonEscape('&') + jsonEscape('>')
	lineSeparator := jsonEscape(0x2028)
	surrogatePair := jsonEscape(0xd83d) + jsonEscape(0xde00)
	input := `{"html":"<a href=\"x\">&amp;</a>","escaped":"` + escapedHTML + `",` +
		`"text":"café ☃ ` + lineSeparator + ` tab\t ` + surrogatePair + ` \\ \/"}`
	got, err := networkjson.Canonicalize([]byte(input))
	if err != nil {
		t.Fatalf("Canonicalize: %v", err)
	}

	var original map[string]string
	if err := json.Unmarshal([]byte(input), &original); err != nil {
		t.Fatalf("decode input: %v", err)
	}

	var canonical map[string]string
	if err := json.Unmarshal(got, &canonical); err != nil {
		t.Fatalf("decode output %s: %v", got, err)
	}

	if !reflect.DeepEqual(canonical, original) {
		t.Fatalf("string values differ:\ngot  %q\nwant %q", canonical, original)
	}
}

func requireCanonicalizeError(t *testing.T, input string, want string) {
	t.Helper()
	got, err := networkjson.Canonicalize([]byte(input))
	if err == nil || err.Error() != want {
		t.Fatalf("Canonicalize(%q) = %s, %v; want error %q", input, got, err, want)
	}
}

func TestCanonicalizeRejectsDuplicateMembers(t *testing.T) {
	for _, testCase := range []struct {
		input  string
		member string
	}{
		{input: `{"a":1,"a":1}`, member: "a"},
		{input: `{"outer":{"k":true,"k":false}}`, member: "k"},
		{input: `{"a":1,"` + jsonEscape('a') + `":2}`, member: "a"},
		{input: `[{"name":"x","name":"y"}]`, member: "name"},
	} {
		requireCanonicalizeError(
			t,
			testCase.input,
			`canonicalize: object member "`+testCase.member+`" appears more than once`,
		)
	}

	requireCanonical(t, `[{"a":1},{"a":2}]`, `[{"a":1},{"a":2}]`)
}

func TestCanonicalizeRejectsCaseVariantMembers(t *testing.T) {
	kelvinSign := "K"
	for _, testCase := range []struct {
		input  string
		first  string
		second string
	}{
		{
			input:  `{"destination":"x","Destination":"y"}`,
			first:  "destination",
			second: "Destination",
		},
		{input: `{"outer":{"Key":1,"kEY":2}}`, first: "Key", second: "kEY"},
		{input: `{"k":1,"` + kelvinSign + `":2}`, first: "k", second: kelvinSign},
	} {
		requireCanonicalizeError(
			t,
			testCase.input,
			`canonicalize: object members "`+testCase.first+`" and "`+testCase.second+`" differ only in letter case`,
		)
	}

	requireCanonical(t, `[{"a":1},{"A":2}]`, `[{"a":1},{"A":2}]`)
}

func TestCanonicalizeRejectsLoneSurrogateEscapes(t *testing.T) {
	const prefix = "canonicalize: lone UTF-16 surrogate escape at byte offset "
	high := jsonEscape(0xd83d)

	low := jsonEscape(0xde00)
	for _, testCase := range []struct {
		input  string
		offset string
	}{
		{input: `"` + high + `"`, offset: "1"},
		{input: `"` + low + `"`, offset: "1"},
		{input: `"` + high + jsonEscape('A') + `"`, offset: "1"},
		{input: `"` + low + high + `"`, offset: "1"},
		{input: `["ok","` + high + low + `","` + high + ` "]`, offset: "22"},
		{input: `{"` + low + `":1}`, offset: "2"},
	} {
		requireCanonicalizeError(t, testCase.input, prefix+testCase.offset)
	}

	escapedBackslash := `"x\\` + `ud83d"`
	requireCanonical(t, escapedBackslash, escapedBackslash)
}

func TestCanonicalizeRejectsInvalidDocuments(t *testing.T) {
	const (
		truncated  = "canonicalize: unexpected EOF"
		endOfInput = "canonicalize: unexpected end of JSON input"
		trailing   = "canonicalize: trailing data after the top-level value"
	)
	for _, testCase := range []struct {
		input string
		want  string
	}{
		{input: ``, want: truncated},
		{input: `   `, want: truncated},
		{input: `tru`, want: truncated},
		{input: `{`, want: endOfInput},
		{input: `{"a":"x"`, want: endOfInput},
		{input: `["x"`, want: endOfInput},
		{input: `[1`, want: endOfInput},
		{input: `{} {}`, want: trailing},
		{input: `{}x`, want: trailing},
		{input: `{"a":1}}`, want: trailing},
		{input: `[1,2]]`, want: trailing},
		{input: `{"a":}`, want: "canonicalize: missing value after object key"},
		{input: `{"a" 1}`, want: "canonicalize: invalid character '1' after object key"},
		{input: `[1,]`, want: "canonicalize: invalid character ',' looking for beginning of value"},
		{input: `{1:2}`, want: "canonicalize: object member name must be a string"},
		{input: "\"\xff\"", want: "canonicalize: document is not valid UTF-8"},
	} {
		requireCanonicalizeError(t, testCase.input, testCase.want)
	}
}

func TestDecodeRejectsEmptyAndMixedFamilyPolicies(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		match string
		want  string
	}{
		{name: "empty match", match: "", want: "requires at least one match field"},
		{
			name:  "mixed sources with IPv4 destination",
			match: `, "source-address": ["192.0.2.2", "2001:db8::2"], "destination-prefix": ["198.51.100.0/24"]`,
			want:  "must use one address family",
		},
		{
			name:  "mixed destinations with IPv6 source",
			match: `, "source-address": ["2001:db8::2"], "destination-prefix": ["198.51.100.0/24", "2001:db8:1::/48"]`,
			want:  "must use one address family",
		},
		{
			name:  "IPv4 source with IPv6 destination",
			match: `, "source-address": ["192.0.2.2"], "destination-prefix": ["2001:db8:1::/48"]`,
			want:  "must use one address family",
		},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				policy := `"policy": [{"name": "sample", "connection-id": "isp"` + tc.match + `}], `
				document := tunnelProviderDocument(
					t,
					planEdit{
						old:         `"firewall": {`,
						replacement: policy + `"firewall": {`,
					},
				)

				if _, err := networkjson.Decode(
					document,
				); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Decode error = %v, want %q", err, tc.want)
				}
			},
		)
	}
}

func TestDecodeRejectsInvalidTunnelProviders(t *testing.T) {
	plainLink := `{ "name": "enmgmt0", "type": "iana-if-type:other" }`

	cases := []struct {
		name  string
		edits []planEdit
		want  string
	}{
		{
			name:  "no IPv6 gateway",
			edits: []planEdit{{old: tunnelProviderGateway, replacement: ``}},
			want:  "interface tun6in4: a 6in4 tunnel provider requires an ipv6 default route with an explicit gateway",
		},
		{
			name: "configured default route without a gateway",
			edits: []planEdit{
				{
					old:         tunnelProviderGateway,
					replacement: `"goodkind-mwan-steering:route": [{ "destination": "::/0" }],`,
				},
			},
			want: "interface tun6in4: a 6in4 tunnel provider requires an ipv6 default route with an explicit gateway",
		},
		{
			name:  "underlay that is not a provider",
			edits: []planEdit{{old: tunnelProviderUnderlay, replacement: `"underlay": "enmgmt0",`}},
			want:  "interface tun6in4: tunnel provider underlay enmgmt0 is not a provider",
		},
		{
			name: "underlay provider without an IPv4 family",
			edits: []planEdit{
				{old: tunnelProviderUnderlay, replacement: `"underlay": "enonlyv6",`},
				{
					old: plainLink,
					replacement: plainLink + `,
      {
        "name": "enonlyv6",
        "type": "iana-if-type:other",
        "goodkind-mwan-steering:link-files": "hand-authored",
        "ietf-ip:ipv6": { "goodkind-mwan-steering:translation": { "mode": "native" } },
        "goodkind-mwan-steering:wan": {
          "name": "onlyv6", "table-id": 300, "fw-mark": 3, "fw-mark-prio": 300, "from-prio": 57
        },
        "goodkind-mwan-steering:steering": { "tier": 1, "weight": 1 }
      }`,
				},
			},
			want: "interface tun6in4: tunnel provider underlay enonlyv6 has no ipv4 family",
		},
		{
			name: "IPv4 family on the tunnel provider",
			edits: []planEdit{
				{
					old: `"ietf-ip:ipv6": {` + "\n" + `          "address": [{ "ip": "2001:db8:6::2", "prefix-length": 64 }],`,
					replacement: `"ietf-ip:ipv4": { "goodkind-mwan-steering:translation": { "mode": "native" } },` + "\n" +
						`        "ietf-ip:ipv6": {` + "\n" + `          "address": [{ "ip": "2001:db8:6::2", "prefix-length": 64 }],`,
				},
			},
			want: "interface tun6in4: a 6in4 tunnel provider cannot include an ipv4 family",
		},
		{
			name:  "no IPv6 probe target",
			edits: []planEdit{{old: tunnelProviderTargets, replacement: `"targets-v6": []`}},
			want:  "interface tun6in4: a 6in4 tunnel provider requires an enabled health probe with targets-v6",
		},
		{
			name: "IPv4 probe target",
			edits: []planEdit{
				{
					old:         tunnelProviderTargets,
					replacement: tunnelProviderTargets + `, "targets-v4": ["192.0.2.11"]`,
				},
			},
			want: "interface tun6in4: a 6in4 tunnel provider cannot probe targets-v4",
		},
		{
			name:  "table-id of the underlay provider",
			edits: []planEdit{{old: `"table-id": 200,`, replacement: `"table-id": 100,`}},
			want:  "wan tunnel-6in4: table-id 100 is already taken by wan isp",
		},
		{
			name:  "fw-mark of the underlay provider",
			edits: []planEdit{{old: `"fw-mark": 2,`, replacement: `"fw-mark": 1,`}},
			want:  "wan tunnel-6in4: fw-mark 1 is already taken by wan isp",
		},
		{
			name:  "rule priority of the underlay provider",
			edits: []planEdit{{old: `"from-prio": 56,`, replacement: `"from-prio": 100,`}},
			want:  "wan tunnel-6in4: from-prio 100 is already taken by wan isp's fw-mark-prio",
		},
		{
			name: "IPv4 steering policy selects an IPv6 tunnel",
			edits: []planEdit{
				{
					old:         `"firewall": {`,
					replacement: `"policy": [{"name": "tunnel", "connection-id": "tunnel-6in4", "source-address": ["192.0.2.2"]}], "firewall": {`,
				},
			},
			want: `steering-group/firewall: steering policy "tunnel": selects IPv4 traffic for a connection without IPv4`,
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				loaded, err := networkjson.Decode(tunnelProviderDocument(t, testCase.edits...))
				if err == nil {
					t.Fatalf(
						"Decode accepted the document: WAN=%+v rejected=%+v",
						loaded.WAN,
						loaded.Rejected,
					)
				}

				if err.Error() != testCase.want {
					t.Fatalf("Decode error = %q, want %q", err, testCase.want)
				}
			},
		)
	}
}

const (
	bgpTunnelSession = "interface tun6in4: wan tunnel bgp-session vps: "
	bgpTunnelExport  = "interface tun6in4: wan tunnel bgp-session vps export 2001:db8:b01::/60: "
	bgpTunnelHold    = `"hold": 30,`
	bgpTunnelMetric  = `"route-metric": 300,`
	bgpDirectBackup  = `"backup-for": ["transit-a"],`
)

func bgpDecodeFailure(t *testing.T, document []byte) string {
	t.Helper()
	loaded, err := networkjson.Decode(document)
	if err != nil {
		return err.Error()
	}

	if len(loaded.Rejected) == 0 {
		t.Fatalf("Decode accepted the document: WAN=%+v", loaded.WAN)
	}

	return loaded.Rejected[0].Err.Error()
}

func TestDecodeRejectsInvalidBGPSessions(t *testing.T) {
	secondSession := `{ "name": "vps", "peer-address": "2001:db8:6::9", "local-as": 64512, "remote-as": 64513, ` +
		`"family": ["ipv6-unicast"], "keepalive": 10, "hold": 30, "route-metric": 400 },` + "\n            {\n" +
		`              "name": "vps",`

	cases := []struct {
		name  string
		path  string
		edits []planEdit
		want  string
	}{
		{
			name: "duplicate session name",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{old: "{\n" + `              "name": "vps",`, replacement: secondSession},
			},
			want: `interface tun6in4: wan tunnel: bgp-session name "vps" is duplicated`,
		},
		{
			name:  "zero local ASN",
			path:  bgpTunnelFixture,
			edits: []planEdit{{old: `"local-as": 64512,`, replacement: `"local-as": 0,`}},
			want:  bgpTunnelSession + "local-as must not be 0",
		},
		{
			name:  "zero remote ASN",
			path:  bgpTunnelFixture,
			edits: []planEdit{{old: `"remote-as": 64512,`, replacement: `"remote-as": 0,`}},
			want:  bgpTunnelSession + "remote-as must not be 0",
		},
		{
			name: "address families of the peer and local addresses differ",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"local-address": "2001:db8:6::2",`,
					replacement: `"local-address": "192.0.2.131",`,
				},
			},
			want: bgpTunnelSession + "local-address 192.0.2.131 and peer-address 2001:db8:6::1 use different address families",
		},
		{
			name: "IPv4 import prefix",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"prefix": "2001:db8:50::/44", "min-length": 44`,
					replacement: `"prefix": "198.51.100.0/24", "min-length": 24`,
				},
			},
			want: bgpTunnelSession + "import prefix 198.51.100.0/24 is not an IPv6 prefix",
		},
		{
			name: "IPv4 export prefix",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"prefix": "2001:db8:b01::/60",`,
					replacement: `"prefix": "198.51.100.0/24",`,
				},
			},
			want: bgpTunnelSession + "export prefix 198.51.100.0/24 is not an IPv6 prefix",
		},
		{
			name: "hold below three seconds",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{old: bgpTunnelHold, replacement: `"hold": 2,`},
				{old: `"keepalive": 10,`, replacement: `"keepalive": 1,`},
			},
			want: bgpTunnelSession + "hold 2 must be 0 or between 3 and 65535",
		},
		{
			name:  "hold of zero",
			path:  bgpTunnelFixture,
			edits: []planEdit{{old: bgpTunnelHold, replacement: `"hold": 0,`}},
			want:  bgpTunnelSession + "hold 0 disables the hold timer, and the embedded speaker cannot disable it",
		},
		{
			name:  "keepalive equal to hold",
			path:  bgpTunnelFixture,
			edits: []planEdit{{old: `"keepalive": 10,`, replacement: `"keepalive": 30,`}},
			want:  bgpTunnelSession + "keepalive 30 must be below hold 30",
		},
		{
			name: "connect-retry below two seconds",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{old: `"keepalive": 10,`, replacement: `"keepalive": 10, "connect-retry": 1,`},
			},
			want: bgpTunnelSession + "connect-retry 1 must be at least 2",
		},
		{
			name: "graceful-restart-time of zero",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"keepalive": 10,`,
					replacement: `"keepalive": 10, "graceful-restart-time": 0,`,
				},
			},
			want: bgpTunnelSession + "graceful-restart-time 0 must be between 1 and 4095",
		},
		{
			name: "graceful-restart-time above the capability field",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"keepalive": 10,`,
					replacement: `"keepalive": 10, "graceful-restart-time": 4096,`,
				},
			},
			want: bgpTunnelSession + "graceful-restart-time 4096 must be between 1 and 4095",
		},
		{
			name:  "route-metric of zero",
			path:  bgpTunnelFixture,
			edits: []planEdit{{old: bgpTunnelMetric, replacement: `"route-metric": 0,`}},
			want:  bgpTunnelSession + "route-metric 0 collides with the kernel default metric 1024",
		},
		{
			name:  "route-metric of the kernel default",
			path:  bgpTunnelFixture,
			edits: []planEdit{{old: bgpTunnelMetric, replacement: `"route-metric": 1024,`}},
			want:  bgpTunnelSession + "route-metric 1024 collides with the kernel default metric 1024",
		},
		{
			name:  "export without a next hop",
			path:  bgpTunnelFixture,
			edits: []planEdit{{old: `"next-hop": "2001:db8:6::2",`, replacement: ``}},
			want:  bgpTunnelExport + "next-hop is required",
		},
		{
			name:  "route-metric of another session",
			path:  bgpDirectFixture,
			edits: []planEdit{{old: `"route-metric": 310,`, replacement: `"route-metric": 300,`}},
			want:  "wan transit-b bgp-session upstream: route-metric 300 is already taken by wan transit-a bgp-session upstream",
		},
		{
			name: "route-metric of a configured route",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old: `"address": [{ "ip": "2001:db8:6::2", "prefix-length": 64 }],`,
					replacement: `"address": [{ "ip": "2001:db8:6::2", "prefix-length": 64 }], ` +
						`"goodkind-mwan-steering:gateway": "2001:db8:6::1", "goodkind-mwan-steering:route-metric": 300,`,
				},
			},
			want: "wan tunnel-6in4 bgp-session vps: route-metric 300 is already taken by a configured ipv6 route of interface tun6in4",
		},
		{
			name:  "backup mode without backup-for",
			path:  bgpDirectFixture,
			edits: []planEdit{{old: bgpDirectBackup, replacement: ``}},
			want:  "wan transit bgp-session upstream export 2001:db8:b01::/60: mode backup requires backup-for",
		},
		{
			name:  "backup-for without a matching connection",
			path:  bgpDirectFixture,
			edits: []planEdit{{old: bgpDirectBackup, replacement: `"backup-for": ["transit-c"],`}},
			want:  "wan transit-b bgp-session upstream: export 2001:db8:b01::/60 backup-for transit-c is not a connection ID",
		},
		{
			name:  "backup-for of the session's own connection",
			path:  bgpDirectFixture,
			edits: []planEdit{{old: bgpDirectBackup, replacement: `"backup-for": ["transit-b"],`}},
			want:  "wan transit-b bgp-session upstream: export 2001:db8:b01::/60 backup-for transit-b is the session's own connection",
		},
		{
			name: "provider without an IPv6 family",
			path: bgpDirectFixture,
			edits: []planEdit{
				{
					old: `"targets-v6": []` + "\n          }",
					replacement: `"targets-v6": []` + "\n          }," + ` "bgp-session": [{ "name": "upstream", "peer-address": "2001:db8:179:c::1", ` +
						`"local-as": 64512, "remote-as": 64513, "family": ["ipv6-unicast"], "keepalive": 10, "hold": 30, "route-metric": 320 }]`,
				},
			},
			want: "wan isp: a bgp-session requires an ipv6 family",
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				got := bgpDecodeFailure(t, bgpDocument(t, testCase.path, testCase.edits...))
				if got != testCase.want {
					t.Fatalf("Decode error = %q, want %q", got, testCase.want)
				}
			},
		)
	}
}

const (
	bgpDirectFixture = "../yang/instances/network-bgp-direct.json"
	bgpTunnelFixture = "../yang/instances/network-bgp-tunnel.json"
	bgpHomePrefix    = "2001:db8:b01::/60"
)

func bgpDocument(t *testing.T, path string, edits ...planEdit) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	document := string(data)

	for _, edit := range edits {
		if count := strings.Count(document, edit.old); count != 1 {
			t.Fatalf("edit target %q occurs %d times, want 1", edit.old, count)
		}

		document = strings.Replace(document, edit.old, edit.replacement, 1)
	}

	return []byte(document)
}

func decodeBGPDocument(t *testing.T, path string, edits ...planEdit) *networkjson.Config {
	t.Helper()
	loaded, err := networkjson.Decode(bgpDocument(t, path, edits...))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if len(loaded.Rejected) != 0 {
		t.Fatalf("Decode rejected %+v", loaded.Rejected)
	}

	return loaded
}

func onlyBGPSession(t *testing.T, loaded *networkjson.Config, connection string) config.BGPSession {
	t.Helper()
	sessions := loaded.WAN[connection].BGPSessions
	if len(sessions) != 1 {
		t.Fatalf("connection %s has %d sessions, want 1", connection, len(sessions))
	}

	return sessions[0]
}

func TestDecodeBuildsDirectBGPSessions(t *testing.T) {
	loaded := decodeBGPDocument(t, bgpDirectFixture)
	home := netip.MustParsePrefix(bgpHomePrefix)
	med := uint32(10)
	want := bgpsession.Config{
		Name:                   "upstream",
		Families:               []bgpsession.Family{bgpsession.FamilyIPv6Unicast},
		LocalASN:               64512,
		RemoteASN:              64513,
		PeerAddress:            netip.MustParseAddr("2001:db8:179:a::1"),
		PeerPort:               179,
		LocalAddress:           netip.MustParseAddr("2001:db8:179:a::2"),
		KeepaliveSeconds:       10,
		HoldSeconds:            30,
		GracefulRestartSeconds: 120,
		Import: []bgpsession.ImportRule{
			{Prefix: netip.MustParsePrefix("::/0"), MinLength: 0, MaxLength: 0},
		},
		RouteMetric: 300,
		Export: []bgpsession.ExportRule{
			{
				Prefix:      home,
				Mode:        bgpsession.ExportAlways,
				MED:         &med,
				NextHop:     netip.MustParseAddr("2001:db8:179:a::2"),
				Communities: []bgpsession.Community{{ASN: 64513, Value: 100}},
				LargeCommunities: []bgpsession.LargeCommunity{
					{GlobalAdmin: 64512, LocalData1: 1, LocalData2: 2},
				},
			},
		},
	}
	first := onlyBGPSession(t, loaded, "transit-a")
	if !reflect.DeepEqual(first.Session, want) {
		t.Fatalf("transit-a session = %+v, want %+v", first.Session, want)
	}

	if len(first.BackupFor) != 0 {
		t.Fatalf("transit-a backup-for = %v, want none", first.BackupFor)
	}

	second := onlyBGPSession(t, loaded, "transit-b")
	if second.Session.LocalASN != first.Session.LocalASN ||
		second.Session.RemoteASN != first.Session.RemoteASN {
		t.Fatalf(
			"transit-b ASNs = %d and %d, want the ASNs of transit-a",
			second.Session.LocalASN,
			second.Session.RemoteASN,
		)
	}

	if second.Session.LocalAddress.IsValid() || second.Session.MultihopTTL != 2 ||
		second.Session.RouteMetric != 310 {
		t.Fatalf("transit-b session = %+v", second.Session)
	}

	rule := second.Session.Export[0]
	if rule.Mode != bgpsession.ExportBackup || rule.PrependCount != 2 {
		t.Fatalf("transit-b export = %+v", rule)
	}

	wantBackup := map[netip.Prefix][]connectionid.ID{home: {"transit-a"}}
	if !reflect.DeepEqual(second.BackupFor, wantBackup) {
		t.Fatalf("transit-b backup-for = %v, want %v", second.BackupFor, wantBackup)
	}
}

func TestDecodeAcceptsBGPSessionVariants(t *testing.T) {
	nptv6 := `"goodkind-mwan-steering:translation": { "mode": "ietf-nat:nptv6", "nptv6": { ` +
		`"internal-prefix": "2001:db8:b01::/60", "external-source": "configured", "external-prefix": "2001:db8:beef:200::/60" } }`

	cases := []struct {
		name  string
		path  string
		edits []planEdit
		check func(t *testing.T, loaded *networkjson.Config)
	}{
		{
			name: "tunnel provider without an IPv6 gateway and with an iBGP session",
			path: bgpTunnelFixture,
			check: func(t *testing.T, loaded *networkjson.Config) {
				session := onlyBGPSession(t, loaded, "tunnel-6in4").Session
				if !session.Internal() || *session.Export[0].LocalPreference != 200 {
					t.Fatalf("tunnel session = %+v", session)
				}
			},
		},
		{
			name: "absent peer-port",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"peer-port": 179,`,
					replacement: ``,
				},
			},
			check: func(t *testing.T, loaded *networkjson.Config) {
				if port := onlyBGPSession(t, loaded, "tunnel-6in4").Session.PeerPort; port != 179 {
					t.Fatalf("peer port = %d, want 179", port)
				}
			},
		},
		{
			name: "NPTv6 translation",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"goodkind-mwan-steering:translation": { "mode": "native" }`,
					replacement: nptv6,
				},
			},
			check: func(t *testing.T, loaded *networkjson.Config) {
				if mode := loaded.WAN["tunnel-6in4"].TranslationV6.Mode; mode != config.TranslationNPTv6 {
					t.Fatalf("translation mode = %s", mode)
				}

				onlyBGPSession(t, loaded, "tunnel-6in4")
			},
		},
		{
			name: "IPv4 peer and local addresses",
			path: bgpTunnelFixture,
			edits: []planEdit{
				{
					old:         `"peer-address": "2001:db8:6::1",`,
					replacement: `"peer-address": "198.51.100.9",`,
				},
				{
					old:         `"local-address": "2001:db8:6::2",`,
					replacement: `"local-address": "192.0.2.131",`,
				},
			},
			check: func(t *testing.T, loaded *networkjson.Config) {
				if peer := onlyBGPSession(
					t,
					loaded,
					"tunnel-6in4",
				).Session.PeerAddress; !peer.Is4() {
					t.Fatalf("peer address = %s", peer)
				}
			},
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				testCase.check(t, decodeBGPDocument(t, testCase.path, testCase.edits...))
			},
		)
	}
}
