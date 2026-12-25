package networkjson_test

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/networkjson"
)

const (
	tunnelProviderFixture = "network-tunnel-provider"
	tunnelProviderGateway = `"goodkind-mwan-steering:gateway": "2001:db8:6::1",`
	tunnelProviderNative  = `"goodkind-mwan-steering:translation": { "mode": "native" }` + "\n" + `        },` + "\n" +
		`        "goodkind-mwan-steering:wan": {` + "\n" + `          "name": "tunnel",`
	tunnelProviderTargets  = `"targets-v6": ["2001:db8:53::1"]`
	tunnelProviderUnderlay = `"underlay": "enisp0",`
)

func tunnelProviderDocument(t *testing.T, edits ...planEdit) []byte {
	t.Helper()
	path := planFixtures()[tunnelProviderFixture]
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

func decodeTunnelProvider(t *testing.T, edits ...planEdit) *networkjson.Config {
	t.Helper()
	loaded, err := networkjson.Decode(tunnelProviderDocument(t, edits...))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if len(loaded.Rejected) != 0 {
		t.Fatalf("Decode rejected %+v", loaded.Rejected)
	}

	return loaded
}

func TestDecodeAcceptsTunnelProviders(t *testing.T) {
	nptv6 := planEdit{
		old: tunnelProviderNative,
		replacement: `"goodkind-mwan-steering:translation": { "mode": "ietf-nat:nptv6", "nptv6": { ` +
			`"internal-prefix": "2001:db8:b01::/60", "external-source": "configured", ` +
			`"external-prefix": "2001:db8:beef:200::/60" } }` + "\n" + `        },` + "\n" +
			`        "goodkind-mwan-steering:wan": {` + "\n" + `          "name": "tunnel",`,
	}
	configuredDefault := planEdit{
		old: tunnelProviderGateway,
		replacement: `"goodkind-mwan-steering:route": [` +
			`{ "destination": "::/0", "gateway": "2001:db8:6::1", "metric": 20 }],`,
	}

	cases := []struct {
		name            string
		edits           []planEdit
		wantMode        config.TranslationMode
		wantDestination string
	}{
		{
			name:            "native translation with the gateway shorthand",
			wantMode:        config.TranslationNative,
			wantDestination: "::/0",
		},
		{
			name:            "NPTv6 translation",
			edits:           []planEdit{nptv6},
			wantMode:        config.TranslationNPTv6,
			wantDestination: "::/0",
		},
		{
			name: "IPv6 masquerade",
			edits: []planEdit{
				{
					old: tunnelProviderNative,
					replacement: strings.Replace(
						tunnelProviderNative,
						`"native"`,
						`"masquerade"`,
						1,
					),
				},
			},
			wantMode:        config.TranslationMasquerade,
			wantDestination: "::/0",
		},
		{
			name:            "configured default route with a gateway",
			edits:           []planEdit{configuredDefault},
			wantMode:        config.TranslationNative,
			wantDestination: "::/0",
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				loaded := decodeTunnelProvider(t, testCase.edits...)
				provider, accepted := loaded.WAN["tunnel-6in4"]
				if !accepted {
					t.Fatalf("WAN = %+v, want the tunnel provider", loaded.WAN)
				}

				if provider.TranslationV4 != nil || provider.TranslationV6 == nil ||
					provider.TranslationV6.Mode != testCase.wantMode {
					t.Fatalf(
						"tunnel translation = %+v / %+v, want no IPv4 family and IPv6 mode %s",
						provider.TranslationV4,
						provider.TranslationV6,
						testCase.wantMode,
					)
				}

				if provider.Iface != "tun6in4" || provider.TableID != 200 || provider.FwMark != 2 {
					t.Fatalf("tunnel provider = %+v", provider)
				}

				key := routeKey("tun6in4", networkjson.FamilyIPv6, testCase.wantDestination)
				route, configured := loaded.ConfiguredRoutes()[key]
				if !configured || route.Gateway != netip.MustParseAddr("2001:db8:6::1") {
					t.Fatalf(
						"tunnel default route = %+v (configured=%t), want gateway 2001:db8:6::1",
						route,
						configured,
					)
				}

				defaults, err := loaded.ProviderDefaults()
				if err != nil {
					t.Fatalf("ProviderDefaults: %v", err)
				}

				families := make(map[string]bool)

				for defaultKey := range defaults {
					families[defaultKey.String()] = true
				}

				want := map[string]bool{"isp|ipv4|100": true, "tunnel-6in4|ipv6|200": true}
				if !reflect.DeepEqual(families, want) {
					t.Fatalf("provider table families = %v, want %v", families, want)
				}
			},
		)
	}
}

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
"protocol":%q,%s"underlay":"enwan0","remote-address":"198.51.100.1","local-address":"192.0.2.130"}}}`,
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
	document = replaceVXLANInput(t, document, `"underlay":"enwan0"`, `"underlay":"enunderlay0"`)
	document = replaceVXLANInput(t, document, vxlanPort, testPort)
	document = replaceVXLANInput(
		t,
		document,
		`"interface": [`,
		`"goodkind-mwan-steering:dataplane":"ovs","goodkind-mwan-steering:ovs":{
		"database-socket":"/run/openvswitch/db.sock","startup-timeout-millis":1000,
		"status-poll-millis":50,"port-retry-max-millis":300000,
		"bridge":"br-mwan","datapath-type":"system","port":[{"name":"enwan0","type":"system"}]},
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

func TestCompileProtocolPolicyForWANFamilies(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		connection string
		edits      []planEdit
		want       []string
	}{
		{name: "IPv4 WAN", connection: "isp", want: []string{"dns,ipv4"}},
		{name: "IPv6 tunnel", connection: "tunnel-6in4", want: []string{"dns,ipv6"}},
		{
			name:       "dual stack WAN",
			connection: "isp",
			edits: []planEdit{
				{
					old: `"ietf-ip:ipv4": {`,
					replacement: `"ietf-ip:ipv6": {"goodkind-mwan-steering:translation": {"mode": "native"}},` +
						`"ietf-ip:ipv4": {`,
				},
			},
			want: []string{"dns,ipv4", "dns,ipv6"},
		},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				policy := planEdit{
					old: `"firewall": {`,
					replacement: fmt.Sprintf(
						`"policy": [{"name": "dns", "connection-id": %q, "protocol": "udp", "destination-port": 53}], "firewall": {`,
						tc.connection,
					),
				}
				loaded := decodeTunnelProvider(t, append(tc.edits, policy)...)
				rules, err := firewall.Compile(loaded.Firewall)
				if err != nil {
					t.Fatal(err)
				}

				var scopes []string

				for _, chain := range rules.Chains {
					for _, rule := range chain.Rules {
						if rule.Purpose == firewall.PurposePolicyMark {
							scopes = append(scopes, rule.Scope)
						}
					}
				}

				if !slices.Equal(scopes, tc.want) {
					t.Fatalf("policy rule scopes = %v, want %v", scopes, tc.want)
				}
			},
		)
	}
}

func TestTunnelProviderFirewallProjection(t *testing.T) {
	loaded := decodeTunnelProvider(t)
	wantPermit := firewall.TransportPermit{
		InputInterface:  "enisp0",
		Family:          firewall.IPv4,
		Source:          netip.MustParsePrefix("198.51.100.1/32"),
		Destination:     netip.MustParsePrefix("192.0.2.130/32"),
		Protocol:        firewall.ProtocolIPv6InIPv4,
		SourcePort:      0,
		DestinationPort: 0,
	}
	found := false

	for _, permit := range loaded.Firewall.LocalPermits {
		if permit.InputInterface == "tun6in4" {
			t.Fatalf("tunnel provider has a local permit: %+v", permit)
		}

		found = found || permit == wantPermit
	}

	if !found {
		t.Fatalf("local permits = %+v, want %+v", loaded.Firewall.LocalPermits, wantPermit)
	}

	wantPaths := []firewall.ForwardingPath{
		{InternalInterface: "enmwanbr0", ExternalInterface: "enisp0", IPv4: true, IPv6: true},
		{InternalInterface: "enmwanbr0", ExternalInterface: "tun6in4", IPv4: false, IPv6: true},
	}
	if !reflect.DeepEqual(loaded.Firewall.Paths, wantPaths) {
		t.Fatalf("forwarding paths = %+v, want %+v", loaded.Firewall.Paths, wantPaths)
	}

	for _, provider := range loaded.Firewall.Providers {
		if provider.Interface == "tun6in4" && (provider.MasqueradeIPv4 || provider.Mark != 2) {
			t.Fatalf(
				"tunnel firewall provider = %+v, want mark 2 without IPv4 masquerade",
				provider,
			)
		}
	}

	wrongFamily := loaded.Firewall
	wrongFamily.LocalPermits = []firewall.TransportPermit{wantPermit}
	wrongFamily.LocalPermits[0].Family = firewall.IPv6
	wrongFamily.LocalPermits[0].Source = netip.Prefix{}
	wrongFamily.LocalPermits[0].Destination = netip.Prefix{}
	if err := wrongFamily.Validate(); err == nil ||
		!strings.Contains(err.Error(), "requires the IPv4 family") {
		t.Fatalf("Validate accepted protocol 41 in the IPv6 family: %v", err)
	}
}

func TestDecodeAcceptsForcedDSCPOnTunnelProviders(t *testing.T) {
	forced := planEdit{
		old:         `"fw-mark-prio": 200,`,
		replacement: `"fw-mark-prio": 200, "forced-dscp": 8,`,
	}

	cases := []struct {
		name   string
		decode func(t *testing.T) *networkjson.Config
		golden string
	}{
		{
			name: "6in4 tunnel provider",
			decode: func(t *testing.T) *networkjson.Config {
				return decodeTunnelProvider(t, forced)
			},
			golden: "firewall-network-tunnel-provider-forced-dscp",
		},
		{
			name: "tunnel provider with a BGP session",
			decode: func(t *testing.T) *networkjson.Config {
				return decodeBGPDocument(t, bgpTunnelFixture, forced)
			},
		},
	}
	for _, testCase := range cases {
		t.Run(
			testCase.name,
			func(t *testing.T) {
				loaded := testCase.decode(t)
				if got := loaded.WAN["tunnel-6in4"].ForcedDSCP; got != 8 {
					t.Fatalf("tunnel forced DSCP = %d, want 8", got)
				}

				compiled, err := firewall.Compile(loaded.Firewall)
				if err != nil {
					t.Fatalf("Compile: %v", err)
				}

				text := compiled.String()
				if strings.Contains(text, "ip dscp") {
					t.Fatalf("the ruleset matches the DSCP value on IPv4 packets:\n%s", text)
				}

				want := `  iifname "enmwanbr0" ip6 dscp 8 ct state new meta mark set 2` + "\n"
				if strings.Count(text, want) != 1 {
					t.Fatalf("the ruleset lacks exactly one %q:\n%s", want, text)
				}

				if testCase.golden != "" {
					requireGolden(t, testCase.golden, text)
				}
			},
		)
	}
}

func TestCompileWritesNoIPv4MarkRuleForTheTunnelProvider(t *testing.T) {
	configuration := decodeTunnelProvider(t).Firewall

	configuration.Providers = slices.Clone(configuration.Providers)
	for index := range configuration.Providers {
		configuration.Providers[index].ForcedDSCP = uint8(8 + index)
	}

	configuration.Policies = []firewall.Policy{
		{
			Name:                "tunnel",
			ConnectionID:        "tunnel-6in4",
			ProviderInterface:   "tun6in4",
			WANFamilies:         []firewall.Family{firewall.IPv6},
			Protocol:            "udp",
			SourceAddresses:     []netip.Addr{netip.MustParseAddr("2001:db8:b01:fe::2")},
			SourcePort:          51820,
			DestinationPort:     51821,
			DestinationPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/48")},
		},
	}
	rules, err := firewall.Compile(configuration)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	text := rules.String()
	for _, line := range strings.Split(text, "\n") {
		ipv4Match := strings.Contains(line, "ip saddr") || strings.Contains(line, "ip daddr") ||
			strings.Contains(line, "ip dscp")
		if ipv4Match && strings.HasSuffix(line, "meta mark set 2") {
			t.Fatalf("the ruleset marks IPv4 packets with the tunnel mark: %q", line)
		}
	}

	for _, want := range []string{
		`iifname "enmwanbr0" ip dscp 8 ct state new meta mark set 1`,
		`iifname "enmwanbr0" ip6 dscp 8 ct state new meta mark set 1`,
		`iifname "enmwanbr0" ip6 dscp 9 ct state new meta mark set 2`,
		`iifname "enmwanbr0" meta nfproto ipv6 ip6 saddr 2001:db8:b01:fe::2 ip6 daddr @mwan_policy_tunnel_v6 meta l4proto udp udp sport 51820 udp dport 51821 ct state new meta mark set 2`,
	} {
		if !strings.Contains(text, "  "+want+"\n") {
			t.Fatalf("the ruleset lacks %q:\n%s", want, text)
		}
	}
}
