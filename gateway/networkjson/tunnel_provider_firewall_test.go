package networkjson_test

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/firewall"
	"goodkind.io/mwan/gateway/networkjson"
)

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
