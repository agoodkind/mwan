package networkjson_test

import (
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/firewall"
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
