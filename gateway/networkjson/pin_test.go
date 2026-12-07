package networkjson_test

import (
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/firewall"
)

func TestCompileUsesConfiguredIPv6PinSource(t *testing.T) {
	t.Parallel()
	loaded := decodePlanDocument(
		t,
		planEdit{
			old:         `"pinned-source-v6": "2001:db8:b01:fe::2"`,
			replacement: `"pinned-source-v6": "2001:db8:b01:fe::42"`,
		},
	)
	rules, err := firewall.Compile(loaded.Firewall)
	if err != nil {
		t.Fatal(err)
	}

	want := "ip6 saddr 2001:db8:b01:fe::42/128 udp sport 51820 udp dport 51821 ct state new meta mark set 1"
	if got := rules.String(); !strings.Contains(got, want) {
		t.Fatalf("firewall rules lack %q:\n%s", want, got)
	}
}
