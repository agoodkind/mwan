package dataplane_test

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"testing"

	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/ovsconfig"
)

func TestParseOVSRulesForwarding(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ total, offload, want string }{
		{"12", "0", "software"},
		{"12", "12", "hardware"},
		{"12", "1", "mixed"},
		{"0", "0", "unobserved"},
		{"18446744073709551615", "0", "unavailable"},
		{"12", "18446744073709551615", "unavailable"},
	} {
		line := fmt.Sprintf(
			"duration=2s, n_packets=%s, n_bytes=800, n_offload_packets=%s, n_offload_bytes=0, ip,actions=output:2",
			test.total,
			test.offload,
		)
		rules, err := dataplane.ParseOVSRules(line)
		if err != nil || len(rules) != 1 || rules[0].Forwarding != test.want {
			t.Fatalf("ParseOVSRules(%q) = %v, %v, want %s", line, rules, err, test.want)
		}
	}

	rules, err := dataplane.ParseOVSRules(
		"cookie=0x0, duration=2317.331s, table=0, n_packets=467913, " +
			"n_bytes=42710930, idle_age=1179, priority=300,tcp6,in_port=2," +
			"ipv6_src=fd12:3456:789a::/48,tp_src=0x1388/0xfffc actions=ct(table=1,zone=1)",
	)
	if err != nil || len(rules) != 1 || rules[0].Forwarding != "unavailable" {
		t.Fatalf("missing offload counter: %v, %v", rules, err)
	}
}

func TestMatchOVSRulesOrdersConfiguredAndGenerated(t *testing.T) {
	t.Parallel()

	settings := ovsconfig.Config{
		Bridge: "br0",
		OpenFlow: &ovsconfig.OpenFlowConfig{
			Flows: []ovsconfig.Flow{{Name: "first"}, {Name: "second"}},
		},
	}
	dump := strings.Join(
		[]string{
			fmt.Sprintf(
				"cookie=%#x, table_id=254, n_packets=40, n_offload_packets=40, actions=resubmit(,0)",
				ovsconfig.FlowCookiePrefix,
			),
			fmt.Sprintf(
				"cookie=%#x, table=0, n_packets=12, n_offload_packets=0, actions=resubmit(,253)",
				settings.OpenFlow.Flows[0].Cookie(),
			),
		},
		"\n",
	)
	parsed, err := dataplane.ParseOVSRules(dump)
	if err != nil {
		t.Fatalf("ParseOVSRules: %v", err)
	}

	matched, err := dataplane.MatchOVSRules(t.Context(), parsed, settings)
	if err != nil {
		t.Fatalf("MatchOVSRules: %v", err)
	}

	if len(matched) != 3 || matched[0].Name != "first" || matched[1].Name != "second" ||
		matched[2].Name != "generated:table=254" {
		t.Fatalf("unexpected matched rules: %+v", matched)
	}
}

func TestParseOVSTunnelNeighbors(t *testing.T) {
	t.Parallel()

	dump := strings.Join(
		[]string{
			"IP                                            MAC                 Bridge",
			"==========================================================================",
			"192.0.2.1                                     02:00:00:00:00:AA   br-underlay",
			"2001:db8::1                                   02:00:00:00:00:BB   br-underlay",
			"198.51.100.2                                  02:00:00:00:00:CC   br-underlay STALE",
		},
		"\n",
	)

	got, err := dataplane.ParseOVSTunnelNeighbors(dump)
	if err != nil {
		t.Fatalf("ParseOVSTunnelNeighbors: %v", err)
	}

	want := map[netip.Addr]string{
		netip.MustParseAddr("192.0.2.1"):   "02:00:00:00:00:aa",
		netip.MustParseAddr("2001:db8::1"): "02:00:00:00:00:bb",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("ParseOVSTunnelNeighbors = %v, want %v", got, want)
	}

	if _, err := dataplane.ParseOVSTunnelNeighbors(
		"192.0.2.1 not-a-mac br0\n",
	); !errors.Is(err, dataplane.ErrOVSTunnelNeighborFormat) {
		t.Fatalf("invalid MAC err = %v, want ErrOVSTunnelNeighborFormat", err)
	}
}
