package networkload_test

// These tests verify YANG schema and JSON validation for kernel steering-group
// filter policies (community, large-community, dscp, and in-interface).
//
// Example: a policy with community "65000:1", dscp 10, and in-interface
// "lan0.100" validates and skips inet mwan_mangle compilation, while mixing
// community with protocol is rejected.

import (
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/networkload"
)

func TestSteeringFilterPolicyValidation(t *testing.T) {
	t.Parallel()

	schema := loadEmbedded(t)
	base := readFile(t, networkMinPath)

	validPolicies := `[
		{
			"name": "comm_pin",
			"connection-id": "isp1",
			"community": "65000:1"
		},
		{
			"name": "large_comm_pin",
			"connection-id": "webpass",
			"large-community": "65000:1:100"
		},
		{
			"name": "dscp_zero",
			"connection-id": "isp1",
			"dscp": 0
		},
		{
			"name": "vlan_dscp_comm",
			"connection-id": "webpass",
			"community": "65000:2",
			"dscp": 46,
			"in-interface": "lan0.100"
		}
	]`

	// Replace the existing policy array with steering filter policies.
	start := strings.Index(string(base), `"policy": [`)
	end := strings.Index(string(base), `"health": { "probe-timeout": 2000 }`)
	if start < 0 || end < 0 || end <= start {
		t.Fatal("could not locate policy array in network-min.json")
	}

	validDoc := []byte(
		string(base[:start]) + `"policy": ` + validPolicies + ",\n      " + string(base[end:]),
	)

	loaded, err := networkload.ValidateAndDecode(validDoc, schema)
	if err != nil {
		t.Fatalf("ValidateAndDecode valid steering filter policies: %v", err)
	}

	if len(loaded.Firewall.Policies) != 4 {
		t.Fatalf("loaded policies = %d, want 4", len(loaded.Firewall.Policies))
	}

	if loaded.Firewall.Policies[0].Community != "65000:1" {
		t.Fatalf("policy[0].Community = %q, want 65000:1", loaded.Firewall.Policies[0].Community)
	}

	if loaded.Firewall.Policies[1].LargeCommunity != "65000:1:100" {
		t.Fatalf(
			"policy[1].LargeCommunity = %q, want 65000:1:100",
			loaded.Firewall.Policies[1].LargeCommunity,
		)
	}

	if loaded.Firewall.Policies[2].DSCP == nil || *loaded.Firewall.Policies[2].DSCP != 0 {
		t.Fatalf("policy[2].DSCP = %v, want 0", loaded.Firewall.Policies[2].DSCP)
	}

	if loaded.Firewall.Policies[3].InInterface != "lan0.100" ||
		loaded.Firewall.Policies[3].DSCP == nil ||
		*loaded.Firewall.Policies[3].DSCP != 46 {
		t.Fatalf(
			"policy[3] = %+v, want in-interface lan0.100 and dscp 46",
			loaded.Firewall.Policies[3],
		)
	}

	// firewall.Compile must skip steering filter policies so inet mwan_mangle does
	// not emit policy-mark rules for them.
	compiled, err := firewall.Compile(loaded.Firewall)
	if err != nil {
		t.Fatalf("firewall.Compile: %v", err)
	}

	for _, chain := range compiled.Chains {
		for _, rule := range chain.Rules {
			if rule.Purpose == firewall.PurposePolicyMark {
				t.Fatalf("firewall.Compile emitted policy-mark rule for steering filter: %+v", rule)
			}
		}
	}

	invalidCases := []struct {
		name   string
		policy string
	}{
		{
			name:   "both community and large-community",
			policy: `[{"name": "bad_both", "connection-id": "isp1", "community": "65000:1", "large-community": "65000:1:100"}]`,
		},
		{
			name:   "malformed community",
			policy: `[{"name": "bad_comm", "connection-id": "isp1", "community": "70000:1"}]`,
		},
		{
			name:   "malformed large-community",
			policy: `[{"name": "bad_lcomm", "connection-id": "isp1", "large-community": "65000:1"}]`,
		},
		{
			name:   "dscp above 63",
			policy: `[{"name": "bad_dscp", "connection-id": "isp1", "dscp": 64}]`,
		},
		{
			name:   "in-interface too long",
			policy: `[{"name": "bad_iface", "connection-id": "isp1", "in-interface": "en0123456789abcdef"}]`,
		},
		{
			name:   "mix protocol and community",
			policy: `[{"name": "bad_mix_comm", "connection-id": "isp1", "protocol": "udp", "community": "65000:1"}]`,
		},
		{
			name:   "mix source-address and dscp",
			policy: `[{"name": "bad_mix_dscp", "connection-id": "isp1", "source-address": ["192.0.2.1"], "dscp": 10}]`,
		},
		{
			name:   "mix destination-prefix and in-interface",
			policy: `[{"name": "bad_mix_iface", "connection-id": "isp1", "destination-prefix": ["198.51.100.0/24"], "in-interface": "lan0.100"}]`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				doc := []byte(
					string(base[:start]) + `"policy": ` + tc.policy + ",\n      " + string(
						base[end:],
					),
				)
				if _, err := networkload.ValidateAndDecode(doc, schema); err == nil {
					t.Fatalf("ValidateAndDecode unexpectedly succeeded for %s", tc.name)
				}
			},
		)
	}
}
