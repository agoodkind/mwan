package ops

// Unit tests for management-service-allowed-source
// verify template generation and nftables
// allowed-source rule assertions.
//
// Example:
//
//	validateAllowedSourceTable fails if a stale
//	allowed-source CIDR remains after SIGHUP.

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestBuildAllowedSourceNetworkJSONValid(t *testing.T) {
	t.Parallel()

	raw, err := buildAllowedSourceNetworkJSON(
		baseNetworkJSON,
		[]string{allowedSourceV4Init, allowedSourceV6Init},
	)
	if err != nil {
		t.Fatalf("buildAllowedSourceNetworkJSON() err = %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("built JSON invalid: %v", err)
	}
}

func TestValidateAllowedSourceTable(t *testing.T) {
	t.Parallel()

	table := `table inet mwan_filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "oob_net0" ip saddr 192.0.2.0/24 tcp dport 50052 accept
		iifname "oob_net0" ip6 saddr 2001:db8:ffff::/48 tcp dport 50052 accept
	}
}`

	if err := validateAllowedSourceTable(
		table,
		[]string{allowedSourceV4Init, allowedSourceV6Init},
		[]string{allowedSourceV4Next},
	); err != nil {
		t.Fatalf("validateAllowedSourceTable(valid) = %v, want nil", err)
	}

	if err := validateAllowedSourceTable(
		table,
		[]string{allowedSourceV4Init},
		[]string{allowedSourceV6Init},
	); !errors.Is(err, errAllowedSourceStaleRule) {
		t.Fatalf("stale rule err = %v, want %v", err, errAllowedSourceStaleRule)
	}

	wildcard := `table inet mwan_filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "oob_net0" tcp dport 50052 accept
	}
}`
	if err := validateAllowedSourceTable(
		wildcard,
		[]string{allowedSourceV4Init},
		nil,
	); !errors.Is(err, errAllowedSourceMissingRule) {
		t.Fatalf("wildcard rule err = %v, want %v", err, errAllowedSourceMissingRule)
	}
}
