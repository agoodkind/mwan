package ops

// Unit tests for card-host-firewall-enforcement
// verify nftables rule validation and data-port
// SSH drop detection.
//
// Example:
//
//	validateHostFirewallRuleset rejects wildcard
//	UDP 4789 accept rules without a peer saddr.

import (
	"errors"
	"testing"
)

func TestValidateHostFirewallRuleset(t *testing.T) {
	t.Parallel()

	validRuleset := `table inet mwan_filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "oob_net0" meta nfproto ipv4 tcp dport 22 accept
		iifname "oob_net0" meta nfproto ipv6 tcp dport 22 accept
		iifname "enp3s0f1s0" ip saddr 10.0.0.2 udp dport 4789 accept
	}
}`

	if err := validateHostFirewallRuleset(validRuleset); err != nil {
		t.Fatalf("validateHostFirewallRuleset(valid) = %v, want nil", err)
	}

	noDrop := `table inet mwan_filter {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "oob_net0" tcp dport 22 accept
	}
}`
	if err := validateHostFirewallRuleset(noDrop); !errors.Is(err, errFirewallPolicyNotDrop) {
		t.Fatalf("noDrop err = %v, want %v", err, errFirewallPolicyNotDrop)
	}

	missingSSH := `table inet mwan_filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "oob_net0" tcp dport 50051 accept
	}
}`
	if err := validateHostFirewallRuleset(missingSSH); !errors.Is(err, errFirewallMissingMgmtSSH) {
		t.Fatalf("missingSSH err = %v, want %v", err, errFirewallMissingMgmtSSH)
	}

	wildcardVXLAN := `table inet mwan_filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "oob_net0" tcp dport 22 accept
		udp dport 4789 accept
	}
}`
	if err := validateHostFirewallRuleset(wildcardVXLAN); !errors.Is(
		err,
		errFirewallUnauthorizedVXLANOpen,
	) {
		t.Fatalf("wildcardVXLAN err = %v, want %v", err, errFirewallUnauthorizedVXLANOpen)
	}
}
