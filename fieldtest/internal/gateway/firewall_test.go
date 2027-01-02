package gateway

// Unit tests for gateway firewall inspection
// verify family and table name validation and SSH
// config preconditions.
//
// Example:
//
//	DumpFirewallTable rejects shell metacharacters
//	in table names before opening an SSH session.

import (
	"errors"
	"log/slog"
	"testing"
)

func TestDumpFirewallTableValidation(t *testing.T) {
	t.Parallel()

	client := &Client{
		logger: slog.New(slog.DiscardHandler),
	}

	if _, err := client.DumpFirewallTable(
		t.Context(),
		"bogus",
		"mwan_filter",
	); !errors.Is(err, errInvalidNFTFamily) {
		t.Fatalf("invalid family err = %v, want %v", err, errInvalidNFTFamily)
	}

	if _, err := client.DumpFirewallTable(
		t.Context(),
		"inet",
		"mwan_filter;rm -rf /",
	); !errors.Is(err, errInvalidNFTTable) {
		t.Fatalf("invalid table err = %v, want %v", err, errInvalidNFTTable)
	}

	if _, err := client.DumpFirewallTable(
		t.Context(),
		"inet",
		"mwan_filter",
	); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("missing SSH config err = %v, want %v", err, errSSHHostMissing)
	}
}
