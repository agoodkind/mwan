package gateway

// Firewall inspection reads live nftables tables
// over SSH because gRPC does not expose raw
// nftables rule dumps.
//
// Example:
//
//	DumpFirewallTable(ctx, "inet", "mwan_filter")
//	returns the active BlueField-2 input chain.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

var (
	errInvalidNFTFamily = errors.New("invalid nftables family")
	errInvalidNFTTable  = errors.New("invalid nftables table name")
)

// DumpFirewallTable runs nft list table over SSH
// and returns the active table text.
//
// Exception: fieldtest uses SSH here because gRPC
// does not expose raw nftables rulesets.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	verifyCardHostFirewallAction (ops/card_host_firewall.go)
//	verifyManagementServiceAllowedSourceAction (ops/management_service_allowed_source.go)
//
// What it does:
//  1. Validates that family is an allowed nftables
//     family token and table uses safe identifier
//     characters.
//  2. Runs sudo nft list table <family> <table>
//     over SSH and returns stdout.
//
// Example:
//
//	DumpFirewallTable(ctx, "inet", "mwan_filter")
//	returns the inet mwan_filter chain and rules.
func (c *Client) DumpFirewallTable(
	ctx context.Context,
	family string,
	table string,
) (string, error) {
	if err := validateNFTFamily(family); err != nil {
		c.logger.Error("invalid nftables family", "family", family, "err", err)

		return "", err
	}

	if err := validateNFTToken(table); err != nil {
		c.logger.Error("invalid nftables table", "table", table, "err", err)

		return "", err
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(nil, "sudo", "nft", "list", "table", family, table)
	if err != nil {
		return "", err
	}

	return string(output), nil
}

func validateNFTFamily(family string) error {
	allowed := []string{"inet", "ip", "ip6", "arp", "bridge", "netdev"}
	if slices.Contains(allowed, family) {
		return nil
	}

	slog.Error("unsupported nftables family", "family", family, "err", errInvalidNFTFamily)

	return fmt.Errorf("%w: %q", errInvalidNFTFamily, family)
}

func validateNFTToken(token string) error {
	if strings.TrimSpace(token) == "" {
		slog.Error("empty nftables table name", "err", errInvalidNFTTable)

		return fmt.Errorf("%w: empty", errInvalidNFTTable)
	}

	for _, r := range token {
		valid := (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '_' || r == '-'
		if !valid {
			slog.Error("invalid nftables table name", "table", token, "err", errInvalidNFTTable)

			return fmt.Errorf("%w: %q", errInvalidNFTTable, token)
		}
	}

	return nil
}
