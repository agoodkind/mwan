//go:build linux

package nftables

import (
	"context"

	corefw "goodkind.io/mwan/core/firewall"
)

// FirewallApplier implements core/kernel/firewall.Applier using
// google/nftables netlink calls.
type FirewallApplier struct{}

// NewFirewallApplier returns a Linux nftables firewall applier.
//
// Callstack: start > runtime > [nftables] > firewall
//
// Called by:
//
//	daemon runtime kernel module registration.
//
// What it does:
//  1. Returns a FirewallApplier backed by google/nftables netlink calls.
//
// Example:
//
//	firewall.New(cfg, nftables.NewFirewallApplier()) -> ready firewall module
func NewFirewallApplier() FirewallApplier {
	return FirewallApplier{}
}

// Apply installs desired into the Linux kernel nftables subsystem.
//
// Callstack: firewall > [nftables] > apply
//
// Called by:
//
//	core/kernel/firewall reconciliation.
//
// What it does:
//  1. Commits desired nftables tables, chains, sets, and rules atomically.
//
// Example:
//
//	Input:  Ruleset with inet mwan table
//	Output: nil error after atomic netlink flush
func (FirewallApplier) Apply(ctx context.Context, desired corefw.Ruleset) error {
	return Apply(ctx, desired)
}

// Inspect verifies that the live Linux nftables ruleset matches desired.
//
// Callstack: firewall > [nftables] > inspect
//
// Called by:
//
//	core/kernel/firewall verification.
//
// What it does:
//  1. Reads live kernel nftables state and compares it against desired.
//
// Example:
//
//	Input:  Ruleset with inet mwan table
//	Output: nil error when live kernel ruleset matches desired
func (FirewallApplier) Inspect(ctx context.Context, desired corefw.Ruleset) error {
	_, err := Inspect(ctx, desired)

	return err
}
