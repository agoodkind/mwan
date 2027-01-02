// Package dataplane defines forwarding backend contracts,
// readiness evaluation, and pure OVS flow-dump parsing.
//
// Daemon startup builds either the kernel backend or the
// OVS backend from network configuration and passes that
// backend to the controller and gRPC API server.
//
// Example:
//
//	With dataplane set to "ovs" in network.json, startup
//	creates the OVS backend, which builds the OVS module
//	list and exposes rule counters via RuleInspector.
package dataplane

import (
	"context"

	"goodkind.io/mwan/core/forwarding"
)

const (
	// NameKernel identifies the Linux kernel
	// policy-routing dataplane.
	NameKernel = "kernel"
	// NameOVS identifies the Open vSwitch OpenFlow
	// dataplane.
	NameOVS = "ovs"
)

// Rule identifies an installed forwarding rule and its
// packet counters.
type Rule struct {
	Name       string  `json:"name"`
	Definition string  `json:"definition"`
	Forwarding string  `json:"forwarding"`
	Packets    *uint64 `json:"packets"`
	Offloaded  *uint64 `json:"offloaded_packets"`
}

// Dataplane selects forwarding modules and evaluates
// forwarding readiness for one gateway dataplane mode.
type Dataplane interface {
	// Name returns "kernel" or "ovs" for status
	// reporting and reload checks.
	Name() string
	// ModuleNames transforms the shared role module list
	// into the ordered reconciliation list.
	ModuleNames(base []string) []string
	// EvaluateReadiness computes provider, internal, and
	// aggregate forwarding readiness for one pass.
	EvaluateReadiness(input ReadinessInput) ReadinessResult
	// PreservedForwarding inspects live dataplane state
	// at startup and reports preserved address families.
	PreservedForwarding(ctx context.Context) (forwarding.State, error)
}

// RuleInspector is an optional Dataplane extension for
// backends that expose installed rules and counters.
type RuleInspector interface {
	// ReadRules returns whether rule inspection is
	// active, the bridge name, and installed rules.
	ReadRules(
		ctx context.Context,
	) (configured bool, bridge string, rules []Rule, err error)
}
