// Package dataplane defines the forwarding backend interface shared by the
// controller loop, daemon startup, and the gRPC API server.
//
// Daemon startup builds either the kernel backend or the OVS backend from the
// network configuration and passes that backend to the controller and API
// server.
//
// Example:
//
//	With dataplane set to "ovs" in network.json, startup creates the OVS
//	backend, which builds the OVS module list for the controller and exposes
//	live OpenFlow rule counters through RuleInspector.
package dataplane

import (
	"context"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsreport"
	"goodkind.io/mwan/daemon/internal/forwarding"
)

const (
	// NameKernel identifies the Linux kernel policy-routing dataplane.
	NameKernel = "kernel"
	// NameOVS identifies the Open vSwitch OpenFlow dataplane.
	NameOVS = "ovs"
)

// Dataplane selects forwarding modules and evaluates forwarding readiness for
// one gateway dataplane mode.
//
// Daemon startup picks either the kernel or OVS implementation from the loaded
// network document and passes it to Controller, reload validation, and the gRPC
// API server. Switching dataplanes during SIGHUP reload is rejected.
type Dataplane interface {
	// Name returns "kernel" or "ovs" for status reporting and reload checks.
	Name() string
	// ModuleNames transforms the shared role module list into the ordered
	// reconciliation list for this dataplane.
	ModuleNames(base []string) []string
	// EvaluateReadiness computes provider, internal, and aggregate forwarding
	// readiness for one controller reconciliation pass.
	EvaluateReadiness(input ReadinessInput) ReadinessResult
	// PreservedForwarding inspects live dataplane state at startup before the
	// controller modifies forwarding rules and reports which address families
	// kept forwarding across a daemon restart.
	PreservedForwarding(ctx context.Context) (forwarding.State, error)
}

// RuleInspector is an optional Dataplane extension implemented by backends
// that expose installed forwarding rules and packet counters for inspection.
//
// Callers such as the gRPC API server type-assert a Dataplane value to
// RuleInspector instead of adding backend-specific methods to Dataplane.
type RuleInspector interface {
	// ReadRules returns whether rule inspection is active, the bridge or
	// dataplane target name, and the installed rule counters.
	ReadRules(
		ctx context.Context,
	) (configured bool, bridge string, rules []ovsreport.Rule, err error)
}
