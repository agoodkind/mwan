// Package dataplane defines the pluggable forwarding backend boundary shared
// between the controller loop, daemon startup, and the gRPC API server.
package dataplane

import (
	"context"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsreport"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

const (
	// NameKernel identifies the Linux kernel policy-routing dataplane.
	NameKernel = "kernel"
	// NameOVS identifies the Open vSwitch OpenFlow dataplane.
	NameOVS = "ovs"
)

// OpenFlowApply records the health probe snapshot associated with the most
// recent confirmed OpenFlow bundle update.
type OpenFlowApply struct {
	Health  map[string]wanstate.MemberHealth
	Success bool
}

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
	// UsesOpenFlow reports whether forwarding readiness depends on a confirmed
	// OpenFlow bundle apply rather than kernel routing table generation.
	UsesOpenFlow() bool
	// ReadOVSRules returns installed OpenFlow rules when the active dataplane
	// runs Open vSwitch.
	ReadOVSRules(ctx context.Context) (bool, string, []ovsreport.Rule, error)
}
