// Package kernel implements the Linux kernel policy-routing dataplane.
package kernel

import (
	"context"

	"goodkind.io/mwan/daemon/internal/dataplane"
	"goodkind.io/mwan/daemon/internal/ovsreport"
)

// Dataplane runs NPT, wan.routes, and steering modules against the Linux
// kernel routing tables and nftables firewall.
type Dataplane struct{}

// New returns the Linux kernel dataplane implementation.
//
// Daemon startup selects kernel.New when network.json does not configure OVS.
//
// Example:
//
//	Starting mwan-daemon on a Linux policy-routing gateway selects kernel.New
//	and reports dataplane "kernel" in GetStatus.
func New() Dataplane {
	return Dataplane{}
}

// Name returns the kernel dataplane identifier.
//
// Reload validation compares Name against the next loaded configuration and
// rejects a switch to OVS without restarting mwan-daemon.
//
// Example:
//
//	GetStatus returns dataplane "kernel" on a Linux routing gateway.
func (Dataplane) Name() string {
	return dataplane.NameKernel
}

// ModuleNames returns base unchanged because the role definition already lists
// Linux kernel forwarding modules in reconciliation order.
//
// Controller startup calls ModuleNames when selecting modules to initialize.
//
// Example:
//
//	For role "wan", ModuleNames keeps npt, wan.routes, and steering active.
func (Dataplane) ModuleNames(base []string) []string {
	out := make([]string, len(base))
	copy(out, base)

	return out
}

// UsesOpenFlow reports false because kernel forwarding readiness evaluates
// Linux routing table generations and member health verdicts.
//
// Controller reconciliation calls UsesOpenFlow when choosing readiness rules.
//
// Example:
//
//	Reconciling a Linux gateway checks routing generation rather than OpenFlow
//	bundle confirmations.
func (Dataplane) UsesOpenFlow() bool {
	return false
}

// ReadOVSRules reports that OVS is inactive on a kernel dataplane gateway.
//
// gRPC GetOVSRules calls ReadOVSRules and returns an inactive response without
// querying ovs-vswitchd.
//
// Example:
//
//	Running mwan-cli ovs-rules against a kernel gateway reports OVS disabled.
func (Dataplane) ReadOVSRules(_ context.Context) (bool, string, []ovsreport.Rule, error) {
	return false, "", nil, nil
}
