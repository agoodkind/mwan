// Package kernel provides the Linux kernel policy-routing dataplane
// and its controller modules.
package kernel

import (
	"context"

	"goodkind.io/mwan/core/dataplane"
	"goodkind.io/mwan/core/forwarding"
)

// Dataplane runs NPT, wan.routes, and steering modules against Linux
// routing tables and nftables firewall rules.
type Dataplane struct {
	preserved func(context.Context) (forwarding.State, error)
}

// NewDataplane returns the pure-Go kernel dataplane descriptor.
//
// Callstack: start > daemon > [kernel] > loop
//
// Called by:
//
//	daemon runtime and controller unit tests.
//
// What it does:
//  1. Builds a kernel Dataplane descriptor with an optional
//     preserved-forwarding reader for graceful restarts.
//
// Example:
//
//	NewDataplane().Name() -> "kernel"
func NewDataplane(
	preserved ...func(context.Context) (forwarding.State, error),
) Dataplane {
	var reader func(context.Context) (forwarding.State, error)
	if len(preserved) > 0 {
		reader = preserved[0]
	}

	return Dataplane{preserved: reader}
}

// PreservedForwarding reports which address families still have
// steering rules active in the dataplane.
//
// Callstack: start > bgp > [kernel] > preserved
//
// Called by:
//
//	BGPRunner.Start (service.go)
//
// What it does:
//  1. Delegates to the configured reader when set, or reports
//     cold start with neither family preserved.
//
// Example:
//
//	Cold start -> forwarding.State{IPv4: false, IPv6: false}
func (d Dataplane) PreservedForwarding(ctx context.Context) (forwarding.State, error) {
	if d.preserved == nil {
		return forwarding.State{IPv4: false, IPv6: false}, nil
	}

	return d.preserved(ctx)
}

// Name returns the kernel dataplane identifier.
//
// Callstack: start > reload > [kernel] > validate
//
// Called by:
//
//	reload validation and status reporting.
//
// What it does:
//  1. Returns "kernel" so reload validation detects dataplane switches.
//
// Example:
//
//	NewDataplane().Name() -> "kernel"
func (Dataplane) Name() string {
	return dataplane.NameKernel
}

// ModuleNames extends base with the Linux kernel forwarding modules
// in reconciliation order.
//
// Callstack: start > controller > [kernel] > loop
//
// Called by:
//
//	controller.New -> Config.moduleNames (roles.go)
//	moduleconfig.Build (roles.go)
//
// What it does:
//  1. Inserts npt and wan.routes immediately after firewall so
//     policy routing tables exist before BGP sessions run.
//  2. Appends steering after bgp_sessions.
//
// Example:
//
//	["links", "firewall", "bgp_sessions"] ->
//	["links", "firewall", "npt", "wan.routes", "bgp_sessions", "steering"]
func (Dataplane) ModuleNames(base []string) []string {
	const kernelModuleCount = 3

	out := make([]string, 0, len(base)+kernelModuleCount)
	for _, name := range base {
		out = append(out, name)
		if name == "firewall" {
			out = append(out, "npt", "wan.routes")
		}
	}

	return append(out, "steering")
}
