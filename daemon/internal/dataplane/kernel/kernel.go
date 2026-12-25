// Package kernel implements the Linux kernel policy-routing dataplane.
package kernel

import (
	"github.com/google/nftables"

	"goodkind.io/mwan/daemon/internal/dataplane"
)

// Dataplane runs NPT, wan.routes, and steering modules against the Linux
// kernel routing tables and nftables firewall.
type Dataplane struct {
	readRules func() ([]*nftables.Rule, error)
}

// New returns the Linux kernel dataplane.
//
// Callstack: start > daemon > [kernel] > loop
//
// Called by:
//
//	loadStartupState -> selectDataplane
//	(manifest.go)
//	newDocumentReloader -> selectDataplane
//	(manifest.go)
//
// Calls:
//   - none (returns Dataplane value)
//
// What it does:
//  1. Returns a kernel Dataplane value for
//     Linux policy routing and nftables.
//
// Example:
//
//	Starting mwan-daemon without OVS picks
//	kernel.New and reports dataplane "kernel".
func New() Dataplane {
	return Dataplane{readRules: nil}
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

// ModuleNames extends base with the Linux
// kernel forwarding modules in reconciliation
// order.
//
// Callstack: start > controller > [kernel] > loop
//
// Called by:
//
//	controller.New -> Config.moduleNames
//	(roles.go)
//	moduleconfig.Build (roles.go)
//
// Calls:
//   - none (builds ordered slice)
//
// What it does:
//  1. Inserts npt and wan.routes right after
//     firewall so policy routing tables exist
//     before BGP sessions and steering run.
//  2. Appends steering after bgp_sessions.
//
// Example:
//
//	For role "wan", ModuleNames produces links,
//	autoconfiguration, addresses, resolver,
//	firewall, npt, wan.routes, bgp_sessions,
//	and steering.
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
