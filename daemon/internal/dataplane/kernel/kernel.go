// Package kernel implements the Linux kernel policy-routing dataplane.
package kernel

import (
	"goodkind.io/mwan/daemon/internal/dataplane"
)

// Dataplane runs NPT, wan.routes, and steering modules against the Linux
// kernel routing tables and nftables firewall.
type Dataplane struct{}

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

// ModuleNames returns a copy of base unchanged
// for Linux kernel forwarding.
//
// Callstack: start > controller > [kernel] > loop
//
// Called by:
//
//	controller.New -> Config.moduleNames
//	(roles.go)
//
// Calls:
//   - none (copies base slice)
//
// What it does:
//  1. Clones base so the role keeps npt,
//     wan.routes, and steering in order.
//
// Example:
//
//	For role "wan", ModuleNames keeps npt,
//	wan.routes, and steering active.
func (Dataplane) ModuleNames(base []string) []string {
	out := make([]string, len(base))
	copy(out, base)

	return out
}
