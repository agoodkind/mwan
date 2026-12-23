// Package fault defines real failure injections applied
// on the load host during mwan-fieldtest prove runs.
//
// Example:
//
//	DropPackets(5) installs an "inet fieldtest_fault"
//	nftables rule to drop 5 UDP packets and requires
//	check "no-packet-loss" to fail.
package fault

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

// ErrHandlerMissing reports that Target omitted the
// host primitive required to apply a fault.
var ErrHandlerMissing = errors.New("fault host handler is not configured")

// Target specifies the load-host namespaces,
// interfaces, test route parameters, and host
// primitives wired by harness for fault injection.
type Target struct {
	ISPNamespace   string
	ISPInterface   string
	RouteNamespace string
	RoutePrefix    string
	RouteGateway   string
	RouteInterface string

	InstallDrop func(nsName string, iface string, count int) (func() error, error)
	DeleteRoute func(nsName string, prefix string, gateway string, iface string) error
	AddRoute    func(nsName string, prefix string, gateway string, iface string) error
}

// Fault names a real failure mode, pairs it with the
// check that must catch it, and applies it on the
// load host.
type Fault interface {
	Name() string
	Summary() string
	PairedCheck() string
	Apply(ctx context.Context, target Target) (func() error, error)
}

// DropPacketsFault installs an nftables drop rule in
// table "inet fieldtest_fault" on the load host.
type DropPacketsFault struct {
	Count int
}

// DropPackets returns a fault that drops count UDP
// packets on the load host via nftables.
//
// Callstack: tests > [fault]
//
// What it does:
//  1. Creates a DropPacketsFault configured for count.
//
// Example:
//
//	DropPackets(5) has Name "drop-packets-5" and
//	PairedCheck "no-packet-loss".
func DropPackets(count int) DropPacketsFault {
	return DropPacketsFault{Count: count}
}

// Name returns the stable identifier for this fault.
//
// Callstack: cli > [fault]
//
// What it does:
//  1. Formats "drop-packets-<count>".
//
// Example:
//
//	Count 5 -> "drop-packets-5".
func (item DropPacketsFault) Name() string {
	return fmt.Sprintf("drop-packets-%d", item.Count)
}

// Summary returns a plain-English description of this
// fault.
//
// Callstack: cli > [fault]
//
// What it does:
//  1. Formats the drop count description.
//
// Example:
//
//	Count 5 -> "drops 5 UDP packets via nftables".
func (item DropPacketsFault) Summary() string {
	return fmt.Sprintf("drops %d UDP packets via nftables", item.Count)
}

// PairedCheck returns "no-packet-loss".
//
// Callstack: harness > [fault]
//
// What it does:
//  1. Identifies the check that must fail during prove.
//
// Example:
//
//	"no-packet-loss"
func (DropPacketsFault) PairedCheck() string {
	return "no-packet-loss"
}

// Apply installs the nftables drop rule through
// target.InstallDrop and returns a cleanup closure.
//
// Callstack: harness > [fault] > host
//
// What it does:
//  1. Rejects a nil InstallDrop handler.
//  2. Installs the drop rule in target.ISPNamespace
//     on target.ISPInterface.
//  3. Returns the undo callback for journal cleanup.
//
// Example target input:
//
//	Target{ISPNamespace: "isp", ISPInterface: "nic1"}
func (item DropPacketsFault) Apply(_ context.Context, target Target) (func() error, error) {
	if target.InstallDrop == nil {
		slog.Error("drop-packets fault handler missing", "err", ErrHandlerMissing)

		return nil, fmt.Errorf("apply %s: %w", item.Name(), ErrHandlerMissing)
	}

	cleanup, err := target.InstallDrop(target.ISPNamespace, target.ISPInterface, item.Count)
	if err != nil {
		slog.Error("apply drop-packets fault failed", "count", item.Count, "err", err)

		return nil, fmt.Errorf("apply %s: %w", item.Name(), err)
	}

	return cleanup, nil
}

// RemoveRouteFault removes the configured test route
// inside the load host via netlink.
type RemoveRouteFault struct{}

// RemoveRoute returns a fault that deletes the test
// route on the load host via netlink.
//
// Callstack: tests > [fault]
//
// What it does:
//  1. Returns a RemoveRouteFault value.
//
// Example:
//
//	RemoveRoute() has Name "remove-route" and
//	PairedCheck "no-route-removed".
func RemoveRoute() RemoveRouteFault {
	return RemoveRouteFault{}
}

// Name returns "remove-route".
//
// Callstack: cli > [fault]
//
// What it does:
//  1. Returns the constant fault identifier.
//
// Example:
//
//	"remove-route"
func (RemoveRouteFault) Name() string {
	return "remove-route"
}

// Summary returns a plain-English description of this
// fault.
//
// Callstack: cli > [fault]
//
// What it does:
//  1. Explains that the test route is deleted via
//     netlink.
//
// Example:
//
//	"removes the test route via netlink"
func (RemoveRouteFault) Summary() string {
	return "removes the test route via netlink"
}

// PairedCheck returns "no-route-removed".
//
// Callstack: harness > [fault]
//
// What it does:
//  1. Identifies the check that must fail during prove.
//
// Example:
//
//	"no-route-removed"
func (RemoveRouteFault) PairedCheck() string {
	return "no-route-removed"
}

// Apply deletes target's test route via target.DeleteRoute
// and returns a cleanup closure that re-adds it.
//
// Callstack: harness > [fault] > host
//
// What it does:
//  1. Rejects nil DeleteRoute or AddRoute handlers.
//  2. Removes the test route from target.RouteNamespace.
//  3. Returns an undo function that re-adds the route.
//
// Example target input:
//
//	Target{RouteNamespace: "probe", RoutePrefix: "0.0.0.0/0"}
func (RemoveRouteFault) Apply(_ context.Context, target Target) (func() error, error) {
	if target.DeleteRoute == nil || target.AddRoute == nil {
		slog.Error("remove-route fault handler missing", "err", ErrHandlerMissing)

		return nil, fmt.Errorf("apply remove-route: %w", ErrHandlerMissing)
	}

	if err := target.DeleteRoute(
		target.RouteNamespace,
		target.RoutePrefix,
		target.RouteGateway,
		target.RouteInterface,
	); err != nil {
		slog.Error("apply remove-route fault failed", "prefix", target.RoutePrefix, "err", err)

		return nil, fmt.Errorf("apply remove-route: %w", err)
	}

	return func() error {
		return target.AddRoute(
			target.RouteNamespace,
			target.RoutePrefix,
			target.RouteGateway,
			target.RouteInterface,
		)
	}, nil
}
