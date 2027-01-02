package netlink

import (
	"context"
	"fmt"
	"log/slog"

	vnetlink "github.com/vishvananda/netlink"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/netstate"
)

const (
	httpFamilyV6    = "inet6"
	ipv6AddressBits = 128
)

type monitorHandleAdapter struct {
	events <-chan netstate.Event
}

func (m monitorHandleAdapter) Events() <-chan netstate.Event { return m.events }

// MonitorFactory opens kernel link/address/route monitors for core/controller.
//
// Callstack: start > runtime > [netlink] > monitor
//
// Called by:
//
//	daemon runtime controller setup and BGP FIB reconciler.
//
// What it does:
//  1. Returns a controller.MonitorFactory backed by netif.NewMonitor.
//
// Example:
//
//	MonitorConfig{Iface: "enwan0"} -> live netlink MonitorHandle
func MonitorFactory() controller.MonitorFactory {
	return func(
		ctx context.Context,
		log *slog.Logger,
		cfg controller.MonitorConfig,
	) controller.MonitorHandle {
		mon := NewMonitor(
			ctx,
			log,
			MonitorConfig{
				Iface:        cfg.Iface,
				Connection:   cfg.Connection,
				ConnectionID: cfg.ConnectionID,
			},
		)

		return monitorHandleAdapter{events: mon.Events}
	}
}

// NewSysctl returns a Linux /proc/sys sysctl runner for core/controller.
//
// Callstack: start > runtime > [netlink] > sysctl
//
// Called by:
//
//	daemon runtime controller setup.
//
// What it does:
//  1. Creates a ProcSysctlRunner bound to log and dryRun.
//
// Example:
//
//	With dryRun disabled, writes to net.ipv4.ip_forward modify
//	/proc/sys/net/ipv4/ip_forward directly.
func NewSysctl(log *slog.Logger, dryRun bool) *ProcSysctlRunner {
	return NewProcSysctlRunner(log, dryRun)
}

// LinkIndexByName resolves an interface name to its Linux kernel index.
//
// Callstack: npt > [netlink] > rtnetlink
//
// Called by:
//
//	core/kernel/npt eBPF policy planning and edge release.
//
// What it does:
//  1. Queries vishvananda/netlink for name and returns its index.
//
// Example:
//
//	Input:  "enwan0"
//	Output: 7
func LinkIndexByName(name string) (int, error) {
	link, err := vnetlink.LinkByName(name)
	if err != nil {
		slog.Warn("netlink: link by name failed", "name", name, "err", err)

		return 0, fmt.Errorf("link by name %s: %w", name, err)
	}

	return link.Attrs().Index, nil
}

// LinkMatchesIdentity verifies that link index still has name and identity.
//
// Callstack: npt > edge_release > [netlink]
//
// Called by:
//
//	core/kernel/npt edge link verification.
//
// What it does:
//  1. Confirms link index exists, matches name, and matches identity.
//
// Example:
//
//	Input:  index=7, name="enwan0", identity="mac:02:00:00:00:00:01"
//	Output: true
func LinkMatchesIdentity(index int, name string, identity string) (bool, error) {
	link, err := vnetlink.LinkByIndex(index)
	if err != nil {
		slog.Warn("netlink: link by index failed", "index", index, "err", err)

		return false, fmt.Errorf("link by index %d: %w", index, err)
	}

	if name != "" && link.Attrs().Name != name {
		return false, nil
	}

	return linkMatchesIdentity(link, index, identity), nil
}
