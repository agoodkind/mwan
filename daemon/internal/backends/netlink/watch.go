// Package netlink implements Linux netlink adapters for
// core/watch and core/health.
package netlink

import (
	"context"
	"log/slog"

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/daemon/internal/netif"
)

// WatchSource implements core/watch.StreamSource using
// Linux netlink link, address, and route subscriptions.
type WatchSource struct{}

// NewWatchSource creates a Linux netlink watcher source.
//
// Callstack: start > runtime > [netlink watch]
//
// Called by:
//
//	WatchRunner.Start (service.go)
//
// What it does:
//  1. Returns a WatchSource that opens netif.Monitor
//     subscriptions per configured connection.
//
// Example:
//
//	Daemon startup wires NewWatchSource into
//	watch.New so kernel link changes update wanstate.
func NewWatchSource() WatchSource {
	return WatchSource{}
}

// WatchConnection opens a netif.Monitor for connection
// and returns its parsed event channel.
//
// Callstack: start > watch > [netlink] > netif
//
// Called by:
//
//	startObservers (core/watch/watch.go)
//
// Calls:
//   - netif.NewMonitor (in netif)
//
// What it does:
//  1. Builds netif.MonitorConfig from connection.
//  2. Starts a Linux netlink monitor and returns its
//     Events channel.
//
// Example:
//
//	Watching enwan0 emits a full snapshot followed by
//	address and carrier deltas until ctx cancels.
func (WatchSource) WatchConnection(
	ctx context.Context,
	log *slog.Logger,
	connection interfaceintent.Connection,
) <-chan netstate.Event {
	config := netif.MonitorConfig{
		Iface:        connection.Name,
		ConnectionID: connection.ID.String(),
		Connection:   nil,
	}
	if connection.Link != nil {
		config.Connection = &connection
	}

	monitor := netif.NewMonitor(ctx, log, config)

	return monitor.Events
}
