package ovsctl

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/dataplane"
)

const tunnelNeighborMethod = "tnl/neigh/show"

// ReadTunnelNeighbors returns active peer IP to MAC
// mappings from ovs-vswitchd over the control socket.
//
// Callstack: OVS worker > [tunnel neighbors] > ctl
//
// Called by:
//
//	module.evaluateTable0Refresh (tunnel_state.go)
//
// Calls:
//   - Call (client.go)
//   - dataplane.ParseOVSTunnelNeighbors (in core/dataplane)
//
// What it does:
//  1. Sends tnl/neigh/show over socket with ctx
//     deadline enforcement.
//  2. Parses active neighbor rows and ignores STALE
//     entries.
//
// Example:
//
//	When OVS learns 192.0.2.1 -> 02:00:00:00:00:99,
//	ReadTunnelNeighbors returns that mapping so mwan
//	refreshes table 0 once.
func ReadTunnelNeighbors(
	ctx context.Context,
	socket string,
) (map[netip.Addr]string, error) {
	raw, err := Call(ctx, socket, tunnelNeighborMethod, nil)
	if err != nil {
		slog.ErrorContext(ctx, "OVS tunnel neighbor request failed", "err", err)

		return nil, fmt.Errorf("query OVS tunnel neighbors: %w", err)
	}

	neighbors, err := dataplane.ParseOVSTunnelNeighbors(raw)
	if err != nil {
		slog.WarnContext(ctx, "ovsctl: parse OVS tunnel neighbors failed", "err", err)

		return nil, fmt.Errorf("parse OVS tunnel neighbors: %w", err)
	}

	return neighbors, nil
}
