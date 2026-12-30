package ovsreport

// ReadTunnelNeighbors queries ovs-vswitchd for its
// internal tunnel neighbor cache over the Unix
// control socket. Hardware-offloaded DOCA ports do
// not emit Linux kernel netlink neighbor updates,
// and OVS exposes tunnel neighbors only through
// tnl/neigh/show. Polling this cache detects peer
// MAC changes needed to clear stuck NVIDIA OVS-DOCA
// tunnel drop rules (MWAN-883, MWAN-690).
//
// Remove the table-0 refresh caller after NVIDIA
// fixes tunnel neighbor revalidation in OVS-DOCA or
// an in-repo patch ships (MWAN-887).
//
// Example:
//
//	When tnl/neigh/show reports 192.0.2.1 with MAC
//	02:00:00:00:00:99 on br-underlay, this package
//	returns {192.0.2.1: "02:00:00:00:00:99"}.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
)

const (
	tunnelNeighborMethod    = "tnl/neigh/show"
	tunnelNeighborMinFields = 3
	tunnelNeighborMaxFields = 4
	tunnelNeighborStaleFlag = "STALE"
)

var (
	errTunnelNeighborRejected = errors.New("ovs-vswitchd rejected tnl/neigh/show")
	errTunnelNeighborFormat   = errors.New("unexpected ovs-vswitchd tnl/neigh/show format")
)

// ReadTunnelNeighbors returns active peer IP to
// hardware address mappings from ovs-vswitchd.
//
// Callstack: OVS worker > [tunnel neighbors] > ctl
//
// Called by:
//
//	module.evaluateTable0Refresh ->
//	readOVSTunnelNeighbors (tunnel_state.go)
//
// Calls:
//   - callControlSocket (report.go)
//   - unmarshalTunnelNeighbors (tunnel_neighbors.go)
//
// What it does:
//  1. Sends tnl/neigh/show over the bounded
//     ovs-vswitchd Unix control socket. DOCA
//     ports do not rely on Linux kernel neighbor
//     events, so OVS control socket state is the
//     only source of tunnel peer MAC changes.
//  2. Parses each active neighbor row into a
//     normalized peer IP to lowercase MAC map
//     and skips entries marked STALE.
//
// Example:
//
//	When OVS learns 192.0.2.1 -> 02:00:00:00:00:99,
//	ReadTunnelNeighbors returns that mapping so
//	mwan refreshes table 0 once.
func ReadTunnelNeighbors(
	ctx context.Context,
	socket string,
) (map[netip.Addr]string, error) {
	result, rpcErr, err := callControlSocket(ctx, socket, tunnelNeighborMethod, []string{})
	if err != nil {
		return nil, err
	}

	if rpcErr != "" {
		slog.ErrorContext(ctx, "OVS tunnel neighbor request rejected", "err", rpcErr)

		return nil, fmt.Errorf("%w: %s", errTunnelNeighborRejected, rpcErr)
	}

	return unmarshalTunnelNeighbors(result)
}

func unmarshalTunnelNeighbors(dump string) (map[netip.Addr]string, error) {
	entries := make(map[netip.Addr]string)

	for line := range strings.Lines(dump) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if strings.Trim(trimmed, "=") == "" {
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) == tunnelNeighborMinFields &&
			fields[0] == "IP" &&
			fields[1] == "MAC" &&
			fields[2] == "Bridge" {
			continue
		}

		if len(fields) < tunnelNeighborMinFields || len(fields) > tunnelNeighborMaxFields {
			slog.Error(
				"Invalid OVS tunnel neighbor row",
				"line",
				trimmed,
				"err",
				errTunnelNeighborFormat,
			)

			return nil, fmt.Errorf("%w: %q", errTunnelNeighborFormat, trimmed)
		}

		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			slog.Error("Invalid OVS tunnel neighbor IP", "line", trimmed, "err", err)

			return nil, fmt.Errorf("%w: invalid IP in %q", errTunnelNeighborFormat, trimmed)
		}

		mac, err := net.ParseMAC(fields[1])
		if err != nil {
			slog.Error("Invalid OVS tunnel neighbor MAC", "line", trimmed, "err", err)

			return nil, fmt.Errorf("%w: invalid MAC in %q", errTunnelNeighborFormat, trimmed)
		}

		if len(fields) == tunnelNeighborMaxFields {
			if strings.EqualFold(fields[3], tunnelNeighborStaleFlag) {
				continue
			}

			slog.Error(
				"Unexpected OVS tunnel neighbor flag",
				"line",
				trimmed,
				"err",
				errTunnelNeighborFormat,
			)

			return nil, fmt.Errorf("%w: unexpected flag in %q", errTunnelNeighborFormat, trimmed)
		}

		entries[addr.Unmap().WithZone("")] = strings.ToLower(mac.String())
	}

	return entries, nil
}
