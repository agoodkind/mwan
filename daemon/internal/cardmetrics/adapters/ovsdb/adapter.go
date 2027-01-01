// Package ovsdb implements cardmetrics.OVSDBSource over the local
// OVSDB Unix socket.
//
// Example:
//
//	Input:  socket "/run/openvswitch/db.sock", bridge "br-wan"
//	Output: OVSDBSample with bridge datapath ID, other_config, and interfaces
package ovsdb

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

// Adapter implements cardmetrics.OVSDBSource over a Unix socket.
type Adapter struct{}

// New constructs an OVSDB OVSDBSource adapter.
//
// Example:
//
//	Input:  none
//	Output: ready *Adapter implementing cardmetrics.OVSDBSource
func New() *Adapter {
	return &Adapter{}
}

// CollectOVSDB queries OVSDB for bridge metadata and interface status.
//
// Example:
//
//	Input:  socket "/run/openvswitch/db.sock", bridge "br-wan"
//	Output: OVSDBSample populated with DatapathID and interface states
func (*Adapter) CollectOVSDB(
	ctx context.Context,
	socket string,
	bridge string,
) (*cardmetrics.OVSDBSample, error) {
	sample, err := cardmetrics.CollectOVSDB(ctx, socket, bridge)
	if err != nil {
		slog.WarnContext(ctx, "ovsdb: collect failed", "bridge", bridge, "err", err)

		return nil, fmt.Errorf("collect OVSDB %s: %w", bridge, err)
	}

	return sample, nil
}
