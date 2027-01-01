// Package ovsmetrics reads OVS-DOCA's native metrics/show
// Prometheus exposition in one constant-time RPC and decodes it into
// cardmetrics domain structs.
//
// Example:
//
//	Input:  SwitchTelemetryRequest for a BlueField-2 OVS-DOCA switch
//	Output: SwitchTelemetrySample populated in ~9 ms without flow dumps
package ovsmetrics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/ovsctl"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/promparse"
)

// ErrUnsupported indicates ovs-vswitchd does not implement metrics/show
// (for example, standard upstream Linux Open vSwitch in container tests).
var ErrUnsupported = errors.New("ovs-vswitchd does not support metrics/show")

// Adapter implements cardmetrics.SwitchTelemetrySource over the local
// ovs-vswitchd Unix control socket using metrics/show -d.
type Adapter struct{}

// New constructs an OVS-DOCA metrics/show SwitchTelemetrySource adapter.
//
// Example:
//
//	Input:  none
//	Output: ready *Adapter implementing cardmetrics.SwitchTelemetrySource
func New() *Adapter {
	return &Adapter{}
}

// CollectSwitchTelemetry queries metrics/show -d on ovs-vswitchd and parses
// the Prometheus text reply into a cardmetrics.SwitchTelemetrySample.
//
// When ovs-vswitchd rejects metrics/show as an invalid command, this method
// returns ErrUnsupported so callers can fall back to ovsdpctl.
//
// Example:
//
//	Input:  SwitchTelemetryRequest with OVS config and conntrack limits
//	Output: SwitchTelemetrySample with datapath, conntrack, and PMD metrics
func (*Adapter) CollectSwitchTelemetry(
	ctx context.Context,
	req cardmetrics.SwitchTelemetryRequest,
) (*cardmetrics.SwitchTelemetrySample, error) {
	socket := req.ControlSocketOverride
	if socket == "" {
		resolved, err := ovsctl.ResolveSocket(ctx, req.OVS)
		if err != nil {
			slog.WarnContext(ctx, "ovsmetrics: resolve control socket failed", "err", err)

			return nil, fmt.Errorf("resolve OVS control socket: %w", err)
		}

		socket = resolved
	}

	raw, err := ovsctl.Call(ctx, socket, "metrics/show", []string{"-d"})
	if err != nil {
		if errors.Is(err, ovsctl.ErrRejected) &&
			strings.Contains(err.Error(), "is not a valid command") {
			return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
		}

		slog.WarnContext(ctx, "ovsmetrics: metrics/show call failed", "err", err)

		return nil, fmt.Errorf("query metrics/show: %w", err)
	}

	sample, err := promparse.Parse(strings.NewReader(raw), req.ConntrackLimit, req.NATPortLimit)
	if err != nil {
		slog.WarnContext(ctx, "ovsmetrics: parse metrics/show failed", "err", err)

		return nil, fmt.Errorf("parse metrics/show: %w", err)
	}

	return sample, nil
}
