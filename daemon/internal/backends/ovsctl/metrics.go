package ovsctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"goodkind.io/mwan/core/cardmetrics"
)

// ErrMetricsShowUnsupported indicates ovs-vswitchd does not implement
// metrics/show (such as upstream Linux Open vSwitch in container tests).
var ErrMetricsShowUnsupported = errors.New("ovs-vswitchd does not support metrics/show")

// ErrMissingMetricsParser indicates NewMetrics received a nil parser.
var ErrMissingMetricsParser = errors.New("ovsctl: metrics/show parser is required")

// MetricsParser decodes Prometheus text into a SwitchTelemetrySample.
type MetricsParser func(
	reader io.Reader,
	conntrackLimit *uint32,
	natPortLimit *uint32,
) (*cardmetrics.SwitchTelemetrySample, error)

// MetricsAdapter implements cardmetrics.SwitchTelemetrySource over the local
// ovs-vswitchd Unix control socket using metrics/show -d.
type MetricsAdapter struct {
	parse MetricsParser
}

// NewMetrics constructs an OVS-DOCA metrics/show SwitchTelemetrySource adapter.
//
// Example:
//
//	Input:  telemetry.ParsePrometheus
//	Output: ready *MetricsAdapter implementing cardmetrics.SwitchTelemetrySource
func NewMetrics(parse MetricsParser) *MetricsAdapter {
	return &MetricsAdapter{parse: parse}
}

// CollectSwitchTelemetry queries metrics/show -d on ovs-vswitchd and parses
// the Prometheus text reply into a cardmetrics.SwitchTelemetrySample.
//
// When ovs-vswitchd rejects metrics/show as an invalid command, this method
// returns ErrMetricsShowUnsupported so callers can fall back to DPCTLAdapter.
//
// Example:
//
//	Input:  SwitchTelemetryRequest with OVS config and conntrack limits
//	Output: SwitchTelemetrySample with datapath, conntrack, and PMD metrics
func (a *MetricsAdapter) CollectSwitchTelemetry(
	ctx context.Context,
	req cardmetrics.SwitchTelemetryRequest,
) (*cardmetrics.SwitchTelemetrySample, error) {
	if a == nil || a.parse == nil {
		return nil, ErrMissingMetricsParser
	}

	socket := req.ControlSocketOverride
	if socket == "" {
		resolved, err := ResolveSocket(ctx, req.OVS)
		if err != nil {
			slog.WarnContext(ctx, "ovsmetrics: resolve control socket failed", "err", err)

			return nil, fmt.Errorf("resolve OVS control socket: %w", err)
		}

		socket = resolved
	}

	raw, err := Call(ctx, socket, "metrics/show", []string{"-d"})
	if err != nil {
		if errors.Is(err, ErrRejected) &&
			strings.Contains(err.Error(), "is not a valid command") {
			return nil, fmt.Errorf("%w: %w", ErrMetricsShowUnsupported, err)
		}

		slog.WarnContext(ctx, "ovsmetrics: metrics/show call failed", "err", err)

		return nil, fmt.Errorf("query metrics/show: %w", err)
	}

	sample, err := a.parse(strings.NewReader(raw), req.ConntrackLimit, req.NATPortLimit)
	if err != nil {
		slog.WarnContext(ctx, "ovsmetrics: parse metrics/show failed", "err", err)

		return nil, fmt.Errorf("parse metrics/show: %w", err)
	}

	return sample, nil
}
