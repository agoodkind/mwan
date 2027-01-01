// Package ovsdpctl reads constant-time OVS switch totals over the
// ovs-vswitchd Unix control socket when metrics/show is unavailable (such as
// standard upstream Linux Open vSwitch in container tests).
//
// Example:
//
//	Input:  SwitchTelemetryRequest for a Linux netns OVS switch
//	Output: SwitchTelemetrySample with AggregateOnly datapath and conntrack totals
package ovsdpctl

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/ovsctl"
)

const (
	revFlowTableCounterName = "rev_flow_table"
	decimalBase             = 10
	bitSize64               = 64
)

// ErrUnknownFormat indicates a dpctl reply lacked an expected counter layout.
var ErrUnknownFormat = errors.New("unknown ovs-vswitchd dpctl output format")

// Adapter implements cardmetrics.SwitchTelemetrySource using constant-time
// dpctl/show, dpctl/offload-stats-show, dpctl/ct-get-nconns, coverage, and PMD
// stats queries.
type Adapter struct{}

// New constructs a constant-time dpctl SwitchTelemetrySource adapter.
//
// Example:
//
//	Input:  none
//	Output: ready *Adapter implementing cardmetrics.SwitchTelemetrySource
func New() *Adapter {
	return &Adapter{}
}

// CollectSwitchTelemetry reads switch totals without dumping flow or conntrack
// tables and marks unavailable detail metrics with AggregateOnly.
//
// Example:
//
//	Input:  SwitchTelemetryRequest targeting an upstream Linux OVS switch
//	Output: SwitchTelemetrySample with FlowsTotal and Conntrack Total populated
func (*Adapter) CollectSwitchTelemetry(
	ctx context.Context,
	req cardmetrics.SwitchTelemetryRequest,
) (*cardmetrics.SwitchTelemetrySample, error) {
	socket := req.ControlSocketOverride
	if socket == "" {
		resolved, err := ovsctl.ResolveSocket(ctx, req.OVS)
		if err != nil {
			slog.WarnContext(ctx, "ovsdpctl: resolve control socket failed", "err", err)

			return nil, fmt.Errorf("resolve OVS control socket: %w", err)
		}

		socket = resolved
	}

	datapath, err := collectDatapath(ctx, socket)
	if err != nil {
		return nil, err
	}

	conntrack, err := collectConntrack(ctx, socket, req.ConntrackLimit, req.NATPortLimit)
	if err != nil {
		return nil, err
	}

	var pmds []cardmetrics.PMDThreadMetric
	if rawPMD, pmdErr := ovsctl.Call(
		ctx,
		socket,
		"dpif-netdev/pmd-stats-show",
		nil,
	); pmdErr == nil {
		pmds = cardmetrics.ParseOVSPMDStats(rawPMD)
	}

	var warnings []string
	if conntrack != nil && conntrack.Total > 0 &&
		req.OVS != nil && req.OVS.Metrics != nil && req.OVS.Metrics.Alerts != nil &&
		req.OVS.Metrics.Alerts.ConntrackIPv6DestinationsMax != nil {
		warnings = append(
			warnings,
			"OVS connection totals cannot measure the distinct IPv6 destination threshold",
		)
	}

	return &cardmetrics.SwitchTelemetrySample{
		Datapath:   datapath,
		Conntrack:  conntrack,
		PMDThreads: pmds,
		Warnings:   warnings,
	}, nil
}

func collectDatapath(ctx context.Context, socket string) (*cardmetrics.OVSDatapathMetrics, error) {
	show, err := ovsctl.Call(ctx, socket, "dpctl/show", nil)
	if err != nil {
		slog.WarnContext(ctx, "ovsdpctl: dpctl/show failed", "err", err)

		return nil, fmt.Errorf("query dpctl/show: %w", err)
	}

	var metrics cardmetrics.OVSDatapathMetrics
	metrics.AggregateOnly = true
	if err := readTotals(show, map[string]*uint64{"flows": &metrics.FlowsTotal}); err != nil {
		return nil, err
	}

	if strings.HasPrefix(strings.TrimSpace(show), "doca@") {
		offload, offloadErr := collectOffloadStats(ctx, socket)
		if offloadErr != nil {
			return nil, offloadErr
		}

		metrics.Offload = offload
	}

	revisions, err := readControlCount(
		ctx,
		socket,
		"coverage/read-counter",
		[]string{revFlowTableCounterName},
	)
	if err != nil {
		return nil, err
	}

	metrics.RevFlowTable = &revisions

	return &metrics, nil
}

func collectOffloadStats(ctx context.Context, socket string) (*cardmetrics.OffloadStats, error) {
	stats, err := ovsctl.Call(ctx, socket, "dpctl/offload-stats-show", nil)
	if err != nil {
		slog.WarnContext(ctx, "ovsdpctl: offload-stats-show failed", "err", err)

		return nil, fmt.Errorf("query dpctl/offload-stats-show: %w", err)
	}

	var offload cardmetrics.OffloadStats
	err = readTotals(
		stats,
		map[string]*uint64{
			"Total Inserted offloads":      &offload.Inserted,
			"Total Enqueued offloads":      &offload.Pending,
			"Total CT bi-dir Connections":  &offload.Bidirectional,
			"Total CT uni-dir Connections": &offload.Unidirectional,
		},
	)
	if err != nil {
		return nil, err
	}

	return &offload, nil
}

func collectConntrack(
	ctx context.Context,
	socket string,
	configuredLimit *uint32,
	natPortLimit *uint32,
) (*cardmetrics.ConntrackMetrics, error) {
	count, err := readControlCount(ctx, socket, "dpctl/ct-get-nconns", nil)
	if err != nil {
		return nil, err
	}

	var metrics cardmetrics.ConntrackMetrics
	metrics.AggregateOnly = true
	metrics.Total = count
	metrics.ConfiguredLimit = configuredLimit
	metrics.NATPortLimit = natPortLimit

	return &metrics, nil
}

func readControlCount(
	ctx context.Context,
	socket string,
	method string,
	params []string,
) (uint64, error) {
	raw, err := ovsctl.Call(ctx, socket, method, params)
	if err != nil {
		slog.WarnContext(ctx, "ovsdpctl: control counter call failed", "method", method, "err", err)

		return 0, fmt.Errorf("query %s: %w", method, err)
	}

	return parseCount(method, raw)
}

func parseCount(name, raw string) (uint64, error) {
	value, err := strconv.ParseUint(strings.TrimSpace(raw), decimalBase, bitSize64)
	if err != nil {
		slog.Warn("ovsdpctl: invalid counter value", "counter", name, "err", err)

		return 0, fmt.Errorf("%w: %s: %w", ErrUnknownFormat, name, err)
	}

	return value, nil
}

func readTotals(raw string, counters map[string]*uint64) error {
	for line := range strings.Lines(raw) {
		label, number, _ := strings.Cut(line, ":")
		name := strings.Join(strings.Fields(label), " ")
		dest, wanted := counters[name]
		if !wanted {
			continue
		}

		if dest == nil {
			slog.Warn(
				"ovsdpctl: duplicate switch counter",
				"counter",
				name,
				"err",
				ErrUnknownFormat,
			)

			return fmt.Errorf("%w: duplicate %s", ErrUnknownFormat, name)
		}

		value, err := parseCount(name, number)
		if err != nil {
			return err
		}

		*dest = value
		counters[name] = nil
	}

	for name, dest := range counters {
		if dest != nil {
			slog.Warn("ovsdpctl: missing switch counter", "counter", name, "err", ErrUnknownFormat)

			return fmt.Errorf("%w: missing %s", ErrUnknownFormat, name)
		}
	}

	return nil
}
