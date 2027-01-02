package restconf

// Operational state projection for daemon card-metrics exposes live card,
// switch, offload, conntrack, and daemon telemetry stored in wanstate to
// datastore and RESTCONF readers.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/wanstate"
)

const (
	cardMetricsBasePath      = "/goodkind-mwan-steering:daemon/card-metrics"
	cardMetricsBaseLeafCount = 24
)

func registerCardMetricsProvider(
	ctx context.Context,
	pub DatastorePublisher,
	store *wanstate.Store,
) error {
	provider := func(_ context.Context, _ string) ([]Item, error) {
		return CardMetricsLiveItems(store.Snapshot().CardMetrics)
	}
	if err := pub.RegisterProvider(ctx, moduleSteering, cardMetricsBasePath, provider); err != nil {
		slog.ErrorContext(ctx, "wanconfig: register card-metrics provider failed", "err", err)

		return fmt.Errorf("register card-metrics provider: %w", err)
	}

	return nil
}

// CardMetricsLiveItems projects snap into YANG leaf
// items under /goodkind-mwan-steering:daemon/card-metrics.
//
// Callstack: publish > restconf > [card metrics]
//
// Called by:
//
//	RegisterCardMetricsProvider (cardmetrics.go)
//
// What it does:
//  1. Encodes snap as JSON and populates summary
//     count, timestamp, and payload leaves.
//  2. Returns nil when snap is nil.
//
// Example:
//
//	A snapshot with two recorded events produces
//	JSON payload, event count, and timestamp items.
func CardMetricsLiveItems(snap *cardmetrics.Snapshot) ([]Item, error) {
	if snap == nil {
		return nil, nil
	}

	encoded, err := json.Marshal(snap)
	if err != nil {
		slog.Error("wanconfig: encode card metrics snapshot failed", "err", err)

		return nil, fmt.Errorf("encode card metrics snapshot: %w", err)
	}

	summary := snap.Summary
	items := make([]Item, 0, cardMetricsBaseLeafCount)

	if !snap.CollectedAt.IsZero() {
		items = appendCardLeaf(
			items,
			"collected-at",
			snap.CollectedAt.UTC().Format(time.RFC3339Nano),
		)
	}

	if snap.Bridge != "" {
		items = appendCardLeaf(items, "bridge", snap.Bridge)
	}

	items = appendCardLeaf(items, "interval-millis", formatUint64(uint64(snap.IntervalMillis)))
	items = appendCardLeaf(items, "sample-sequence", formatUint64(snap.SampleSequence))

	items = appendMeasuredUint64(items, "chip-internal-oob-total", summary.ChipInternalOOBTotal)
	items = appendMeasuredUint64(items, "chip-internal-oob-per-sec", summary.ChipInternalOOBPerSec)
	items = appendMeasuredUint64(items, "hairpin-oob-total", summary.HairpinOOBTotal)
	items = appendMeasuredUint64(items, "dp-flows-total", summary.DPFlowsTotal)
	items = appendMeasuredUint64(items, "dp-flows-offloaded", summary.DPFlowsOffloaded)
	items = appendMeasuredUint64(items, "dp-flows-software", summary.DPFlowsSoftware)
	items = appendMeasuredUint64(items, "sw-packets-per-sec", summary.SWPacketsPerSec)
	items = appendMeasuredUint8(items, "chip-share-percent", summary.ChipSharePercent)
	items = appendMeasuredUint32(items, "stuck-drop-flows", summary.StuckDropFlows)
	items = appendMeasuredUint64(items, "conntrack-total", summary.ConntrackTotal)
	items = appendMeasuredUint32(
		items,
		"conntrack-ipv6-destinations",
		summary.ConntrackIPv6Destinations,
	)
	items = appendMeasuredUint64(items, "learned-table6-entries", summary.LearnedTable6Entries)
	items = appendMeasuredUint64(items, "rev-flow-table-per-sec", summary.RevFlowTablePerSec)
	items = appendMeasuredUint64(items, "table0-refreshes-per-min", summary.Table0RefreshesPerMin)
	items = appendMeasuredUint32(items, "ovs-pid", summary.OVSPID)
	items = appendMeasuredUint64(items, "ovs-restarts", summary.OVSRestarts)
	items = appendMeasuredUint64(items, "ovs-uptime-seconds", summary.OVSUptimeSeconds)

	if summary.TemperatureMillicelsius.IsMeasured() {
		items = appendCardLeaf(
			items,
			"temperature-millicelsius",
			strconv.FormatInt(int64(summary.TemperatureMillicelsius.ValueOrZero()), 10),
		)
	}

	for _, alertKey := range snap.ActiveAlerts {
		items = appendCardLeaf(items, "active-alerts", alertKey)
	}

	items = appendCardLeaf(items, "snapshot-json", string(encoded))

	return items, nil
}

func appendMeasuredUint64(
	items []Item,
	leaf string,
	metric cardmetrics.MeasuredValue[uint64],
) []Item {
	if !metric.IsMeasured() {
		return items
	}

	return appendCardLeaf(items, leaf, formatUint64(metric.ValueOrZero()))
}

func appendMeasuredUint32(
	items []Item,
	leaf string,
	metric cardmetrics.MeasuredValue[uint32],
) []Item {
	if !metric.IsMeasured() {
		return items
	}

	return appendCardLeaf(items, leaf, formatUint64(uint64(metric.ValueOrZero())))
}

func appendMeasuredUint8(
	items []Item,
	leaf string,
	metric cardmetrics.MeasuredValue[uint8],
) []Item {
	if !metric.IsMeasured() {
		return items
	}

	return appendCardLeaf(items, leaf, formatUint64(uint64(metric.ValueOrZero())))
}

func appendCardLeaf(items []Item, leaf string, value string) []Item {
	return append(
		items,
		Item{
			Path:  cardMetricsBasePath + "/" + leaf,
			Value: value,
		},
	)
}

func formatUint64(value uint64) string {
	return strconv.FormatUint(value, 10)
}
