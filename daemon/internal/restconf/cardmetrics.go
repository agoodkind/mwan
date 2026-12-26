package restconf

// Operational state projection for daemon card-metrics exposes live card,
// switch, offload, conntrack, and daemon telemetry stored in wanstate to
// sysrepo and RESTCONF readers.
//
// Example:
//
//	Input:  Snapshot for bridge br-wan with temperature 52000 mC
//	Output: YANG items under /goodkind-mwan-steering:daemon/card-metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

const (
	cardMetricsBasePath      = "/goodkind-mwan-steering:daemon/card-metrics"
	cardMetricsBaseLeafCount = 24
)

func registerCardMetricsProvider(
	ctx context.Context,
	pub yangpub.Publisher,
	store *wanstate.Store,
) error {
	provider := func(_ context.Context, _ string) ([]yangpub.Item, error) {
		return CardMetricsLiveItems(store.Snapshot().CardMetrics)
	}
	if err := pub.RegisterProvider(ctx, moduleSteering, cardMetricsBasePath, provider); err != nil {
		slog.ErrorContext(ctx, "wanconfig: register card-metrics provider failed", "err", err)

		return fmt.Errorf("register card-metrics provider: %w", err)
	}

	return nil
}

// CardMetricsLiveItems projects snap into operational YANG leaf items under
// /goodkind-mwan-steering:daemon/card-metrics.
//
// When snap is nil, CardMetricsLiveItems returns nil items and nil error.
//
// Example:
//
//	Input:  Snapshot with bridge br-wan and 1 active alert
//	Output: YANG items for summary counters, active-alerts, and snapshot-json
func CardMetricsLiveItems(snap *cardmetrics.Snapshot) ([]yangpub.Item, error) {
	if snap == nil {
		return nil, nil
	}

	encoded, err := json.Marshal(snap)
	if err != nil {
		slog.Error("wanconfig: encode card metrics snapshot failed", "err", err)

		return nil, fmt.Errorf("encode card metrics snapshot: %w", err)
	}

	summary := snap.Summary
	items := make([]yangpub.Item, 0, cardMetricsBaseLeafCount)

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
	items []yangpub.Item,
	leaf string,
	metric cardmetrics.MeasuredValue[uint64],
) []yangpub.Item {
	if !metric.IsMeasured() {
		return items
	}

	return appendCardLeaf(items, leaf, formatUint64(metric.ValueOrZero()))
}

func appendMeasuredUint32(
	items []yangpub.Item,
	leaf string,
	metric cardmetrics.MeasuredValue[uint32],
) []yangpub.Item {
	if !metric.IsMeasured() {
		return items
	}

	return appendCardLeaf(items, leaf, formatUint64(uint64(metric.ValueOrZero())))
}

func appendMeasuredUint8(
	items []yangpub.Item,
	leaf string,
	metric cardmetrics.MeasuredValue[uint8],
) []yangpub.Item {
	if !metric.IsMeasured() {
		return items
	}

	return appendCardLeaf(items, leaf, formatUint64(uint64(metric.ValueOrZero())))
}

func appendCardLeaf(items []yangpub.Item, leaf string, value string) []yangpub.Item {
	var item yangpub.Item
	item.Path = cardMetricsBasePath + "/" + leaf
	item.Value = value

	return append(items, item)
}

func formatUint64(value uint64) string {
	return strconv.FormatUint(value, 10)
}
