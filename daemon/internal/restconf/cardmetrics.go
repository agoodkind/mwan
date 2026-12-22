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
	items = appendCardLeaf(
		items,
		"chip-internal-oob-total",
		formatUint64(summary.ChipInternalOOBTotal),
	)
	items = appendCardLeaf(
		items,
		"chip-internal-oob-per-sec",
		formatUint64(summary.ChipInternalOOBPerSec),
	)
	items = appendCardLeaf(items, "hairpin-oob-total", formatUint64(summary.HairpinOOBTotal))
	items = appendCardLeaf(items, "dp-flows-total", formatUint64(summary.DPFlowsTotal))
	items = appendCardLeaf(items, "dp-flows-offloaded", formatUint64(summary.DPFlowsOffloaded))
	items = appendCardLeaf(items, "dp-flows-software", formatUint64(summary.DPFlowsSoftware))
	items = appendCardLeaf(items, "sw-packets-per-sec", formatUint64(summary.SWPacketsPerSec))
	items = appendCardLeaf(
		items,
		"chip-share-percent",
		formatUint64(uint64(summary.ChipSharePercent)),
	)
	items = appendCardLeaf(items, "stuck-drop-flows", formatUint64(uint64(summary.StuckDropFlows)))
	items = appendCardLeaf(items, "conntrack-total", formatUint64(summary.ConntrackTotal))
	items = appendCardLeaf(
		items,
		"conntrack-ipv6-destinations",
		formatUint64(uint64(summary.ConntrackIPv6Destinations)),
	)
	items = appendCardLeaf(
		items,
		"learned-table6-entries",
		formatUint64(summary.LearnedTable6Entries),
	)
	items = appendCardLeaf(
		items,
		"rev-flow-table-per-sec",
		formatUint64(summary.RevFlowTablePerSec),
	)
	items = appendCardLeaf(
		items,
		"table0-refreshes-per-min",
		formatUint64(summary.Table0RefreshesPerMin),
	)
	items = appendCardLeaf(items, "ovs-pid", formatUint64(uint64(summary.OVSPID)))
	items = appendCardLeaf(items, "ovs-restarts", formatUint64(summary.OVSRestarts))
	items = appendCardLeaf(items, "ovs-uptime-seconds", formatUint64(summary.OVSUptimeSeconds))

	if summary.TemperatureMillicelsius != nil {
		items = appendCardLeaf(
			items,
			"temperature-millicelsius",
			strconv.FormatInt(int64(*summary.TemperatureMillicelsius), 10),
		)
	}

	for _, alertKey := range snap.ActiveAlerts {
		items = appendCardLeaf(items, "active-alerts", alertKey)
	}

	items = appendCardLeaf(items, "snapshot-json", string(encoded))

	return items, nil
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
