package cardmetrics

// Direct notify.Notifier alert evaluation compares each sampled Snapshot
// against operator-configured thresholds in ovsconfig.MetricsAlertsConfig for
// software fallback, card drops, and connection tracking capacity.
//
// Example:
//
//	Input:  Snapshot with IntervalCardDrops 25 and threshold CardDropsPerInterval 10
//	Output: alert "card-drops" notified via notify.Notifier and listed in ActiveAlerts

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/notify"
)

const (
	alertKindCardMetrics      = "card_metrics"
	alertKeySoftwarePPS       = "software-fallback-pps"
	alertKeySoftwarePercent   = "software-fallback-percent"
	alertKeyCardDrops         = "card-drops"
	alertKeyConntrackUtil     = "conntrack-utilization"
	alertKeyConntrackIPv6Dest = "conntrack-ipv6-destinations"
)

// EvaluateAlerts evaluates all configured thresholds in cfg against snap and
// calls notifier.Notify or notifier.Resolve directly without wrapper adapters.
//
// Only thresholds explicitly configured in cfg are evaluated. Unconfigured
// thresholds resolve any previously active alert for that key.
//
// Example:
//
//	Input:  MetricsAlertsConfig with CardDropsPerInterval 5, Snapshot with 12 drops
//	Output: active alert slice ["card-drops"] and Notify event dispatched
func EvaluateAlerts(
	ctx context.Context,
	notifier notify.Notifier,
	cfg *ovsconfig.MetricsAlertsConfig,
	snap Snapshot,
	now time.Time,
) []string {
	var active []string

	if cfg == nil {
		resolveAllCardAlerts(ctx, notifier)

		return nil
	}

	if evalThresholdGT(
		ctx,
		notifier,
		now,
		alertKeySoftwarePPS,
		cfg.SoftwareFallbackPPS != nil,
		snap.Summary.SWPacketsPerSec,
		derefUint32(cfg.SoftwareFallbackPPS),
		"OVS software-path packet rate exceeded configured threshold",
	) {
		active = append(active, alertKeySoftwarePPS)
	}

	if evalThresholdGT(
		ctx,
		notifier,
		now,
		alertKeySoftwarePercent,
		cfg.SoftwareFallbackPercent != nil,
		uint64(snap.Summary.SoftwareFallbackPercentVal),
		uint64(derefUint8(cfg.SoftwareFallbackPercent)),
		"OVS software-path traffic share exceeded configured threshold",
	) {
		active = append(active, alertKeySoftwarePercent)
	}

	if evalThresholdGT(
		ctx,
		notifier,
		now,
		alertKeyCardDrops,
		cfg.CardDropsPerInterval != nil,
		snap.Summary.IntervalCardDrops,
		derefUint32(cfg.CardDropsPerInterval),
		"Card and port packet drops exceeded configured interval threshold",
	) {
		active = append(active, alertKeyCardDrops)
	}

	if evalThresholdGE(
		ctx,
		notifier,
		now,
		alertKeyConntrackUtil,
		cfg.ConntrackUtilizationPercent != nil,
		uint64(snap.Summary.ConntrackUtilizationPct),
		uint64(derefUint8(cfg.ConntrackUtilizationPercent)),
		"Connection tracking table utilization reached configured threshold",
	) {
		active = append(active, alertKeyConntrackUtil)
	}

	if evalThresholdGE(
		ctx,
		notifier,
		now,
		alertKeyConntrackIPv6Dest,
		cfg.ConntrackIPv6DestinationsMax != nil,
		uint64(snap.Summary.ConntrackIPv6Destinations),
		derefUint32(cfg.ConntrackIPv6DestinationsMax),
		"Tracked distinct IPv6 destinations reached configured threshold",
	) {
		active = append(active, alertKeyConntrackIPv6Dest)
	}

	slices.Sort(active)

	return active
}

func evalThresholdGT(
	ctx context.Context,
	notifier notify.Notifier,
	now time.Time,
	key string,
	enabled bool,
	observed uint64,
	threshold uint64,
	message string,
) bool {
	if !enabled {
		resolveAlert(ctx, notifier, key)

		return false
	}

	if observed > threshold {
		emitAlert(ctx, notifier, now, key, message, observed, threshold)

		return true
	}

	resolveAlert(ctx, notifier, key)

	return false
}

func evalThresholdGE(
	ctx context.Context,
	notifier notify.Notifier,
	now time.Time,
	key string,
	enabled bool,
	observed uint64,
	threshold uint64,
	message string,
) bool {
	if !enabled {
		resolveAlert(ctx, notifier, key)

		return false
	}

	if observed >= threshold {
		emitAlert(ctx, notifier, now, key, message, observed, threshold)

		return true
	}

	resolveAlert(ctx, notifier, key)

	return false
}

func emitAlert(
	ctx context.Context,
	notifier notify.Notifier,
	now time.Time,
	key string,
	message string,
	observed uint64,
	threshold uint64,
) {
	if notifier == nil {
		return
	}

	var event notify.Event
	event.Now = now
	event.Level = slog.LevelWarn
	event.Kind = alertKindCardMetrics
	event.Key = key
	event.Message = message
	event.Fields = []slog.Attr{
		slog.Uint64("observed", observed),
		slog.Uint64("threshold", threshold),
	}
	notifier.Notify(ctx, event)
}

func resolveAlert(ctx context.Context, notifier notify.Notifier, key string) {
	if notifier == nil {
		return
	}

	notifier.Resolve(ctx, alertKindCardMetrics, key, "card metric returned within threshold")
}

func resolveAllCardAlerts(ctx context.Context, notifier notify.Notifier) {
	if notifier == nil {
		return
	}

	keys := []string{
		alertKeySoftwarePPS,
		alertKeySoftwarePercent,
		alertKeyCardDrops,
		alertKeyConntrackUtil,
		alertKeyConntrackIPv6Dest,
	}

	for _, key := range keys {
		resolveAlert(ctx, notifier, key)
	}
}

func derefUint32(ptr *uint32) uint64 {
	if ptr == nil {
		return 0
	}

	return uint64(*ptr)
}

func derefUint8(ptr *uint8) uint8 {
	if ptr == nil {
		return 0
	}

	return *ptr
}
