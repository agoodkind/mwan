// Package cardmetrics collects native card, switch, offload,
// and daemon counters.
package cardmetrics

// Direct notify.Notifier alert evaluation compares each sampled Snapshot
// against operator-configured thresholds in ovsconfig.MetricsAlertsConfig for
// software fallback, card drops, and connection tracking capacity, while
// preserving active alerts whenever a metric is unmeasured and alerting on
// repeated collector failures.
//
// Example:
//
//	Input:  Snapshot with measured IntervalCardDrops 25 and threshold 10
//	Output: alert "card-drops" notified via notify.Notifier and listed in ActiveAlerts

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/ovsconfig"
)

const (
	alertKindCardMetrics      = "card_metrics"
	alertKeySoftwarePPS       = "software-fallback-pps"
	alertKeySoftwarePercent   = "software-fallback-percent"
	alertKeyCardDrops         = "card-drops"
	alertKeyConntrackUtil     = "conntrack-utilization"
	alertKeyConntrackIPv6Dest = "conntrack-ipv6-destinations"
	alertKeyCollectorPrefix   = "collector-failure-"

	// DefaultCollectorFailureThreshold is the consecutive failure count
	// required before a collector-failure alert fires.
	DefaultCollectorFailureThreshold = 3
)

// CollectorFailureTracker tracks consecutive failures per telemetry collector
// so repeated failures raise an alert that resolves only after a real
// successful measurement.
type CollectorFailureTracker struct {
	threshold int
	failures  map[string]int
}

// NewCollectorFailureTracker builds a tracker that raises an alert after
// threshold consecutive collector failures. Non-positive values use
// DefaultCollectorFailureThreshold.
//
// Example:
//
//	Input:  threshold 3 and 3 consecutive errors from collector "ovs_datapath"
//	Output: active alert "collector-failure-ovs_datapath" until a sample succeeds
func NewCollectorFailureTracker(threshold int) *CollectorFailureTracker {
	if threshold <= 0 {
		threshold = DefaultCollectorFailureThreshold
	}

	return &CollectorFailureTracker{
		threshold: threshold,
		failures:  make(map[string]int),
	}
}

// Evaluate updates consecutive failure counts from outcomes (collector name to
// error string, where empty string means the collector succeeded) and emits or
// resolves collector-failure alerts through notifier.
//
// Example:
//
//	After 3 consecutive failures of "ovs_datapath", Evaluate emits alert
//	"collector-failure-ovs_datapath" and resolves it on the next success.
func (t *CollectorFailureTracker) Evaluate(
	ctx context.Context,
	notifier notify.Notifier,
	outcomes map[string]string,
	now time.Time,
) []string {
	if t == nil {
		return nil
	}

	var active []string

	// A skipped poll cannot clear an alert or count as another failure.
	for name, failures := range t.failures {
		if _, attempted := outcomes[name]; !attempted && failures >= t.threshold {
			active = append(active, alertKeyCollectorPrefix+name)
		}
	}

	names := make([]string, 0, len(outcomes))
	for name := range outcomes {
		names = append(names, name)
	}

	slices.Sort(names)

	for _, name := range names {
		errMsg := outcomes[name]
		key := alertKeyCollectorPrefix + name

		if errMsg == "" {
			t.failures[name] = 0
			resolveAlert(ctx, notifier, key)

			continue
		}

		t.failures[name]++
		if t.failures[name] >= t.threshold {
			emitCollectorAlert(ctx, notifier, now, key, name, t.failures[name], t.threshold, errMsg)
			active = append(active, key)
		}
	}

	return active
}

// EvaluateAlerts evaluates all configured thresholds in cfg against snap and
// calls notifier.Notify or notifier.Resolve directly without wrapper adapters.
//
// Only thresholds explicitly configured in cfg are evaluated. Unconfigured
// thresholds resolve any previously active alert for that key. Unmeasured
// metrics never clear an active alert.
//
// Example:
//
//	Input:  MetricsAlertsConfig with CardDropsPerInterval 5, Snapshot with measured 12 drops
//	Output: active alert slice ["card-drops"] and Notify event dispatched
func EvaluateAlerts(
	ctx context.Context,
	notifier notify.Notifier,
	cfg *ovsconfig.MetricsAlertsConfig,
	snap Snapshot,
	now time.Time,
) []string {
	return EvaluateAlertsWithTracker(ctx, notifier, cfg, snap, nil, nil, now)
}

// EvaluateAlertsWithTracker evaluates configured threshold alerts against snap
// and also evaluates consecutive collector failures tracked by tracker.
//
// Example:
//
//	When the conntrack collector fails 3 times while conntrack-utilization is
//	active, EvaluateAlertsWithTracker keeps conntrack-utilization active and
//	raises collector-failure-conntrack.
func EvaluateAlertsWithTracker(
	ctx context.Context,
	notifier notify.Notifier,
	cfg *ovsconfig.MetricsAlertsConfig,
	snap Snapshot,
	tracker *CollectorFailureTracker,
	collectorOutcomes map[string]string,
	now time.Time,
) []string {
	var active []string

	if cfg == nil {
		resolveAllCardAlerts(ctx, notifier)
	} else {
		active = evaluateThresholdAlerts(ctx, notifier, cfg, snap, now)
	}

	if tracker != nil && len(collectorOutcomes) > 0 {
		active = append(active, tracker.Evaluate(ctx, notifier, collectorOutcomes, now)...)
	}

	slices.Sort(active)

	return active
}

func evaluateThresholdAlerts(
	ctx context.Context,
	notifier notify.Notifier,
	cfg *ovsconfig.MetricsAlertsConfig,
	snap Snapshot,
	now time.Time,
) []string {
	var active []string

	if evalThresholdGT(
		ctx,
		notifier,
		now,
		alertKeySoftwarePPS,
		cfg.SoftwareFallbackPPS != nil,
		snap.Summary.SWPacketsPerSec.IsMeasured(),
		snap.Summary.SWPacketsPerSec.ValueOrZero(),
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
		snap.Summary.SoftwareFallbackPercentVal.IsMeasured(),
		uint64(snap.Summary.SoftwareFallbackPercentVal.ValueOrZero()),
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
		snap.Summary.IntervalCardDrops.IsMeasured(),
		snap.Summary.IntervalCardDrops.ValueOrZero(),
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
		snap.Summary.ConntrackUtilizationPct.IsMeasured(),
		uint64(snap.Summary.ConntrackUtilizationPct.ValueOrZero()),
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
		snap.Summary.ConntrackIPv6Destinations.IsMeasured(),
		uint64(snap.Summary.ConntrackIPv6Destinations.ValueOrZero()),
		derefUint32(cfg.ConntrackIPv6DestinationsMax),
		"Tracked distinct IPv6 destinations reached configured threshold",
	) {
		active = append(active, alertKeyConntrackIPv6Dest)
	}

	return active
}

func evalThresholdGT(
	ctx context.Context,
	notifier notify.Notifier,
	now time.Time,
	key string,
	enabled bool,
	measured bool,
	observed uint64,
	threshold uint64,
	message string,
) bool {
	if !enabled {
		resolveAlert(ctx, notifier, key)

		return false
	}

	if !measured {
		return notifier != nil && notifier.Active(alertKindCardMetrics, key)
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
	measured bool,
	observed uint64,
	threshold uint64,
	message string,
) bool {
	if !enabled {
		resolveAlert(ctx, notifier, key)

		return false
	}

	if !measured {
		return notifier != nil && notifier.Active(alertKindCardMetrics, key)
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

func emitCollectorAlert(
	ctx context.Context,
	notifier notify.Notifier,
	now time.Time,
	key string,
	collector string,
	failures int,
	threshold int,
	errMsg string,
) {
	if notifier == nil {
		return
	}

	var event notify.Event
	event.Now = now
	event.Level = slog.LevelWarn
	event.Kind = alertKindCardMetrics
	event.Key = key
	event.Message = "Card metrics collector failed repeatedly"
	event.Fields = []slog.Attr{
		slog.String("collector", collector),
		slog.Int("consecutive_failures", failures),
		slog.Int("threshold", threshold),
		slog.String("error", errMsg),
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
