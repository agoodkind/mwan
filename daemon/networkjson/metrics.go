package networkjson

// OVS card metrics configuration validates the optional polling interval,
// optional telemetry paths, local Sub-Function interface list, capacity
// limits, and alert thresholds before the daemon starts collecting counters.
//
// Example:
//
//	Input:  ovs/metrics with interval-millis 1000 and conntrack-limit 200000
//	Output: validated MetricsConfig accepted without applying hidden defaults

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

var (
	errOVSMetricsInterval       = errors.New("ovs/metrics/interval-millis must be at least 100")
	errOVSMetricsPath           = errors.New("ovs/metrics path must be an absolute filesystem path")
	errOVSMetricsLocalInterface = errors.New(
		"ovs/metrics/local-interfaces entry must be 1 to 15 characters and unique",
	)
	errOVSMetricsConntrackLimit = errors.New("ovs/metrics/conntrack-limit must be at least 1")
	errOVSMetricsNATPortLimit   = errors.New(
		"ovs/metrics/nat-port-limit must be between 1 and 65535",
	)
	errOVSMetricsAlertPositive = errors.New("ovs/metrics/alerts threshold must be at least 1")
	errOVSMetricsAlertPercent  = errors.New(
		"ovs/metrics/alerts percentage threshold must be between 1 and 100",
	)
	errOVSMetricsConntrackAlert = errors.New(
		"ovs/metrics/alerts/conntrack-utilization-percent requires ovs/metrics/conntrack-limit",
	)
)

func validateOVSMetrics(metrics *ovsconfig.MetricsConfig) error {
	if metrics == nil {
		return nil
	}

	if metrics.IntervalMillis < ovsconfig.MinMetricsIntervalMillis {
		return errOVSMetricsInterval
	}

	for _, entry := range []struct {
		leaf  string
		value string
	}{
		{leaf: "dpdk-telemetry-socket", value: metrics.DPDKTelemetrySocket},
		{leaf: "hwmon-temp-path", value: metrics.HwmonTempPath},
	} {
		if entry.value != "" && (!strings.HasPrefix(entry.value, "/") || entry.value == "/") {
			slog.Error(
				"Invalid OVS metrics path",
				"leaf",
				entry.leaf,
				"value",
				entry.value,
				"err",
				errOVSMetricsPath,
			)

			return fmt.Errorf("ovs/metrics/%s %q: %w", entry.leaf, entry.value, errOVSMetricsPath)
		}
	}

	seen := make(map[string]struct{}, len(metrics.LocalInterfaces))
	for _, name := range metrics.LocalInterfaces {
		if name == "" || len(name) > ovsconfig.MaxInterfaceNameLength {
			slog.Error(
				"Invalid OVS metrics local interface",
				"interface",
				name,
				"err",
				errOVSMetricsLocalInterface,
			)

			return fmt.Errorf(
				"ovs/metrics/local-interfaces %q: %w",
				name,
				errOVSMetricsLocalInterface,
			)
		}

		if _, duplicate := seen[name]; duplicate {
			slog.Error(
				"Duplicate OVS metrics local interface",
				"interface",
				name,
				"err",
				errOVSMetricsLocalInterface,
			)

			return fmt.Errorf(
				"ovs/metrics/local-interfaces %q: %w",
				name,
				errOVSMetricsLocalInterface,
			)
		}

		seen[name] = struct{}{}
	}

	if metrics.ConntrackLimit != nil && *metrics.ConntrackLimit == 0 {
		return errOVSMetricsConntrackLimit
	}

	if metrics.NATPortLimit != nil &&
		(*metrics.NATPortLimit == 0 || *metrics.NATPortLimit > ovsconfig.MaxNATPortLimit) {
		return errOVSMetricsNATPortLimit
	}

	return validateOVSMetricsAlerts(metrics)
}

func validateOVSMetricsAlerts(metrics *ovsconfig.MetricsConfig) error {
	if metrics.Alerts == nil {
		return nil
	}

	alerts := metrics.Alerts
	if alerts.SoftwareFallbackPPS != nil && *alerts.SoftwareFallbackPPS == 0 {
		slog.Error(
			"Invalid OVS metrics alert threshold",
			"leaf",
			"software-fallback-pps",
			"err",
			errOVSMetricsAlertPositive,
		)

		return fmt.Errorf("software-fallback-pps: %w", errOVSMetricsAlertPositive)
	}

	if alerts.CardDropsPerInterval != nil && *alerts.CardDropsPerInterval == 0 {
		slog.Error(
			"Invalid OVS metrics alert threshold",
			"leaf",
			"card-drops-per-interval",
			"err",
			errOVSMetricsAlertPositive,
		)

		return fmt.Errorf("card-drops-per-interval: %w", errOVSMetricsAlertPositive)
	}

	if alerts.ConntrackIPv6DestinationsMax != nil && *alerts.ConntrackIPv6DestinationsMax == 0 {
		slog.Error(
			"Invalid OVS metrics alert threshold",
			"leaf",
			"conntrack-ipv6-destinations-max",
			"err",
			errOVSMetricsAlertPositive,
		)

		return fmt.Errorf("conntrack-ipv6-destinations-max: %w", errOVSMetricsAlertPositive)
	}

	if alerts.SoftwareFallbackPercent != nil &&
		(*alerts.SoftwareFallbackPercent == 0 ||
			*alerts.SoftwareFallbackPercent > ovsconfig.MaxPercentThreshold) {
		slog.Error(
			"Invalid OVS metrics alert threshold",
			"leaf",
			"software-fallback-percent",
			"err",
			errOVSMetricsAlertPercent,
		)

		return fmt.Errorf("software-fallback-percent: %w", errOVSMetricsAlertPercent)
	}

	if alerts.ConntrackUtilizationPercent != nil {
		if *alerts.ConntrackUtilizationPercent == 0 ||
			*alerts.ConntrackUtilizationPercent > ovsconfig.MaxPercentThreshold {
			slog.Error(
				"Invalid OVS metrics alert threshold",
				"leaf",
				"conntrack-utilization-percent",
				"err",
				errOVSMetricsAlertPercent,
			)

			return fmt.Errorf("conntrack-utilization-percent: %w", errOVSMetricsAlertPercent)
		}

		if metrics.ConntrackLimit == nil {
			return errOVSMetricsConntrackAlert
		}
	}

	return nil
}
