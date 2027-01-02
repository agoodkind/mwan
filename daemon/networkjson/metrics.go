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

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

var (
	errOVSMetricsSoftwareFallbackOffload = errors.New(
		"ovs/metrics/alerts software-fallback alerts require ovs/offload set to doca",
	)
	errOVSMetricsControlSocket = errors.New(
		"ovs/metrics/alerts requires an OVS database or OpenFlow socket path",
	)
	errOVSMetricsMonitoredPorts = errors.New(
		"ovs/metrics/alerts requires at least one OVS port, local interface, or DPDK telemetry socket",
	)
)

const ovsOffloadDOCA = "doca"

func validateOVSMetrics(ovsCfg *ovsconfig.Config) error {
	if ovsCfg == nil || ovsCfg.Metrics == nil {
		return nil
	}

	return validateOVSMetricsAlerts(ovsCfg)
}

func validateOVSMetricsAlerts(ovsCfg *ovsconfig.Config) error {
	if ovsCfg == nil || ovsCfg.Metrics == nil || ovsCfg.Metrics.Alerts == nil {
		return nil
	}

	metrics := ovsCfg.Metrics
	alerts := metrics.Alerts
	hasOffload := ovsCfg.Offload == ovsOffloadDOCA
	hasControlSocket := ovsCfg.Socket != "" ||
		(ovsCfg.OpenFlow != nil && ovsCfg.OpenFlow.Socket != "") ||
		metrics.DOCATelemetryEndpoint != ""
	hasMonitoredPorts := len(ovsCfg.Ports) > 0 ||
		len(metrics.LocalInterfaces) > 0 ||
		metrics.DPDKTelemetrySocket != ""

	if err := validateSoftwareFallbackAlerts(
		alerts,
		hasOffload,
		hasControlSocket,
		hasMonitoredPorts,
	); err != nil {
		return err
	}

	if err := validateCardDropAlert(alerts, hasMonitoredPorts); err != nil {
		return err
	}

	return validateConntrackAlerts(metrics, hasControlSocket)
}

func validateSoftwareFallbackAlerts(
	alerts *ovsconfig.MetricsAlertsConfig,
	hasOffload bool,
	hasControlSocket bool,
	hasMonitoredPorts bool,
) error {
	if alerts.SoftwareFallbackPPS != nil {
		if !hasOffload {
			slog.Error(
				"OVS metrics alert requires DOCA offload",
				"alert",
				"software-fallback-pps",
				"err",
				errOVSMetricsSoftwareFallbackOffload,
			)

			return fmt.Errorf("software-fallback-pps: %w", errOVSMetricsSoftwareFallbackOffload)
		}

		if !hasControlSocket {
			slog.Error(
				"OVS metrics alert requires control socket",
				"alert",
				"software-fallback-pps",
				"err",
				errOVSMetricsControlSocket,
			)

			return fmt.Errorf("software-fallback-pps: %w", errOVSMetricsControlSocket)
		}
	}

	if alerts.SoftwareFallbackPercent != nil {
		if !hasOffload {
			slog.Error(
				"OVS metrics alert requires DOCA offload",
				"alert",
				"software-fallback-percent",
				"err",
				errOVSMetricsSoftwareFallbackOffload,
			)

			return fmt.Errorf("software-fallback-percent: %w", errOVSMetricsSoftwareFallbackOffload)
		}

		if !hasControlSocket {
			slog.Error(
				"OVS metrics alert requires control socket",
				"alert",
				"software-fallback-percent",
				"err",
				errOVSMetricsControlSocket,
			)

			return fmt.Errorf("software-fallback-percent: %w", errOVSMetricsControlSocket)
		}

		if !hasMonitoredPorts {
			slog.Error(
				"OVS metrics alert requires monitored ports",
				"alert",
				"software-fallback-percent",
				"err",
				errOVSMetricsMonitoredPorts,
			)

			return fmt.Errorf("software-fallback-percent: %w", errOVSMetricsMonitoredPorts)
		}
	}

	return nil
}

func validateCardDropAlert(alerts *ovsconfig.MetricsAlertsConfig, hasMonitoredPorts bool) error {
	if alerts.CardDropsPerInterval == nil {
		return nil
	}

	if !hasMonitoredPorts {
		slog.Error(
			"OVS metrics alert requires monitored ports",
			"alert",
			"card-drops-per-interval",
			"err",
			errOVSMetricsMonitoredPorts,
		)

		return fmt.Errorf("card-drops-per-interval: %w", errOVSMetricsMonitoredPorts)
	}

	return nil
}

func validateConntrackAlerts(metrics *ovsconfig.MetricsConfig, hasControlSocket bool) error {
	alerts := metrics.Alerts

	if alerts.ConntrackIPv6DestinationsMax != nil && !hasControlSocket {
		slog.Error(
			"OVS metrics alert requires control socket",
			"alert",
			"conntrack-ipv6-destinations-max",
			"err",
			errOVSMetricsControlSocket,
		)

		return fmt.Errorf("conntrack-ipv6-destinations-max: %w", errOVSMetricsControlSocket)
	}

	if alerts.ConntrackUtilizationPercent != nil && !hasControlSocket {
		slog.Error(
			"OVS metrics alert requires control socket",
			"alert",
			"conntrack-utilization-percent",
			"err",
			errOVSMetricsControlSocket,
		)

		return fmt.Errorf("conntrack-utilization-percent: %w", errOVSMetricsControlSocket)
	}

	return nil
}
