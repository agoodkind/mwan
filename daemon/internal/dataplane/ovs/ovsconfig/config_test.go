package ovsconfig_test

// MetricsConfig cloning tests confirm that copying OVS configuration isolates
// slice and pointer fields across concurrent controller reconciliation workers.
//
// Example:
//
//	Input:  MetricsConfig cloned and mutated on ConntrackLimit and Alerts
//	Output: original MetricsConfig retains every initial value unchanged

import (
	"testing"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestMetricsConfigClone(t *testing.T) {
	t.Parallel()

	var nilCfg *ovsconfig.MetricsConfig
	if nilCfg.Clone() != nil {
		t.Fatalf("nil Clone() = %+v, want nil", nilCfg.Clone())
	}

	orig := &ovsconfig.MetricsConfig{
		IntervalMillis:      1000,
		DPDKTelemetrySocket: "/var/run/dpdk/rte/dpdk_telemetry.v2",
		HwmonTempPath:       "/sys/class/hwmon/hwmon0/temp1_input",
		LocalInterfaces:     []string{"en3f1pf1sf0", "pf0hpf"},
		ConntrackLimit:      new(uint32(200000)),
		NATPortLimit:        new(uint32(64512)),
		Alerts: &ovsconfig.MetricsAlertsConfig{
			SoftwareFallbackPPS:          new(uint32(500)),
			SoftwareFallbackPercent:      new(uint8(10)),
			CardDropsPerInterval:         new(uint32(2)),
			ConntrackUtilizationPercent:  new(uint8(80)),
			ConntrackIPv6DestinationsMax: new(uint32(2000)),
		},
	}

	cloned := orig.Clone()
	cloned.LocalInterfaces[0] = "changed0"
	*cloned.ConntrackLimit = 1
	*cloned.NATPortLimit = 1
	*cloned.Alerts.SoftwareFallbackPPS = 1
	*cloned.Alerts.SoftwareFallbackPercent = 1
	*cloned.Alerts.CardDropsPerInterval = 1
	*cloned.Alerts.ConntrackUtilizationPercent = 1
	*cloned.Alerts.ConntrackIPv6DestinationsMax = 1

	if orig.LocalInterfaces[0] != "en3f1pf1sf0" {
		t.Errorf("original LocalInterfaces mutated to %q", orig.LocalInterfaces[0])
	}

	if *orig.ConntrackLimit != 200000 {
		t.Errorf("original ConntrackLimit mutated to %d", *orig.ConntrackLimit)
	}

	if *orig.NATPortLimit != 64512 {
		t.Errorf("original NATPortLimit mutated to %d", *orig.NATPortLimit)
	}

	if *orig.Alerts.SoftwareFallbackPPS != 500 ||
		*orig.Alerts.SoftwareFallbackPercent != 10 ||
		*orig.Alerts.CardDropsPerInterval != 2 ||
		*orig.Alerts.ConntrackUtilizationPercent != 80 ||
		*orig.Alerts.ConntrackIPv6DestinationsMax != 2000 {
		t.Errorf("original Alerts mutated: %+v", orig.Alerts)
	}
}
