//go:build cgo

package networkjson_test

// OVS card metrics tests verify both libyang schema validation and pure-Go
// semantic decoding for the optional ovs/metrics container and alert
// thresholds while confirming non-OVS kernel documents remain unaffected.
//
// Example:
//
//	Input:  OVS network.json with metrics/alerts/conntrack-utilization-percent
//	        and no conntrack-limit
//	Output: rejected by both libyang YANG validation and networkjson.Decode

import (
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func ovsDocumentWithMetrics(metricsJSON string) string {
	const anchor = `"port": [{"name":"enwebpass0","type":"system"}]`
	base := ovsHostDocument(validDocument)
	if metricsJSON == "" {
		return base
	}

	return strings.Replace(base, anchor, anchor+",\n      \"metrics\": "+metricsJSON, 1)
}

func ovsDOCADocumentWithMetrics(metricsJSON string) string {
	base := ovsDocumentWithMetrics(metricsJSON)
	base = strings.Replace(
		base,
		`"datapath-type": "system"`,
		`"datapath-type": "doca", "offload": "doca"`,
		1,
	)

	return base
}

func TestLoadOVSMetricsValid(t *testing.T) {
	t.Parallel()

	schemaDir := schemaDirForTest(t)

	t.Run(
		"full metrics and alert thresholds",
		func(t *testing.T) {
			t.Parallel()

			const fullMetrics = `{
        "interval-millis": 1000,
        "dpdk-telemetry-socket": "/var/run/dpdk/rte/dpdk_telemetry.v2",
        "hwmon-temp-path": "/sys/class/hwmon/hwmon0/temp1_input",
        "local-interfaces": ["en3f1pf1sf0", "pf0hpf", "pf1hpf"],
        "conntrack-limit": 200000,
        "nat-port-limit": 64512,
        "alerts": {
          "software-fallback-pps": 1000,
          "software-fallback-percent": 5,
          "card-drops-per-interval": 1,
          "conntrack-utilization-percent": 80,
          "conntrack-ipv6-destinations-max": 2000
        }
      }`
			body := ovsDOCADocumentWithMetrics(fullMetrics)

			loaded, err := networkload.Load(writeDocument(t, body), schemaDir)
			if err != nil {
				t.Fatalf("Load returned unexpected error: %v", err)
			}

			decoded, err := networkjson.Decode([]byte(body))
			if err != nil {
				t.Fatalf("Decode returned unexpected error: %v", err)
			}

			for name, cfg := range map[string]*networkjson.Config{
				"Load":   loaded,
				"Decode": decoded,
			} {
				if cfg.OVS == nil || cfg.OVS.Metrics == nil {
					t.Fatalf("%s omitted OVS metrics config", name)
				}

				m := cfg.OVS.Metrics
				if m.IntervalMillis != 1000 {
					t.Errorf("%s IntervalMillis = %d, want 1000", name, m.IntervalMillis)
				}

				if m.DPDKTelemetrySocket != "/var/run/dpdk/rte/dpdk_telemetry.v2" {
					t.Errorf("%s DPDKTelemetrySocket = %q", name, m.DPDKTelemetrySocket)
				}

				if m.HwmonTempPath != "/sys/class/hwmon/hwmon0/temp1_input" {
					t.Errorf("%s HwmonTempPath = %q", name, m.HwmonTempPath)
				}

				wantLocal := []string{"en3f1pf1sf0", "pf0hpf", "pf1hpf"}
				if !slices.Equal(m.LocalInterfaces, wantLocal) {
					t.Errorf("%s LocalInterfaces = %v, want %v", name, m.LocalInterfaces, wantLocal)
				}

				if m.ConntrackLimit == nil || *m.ConntrackLimit != 200000 {
					t.Errorf("%s ConntrackLimit = %v, want 200000", name, m.ConntrackLimit)
				}

				if m.NATPortLimit == nil || *m.NATPortLimit != 64512 {
					t.Errorf("%s NATPortLimit = %v, want 64512", name, m.NATPortLimit)
				}

				if m.Alerts == nil {
					t.Fatalf("%s omitted OVS metrics alerts", name)
				}

				alerts := m.Alerts
				if alerts.SoftwareFallbackPPS == nil || *alerts.SoftwareFallbackPPS != 1000 {
					t.Errorf("%s SoftwareFallbackPPS = %v", name, alerts.SoftwareFallbackPPS)
				}

				if alerts.SoftwareFallbackPercent == nil || *alerts.SoftwareFallbackPercent != 5 {
					t.Errorf("%s fallback percent = %v", name, alerts.SoftwareFallbackPercent)
				}

				if alerts.CardDropsPerInterval == nil || *alerts.CardDropsPerInterval != 1 {
					t.Errorf("%s card drops = %v", name, alerts.CardDropsPerInterval)
				}

				if alerts.ConntrackUtilizationPercent == nil ||
					*alerts.ConntrackUtilizationPercent != 80 {
					t.Errorf("%s conntrack percent = %v", name, alerts.ConntrackUtilizationPercent)
				}

				if alerts.ConntrackIPv6DestinationsMax == nil ||
					*alerts.ConntrackIPv6DestinationsMax != 2000 {
					t.Errorf("%s conntrack v6 max = %v", name, alerts.ConntrackIPv6DestinationsMax)
				}
			}
		},
	)

	t.Run(
		"OVS without metrics keeps Metrics nil",
		func(t *testing.T) {
			t.Parallel()

			body := ovsDocumentWithMetrics("")
			loaded, err := networkload.Load(writeDocument(t, body), schemaDir)
			if err != nil {
				t.Fatalf("Load returned unexpected error: %v", err)
			}

			if loaded.OVS == nil || loaded.OVS.Metrics != nil {
				t.Fatalf("OVS metrics = %+v, want nil", loaded.OVS)
			}
		},
	)

	t.Run(
		"kernel dataplane remains unaffected",
		func(t *testing.T) {
			t.Parallel()

			loaded, err := networkload.Load(writeDocument(t, validDocument), schemaDir)
			if err != nil {
				t.Fatalf("Load returned unexpected error: %v", err)
			}

			if loaded.OVS != nil {
				t.Fatalf("kernel document OVS = %+v, want nil", loaded.OVS)
			}
		},
	)
}

func TestLoadOVSMetricsRejectsInvalidValues(t *testing.T) {
	t.Parallel()

	schemaDir := schemaDirForTest(t)

	cases := []struct {
		name        string
		metricsJSON string
		wantDecode  string
	}{
		{
			name:        "interval below 100ms",
			metricsJSON: `{"interval-millis": 99}`,
			wantDecode:  "interval-millis must be at least 100",
		},
		{
			name:        "missing interval",
			metricsJSON: `{}`,
			wantDecode:  "interval-millis must be at least 100",
		},
		{
			name:        "relative DPDK socket path",
			metricsJSON: `{"interval-millis": 1000, "dpdk-telemetry-socket": "run/dpdk.sock"}`,
			wantDecode:  "absolute filesystem path",
		},
		{
			name:        "root slash hwmon path",
			metricsJSON: `{"interval-millis": 1000, "hwmon-temp-path": "/"}`,
			wantDecode:  "absolute filesystem path",
		},
		{
			name:        "local interface exceeds 15 characters",
			metricsJSON: `{"interval-millis": 1000, "local-interfaces": ["interface1234567"]}`,
			wantDecode:  "1 to 15 characters and unique",
		},
		{
			name:        "duplicate local interface",
			metricsJSON: `{"interval-millis": 1000, "local-interfaces": ["pf0hpf", "pf0hpf"]}`,
			wantDecode:  "1 to 15 characters and unique",
		},
		{
			name:        "zero conntrack limit",
			metricsJSON: `{"interval-millis": 1000, "conntrack-limit": 0}`,
			wantDecode:  "conntrack-limit must be at least 1",
		},
		{
			name:        "nat port limit above 65535",
			metricsJSON: `{"interval-millis": 1000, "nat-port-limit": 65536}`,
			wantDecode:  "nat-port-limit must be between 1 and 65535",
		},
		{
			name:        "zero software fallback pps",
			metricsJSON: `{"interval-millis": 1000, "alerts": {"software-fallback-pps": 0}}`,
			wantDecode:  "threshold must be at least 1",
		},
		{
			name:        "software fallback percent above 100",
			metricsJSON: `{"interval-millis": 1000, "alerts": {"software-fallback-percent": 101}}`,
			wantDecode:  "between 1 and 100",
		},
		{
			name:        "zero card drops threshold",
			metricsJSON: `{"interval-millis": 1000, "alerts": {"card-drops-per-interval": 0}}`,
			wantDecode:  "threshold must be at least 1",
		},
		{
			name:        "conntrack utilization percent without conntrack limit",
			metricsJSON: `{"interval-millis": 1000, "alerts": {"conntrack-utilization-percent": 85}}`,
			wantDecode:  "requires ovs/metrics/conntrack-limit",
		},
		{
			name:        "zero conntrack ipv6 destinations threshold",
			metricsJSON: `{"interval-millis": 1000, "alerts": {"conntrack-ipv6-destinations-max": 0}}`,
			wantDecode:  "threshold must be at least 1",
		},
		{
			name:        "software fallback pps without doca offload",
			metricsJSON: `{"interval-millis": 1000, "alerts": {"software-fallback-pps": 500}}`,
			wantDecode:  "require ovs/offload set to doca",
		},
		{
			name:        "software fallback percent without doca offload",
			metricsJSON: `{"interval-millis": 1000, "alerts": {"software-fallback-percent": 10}}`,
			wantDecode:  "require ovs/offload set to doca",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				body := ovsDocumentWithMetrics(tc.metricsJSON)
				if _, err := networkload.Load(writeDocument(t, body), schemaDir); err == nil {
					t.Fatalf("Load accepted invalid metrics %s", tc.metricsJSON)
				}

				_, err := networkjson.Decode([]byte(body))
				if err == nil || !strings.Contains(err.Error(), tc.wantDecode) {
					t.Fatalf("Decode error = %v, want substring %q", err, tc.wantDecode)
				}
			},
		)
	}
}
