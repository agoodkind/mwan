package docatelemetry_test

// Unit tests verify HTTP scraping and non-200 error handling for the
// doca-telemetry adapter against an in-memory httptest server.
//
// Example:
//
//	Input:  httptest server returning Prometheus exposition on GET /metrics
//	Output: SwitchTelemetrySample with parsed flow and connection totals

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/docatelemetry"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

func TestCollectSwitchTelemetryScrapesHTTPExposition(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ovs_vswitchd_datapath_n_flows{datapath=\"doca@ovs-doca\"} 77\n"))
			_, _ = w.Write(
				[]byte("ovs_vswitchd_datapath_n_connections{datapath=\"doca@ovs-doca\"} 19\n"),
			)
		}),
	)
	defer server.Close()

	adapter := docatelemetry.New(server.Client())
	req := cardmetrics.SwitchTelemetryRequest{
		OVS: &ovsconfig.Config{
			Metrics: &ovsconfig.MetricsConfig{
				DOCATelemetryEndpoint: server.URL,
			},
		},
	}

	sample, err := adapter.CollectSwitchTelemetry(context.Background(), req)
	if err != nil {
		t.Fatalf("CollectSwitchTelemetry failed: %v", err)
	}

	if sample.Datapath == nil || sample.Datapath.FlowsTotal != 77 {
		t.Fatalf("unexpected datapath: %+v", sample.Datapath)
	}

	if sample.Conntrack == nil || sample.Conntrack.Total != 19 {
		t.Fatalf("unexpected conntrack: %+v", sample.Conntrack)
	}
}

func TestCollectSwitchTelemetryRejectsNon200(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	)
	defer server.Close()

	adapter := docatelemetry.New(server.Client())
	req := cardmetrics.SwitchTelemetryRequest{
		OVS: &ovsconfig.Config{
			Metrics: &ovsconfig.MetricsConfig{
				DOCATelemetryEndpoint: server.URL,
			},
		},
	}

	_, err := adapter.CollectSwitchTelemetry(context.Background(), req)
	if !errors.Is(err, docatelemetry.ErrHTTPStatus) {
		t.Fatalf("error = %v, want ErrHTTPStatus", err)
	}
}
