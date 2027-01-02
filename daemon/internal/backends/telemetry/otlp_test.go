package telemetry_test

// Unit tests for OTLPExporter verify that cardmetrics Snapshots are encoded as
// OTLP protobuf metric batches and POSTed to a local httptest.NewServer when
// an endpoint is configured, and that empty endpoints are rejected.
//
// Example:
//
//	Input:  Snapshot with host CPU, conntrack, datapath, port drops, and BGP peer
//	Output: ExportMetricsServiceRequest received at /v1/metrics with all expected metric names

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	collectorv1 "go.opentelemetry.io/proto/slim/otlp/collector/metrics/v1"
	"google.golang.org/protobuf/proto"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/daemon/internal/backends/telemetry"
)

func TestOTLPExporterDeliversProtobufMetrics(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var received []*collectorv1.ExportMetricsServiceRequest

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer r.Body.Close()

			var reader io.Reader = r.Body
			if r.Header.Get("Content-Encoding") == "gzip" {
				gzReader, err := gzip.NewReader(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)

					return
				}
				defer gzReader.Close()
				reader = gzReader
			}

			body, err := io.ReadAll(reader)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)

				return
			}

			var req collectorv1.ExportMetricsServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)

				return
			}

			mu.Lock()
			received = append(received, &req)
			mu.Unlock()

			w.WriteHeader(http.StatusOK)
		}),
	)
	defer server.Close()

	var cfg telemetry.OTLPConfig
	cfg.Endpoint = server.URL
	cfg.Insecure = true

	ctx := context.Background()
	exporter, err := telemetry.NewOTLPExporter(ctx, cfg)
	if err != nil {
		t.Fatalf("NewOTLPExporter: %v", err)
	}

	tempMilli := int32(54500)
	ctLimit := uint32(100000)

	var snap cardmetrics.Snapshot
	snap.CollectedAt = time.Now()
	snap.Bridge = "br-wan"
	snap.Host = &cardmetrics.HostMetrics{
		CPUCores: []cardmetrics.CoreCPUMetric{
			{Core: "cpu0", BusyPercent: 42.5},
		},
		TemperatureMillicelsius: &tempMilli,
		TemperatureSource:       "mlx5",
		HugePagesTotal:          512,
		HugePagesFree:           128,
		HugePagesReserved:       64,
		HugePageSizeKiB:         2048,
	}
	snap.Conntrack = &cardmetrics.ConntrackMetrics{
		Total:           12000,
		IPv4Count:       8000,
		IPv6Count:       4000,
		ConfiguredLimit: &ctLimit,
	}
	snap.Ports = []cardmetrics.PortMetrics{
		{
			Name:          "p0",
			Kind:          "dpdk",
			RXDiscardsPhy: 3,
			TXQueueDrops:  1,
		},
	}
	snap.BGP = &cardmetrics.BGPMetrics{
		Peers: []cardmetrics.BGPPeerMetric{
			{
				Address:          "198.51.100.1",
				SessionState:     "established",
				Established:      true,
				AdvertisedRoutes: 2,
			},
		},
	}
	snap.Summary.DPFlowsTotal = cardmetrics.Measured[uint64](400)
	snap.Summary.DPFlowsOffloaded = cardmetrics.Measured[uint64](380)
	snap.Summary.DPFlowsSoftware = cardmetrics.Measured[uint64](20)
	snap.Summary.StuckDropFlows = cardmetrics.Measured[uint32](0)
	snap.Summary.SWPacketsPerSec = cardmetrics.Measured[uint64](15)
	snap.Summary.SoftwareFallbackPercentVal = cardmetrics.Measured[uint8](5)
	snap.Summary.ConntrackUtilizationPct = cardmetrics.Measured[uint8](12)
	snap.Summary.IntervalCardDrops = cardmetrics.Measured[uint64](4)

	if err := exporter.Export(ctx, snap); err != nil {
		t.Fatalf("Export: %v", err)
	}

	if err := exporter.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	mu.Lock()
	reqs := append([]*collectorv1.ExportMetricsServiceRequest(nil), received...)
	mu.Unlock()

	if len(reqs) != 1 {
		t.Fatalf("received %d OTLP requests, want 1", len(reqs))
	}

	metricNames := make(map[string]bool)

	for _, rm := range reqs[0].GetResourceMetrics() {
		for _, sm := range rm.GetScopeMetrics() {
			for _, m := range sm.GetMetrics() {
				metricNames[m.GetName()] = true
			}
		}
	}

	wantMetrics := []string{
		"mwan.host.cpu.busy_percent",
		"mwan.host.hugepages.total",
		"mwan.host.hugepages.free",
		"mwan.host.hugepages.reserved",
		"mwan.host.hugepage_size_bytes",
		"mwan.host.temperature_celsius",
		"mwan.ovs.conntrack.count",
		"mwan.ovs.conntrack.ipv4_count",
		"mwan.ovs.conntrack.ipv6_count",
		"mwan.ovs.conntrack.limit",
		"mwan.ovs.conntrack.utilization_percent",
		"mwan.ovs.datapath.flows_total",
		"mwan.ovs.datapath.flows_offloaded",
		"mwan.ovs.datapath.flows_software",
		"mwan.ovs.datapath.stuck_drop_flows",
		"mwan.ovs.datapath.sw_packets_per_sec",
		"mwan.ovs.datapath.software_fallback_percent",
		"mwan.card.interval_drops",
		"mwan.card.port.drops",
		"mwan.bgp.peer.established",
		"mwan.bgp.peer.advertised_routes",
	}

	for _, name := range wantMetrics {
		if !metricNames[name] {
			t.Errorf("missing expected OTLP metric %q in payload", name)
		}
	}
}

func TestNewOTLPExporterRejectsEmptyEndpoint(t *testing.T) {
	t.Parallel()

	var cfg telemetry.OTLPConfig
	_, err := telemetry.NewOTLPExporter(context.Background(), cfg)
	if !errors.Is(err, telemetry.ErrEmptyOTLPEndpoint) {
		t.Fatalf("NewOTLPExporter(empty) err = %v, want ErrEmptyOTLPEndpoint", err)
	}
}

func TestOTLPExporterSupportsHostPortEndpoint(t *testing.T) {
	t.Parallel()

	var hitCount int
	var mu sync.Mutex
	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hitCount++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}),
	)
	defer server.Close()

	var cfg telemetry.OTLPConfig
	cfg.Endpoint = strings.TrimPrefix(server.URL, "http://")
	cfg.Insecure = true

	ctx := context.Background()
	exporter, err := telemetry.NewOTLPExporter(ctx, cfg)
	if err != nil {
		t.Fatalf("NewOTLPExporter(host:port): %v", err)
	}

	var snap cardmetrics.Snapshot
	snap.Bridge = "br-wan"
	snap.Summary.DPFlowsTotal = cardmetrics.Measured[uint64](10)

	if err := exporter.Export(ctx, snap); err != nil {
		t.Fatalf("Export: %v", err)
	}

	if err := exporter.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	mu.Lock()
	got := hitCount
	mu.Unlock()

	if got != 1 {
		t.Fatalf("OTLP server hit count = %d, want 1", got)
	}
}
