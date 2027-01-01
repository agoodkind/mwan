package prometheus_test

// Unit tests verify the Prometheus HTTP /metrics publisher serves published
// Snapshot counters cleanly and shuts down without leaking listeners.
//
// Example:
//
//	Input:  Published Snapshot with 120 offloaded flows, zone 1 conntrack, and 1 BGP peer
//	Output: HTTP 200 /metrics response containing mwan_ovs_* and mwan_bgp_* series

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
	"goodkind.io/mwan/daemon/internal/cardmetrics/adapters/prometheus"
)

func TestPrometheusServerServesPublishedSnapshot(t *testing.T) {
	t.Parallel()

	srv, err := prometheus.Start(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	defer func() { _ = srv.Shutdown(context.Background()) }()

	var snap cardmetrics.Snapshot
	snap.Bridge = "br-mwan"
	snap.Summary.DPFlowsTotal = cardmetrics.Measured[uint64](125)
	snap.Summary.DPFlowsOffloaded = cardmetrics.Measured[uint64](120)
	snap.Summary.LearnedTable6Entries = cardmetrics.Measured[uint64](14)
	snap.Conntrack = &cardmetrics.ConntrackMetrics{
		Total:     30,
		IPv4Count: 10,
		IPv6Count: 20,
		Zones: []cardmetrics.ConntrackZoneMetric{
			{Zone: 1, IPv4Count: 10, IPv6Count: 20},
		},
		NATPortsByAddress: []cardmetrics.NATPoolMetric{
			{Address: "203.0.113.10", UniquePorts: 9},
		},
	}
	snap.BGP = &cardmetrics.BGPMetrics{
		Peers: []cardmetrics.BGPPeerMetric{
			{
				Address:          "10.0.0.2",
				SessionState:     "established",
				Established:      true,
				AdvertisedRoutes: 2,
			},
		},
	}

	if err := srv.Publish(context.Background(), snap); err != nil {
		t.Fatalf("Publish failed: %v", err)
	}

	resp, err := http.Get("http://" + srv.Addr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}

	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics body failed: %v", err)
	}

	body := string(raw)

	for _, want := range []string{
		`mwan_ovs_datapath_flows_offloaded{bridge="br-mwan"} 120`,
		`mwan_ovs_openflow_learned_table6_entries{bridge="br-mwan"} 14`,
		`mwan_ovs_conntrack_zone_connections{bridge="br-mwan",family="ipv6",zone="1"} 20`,
		`mwan_ovs_conntrack_nat_unique_ports{address="203.0.113.10",bridge="br-mwan"} 9`,
		`mwan_bgp_peer_established{bridge="br-mwan",peer="10.0.0.2",state="established"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in /metrics output:\n%s", want, body)
		}
	}
}
