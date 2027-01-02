package telemetry_test

// Unit tests verify parsing of patched OVS-DOCA metrics/show exposition and
// unpatched OVS-DOCA fallback semantics.
//
// Example:
//
//	Input:  Prometheus text containing datapath, revalidator, conntrack, zone, and NAT series
//	Output: SwitchTelemetrySample with AggregateOnly false and exact zone/NAT counts

import (
	"math"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/internal/backends/telemetry"
)

func TestParsePatchedOVSDOCAMetrics(t *testing.T) {
	t.Parallel()

	raw := strings.Join(
		[]string{
			`ovs_vswitchd_datapath_n_flows{datapath="doca@ovs-doca"} 130304`,
			`ovs_vswitchd_datapath_packets_total{datapath="doca@ovs-doca"} 5000`,
			`ovs_vswitchd_datapath_offloaded_packets_total{datapath="doca@ovs-doca"} 4900`,
			`ovs_vswitchd_datapath_hw_offload_n_inserted{datapath="doca@ovs-doca"} 260608`,
			`ovs_vswitchd_datapath_hw_offload_n_enqueued{datapath="doca@ovs-doca"} 0`,
			`ovs_vswitchd_datapath_hw_offload_n_ct_bidir{datapath="doca@ovs-doca"} 130304`,
			`ovs_vswitchd_datapath_hw_offload_n_ct_unidir{datapath="doca@ovs-doca"} 0`,
			`ovs_vswitchd_datapath_revalidator_flows_offloaded{name="doca@ovs-doca"} 130300`,
			`ovs_vswitchd_datapath_revalidator_flows_software{name="doca@ovs-doca"} 4`,
			`ovs_vswitchd_datapath_revalidator_stuck_drop_flows{name="doca@ovs-doca"} 1`,
			`ovs_vswitchd_datapath_revalidator_sweep_count_total{name="doca@ovs-doca"} 7`,
			`ovs_vswitchd_datapath_n_connections{datapath="doca@ovs-doca"} 150`,
			`ovs_vswitchd_datapath_n_connections_ipv4{datapath="doca@ovs-doca"} 50`,
			`ovs_vswitchd_datapath_n_connections_ipv6{datapath="doca@ovs-doca"} 100`,
			`ovs_vswitchd_datapath_n_connections_ipv6_destinations{datapath="doca@ovs-doca"} 80`,
			`ovs_vswitchd_datapath_n_nat_unique_ports{datapath="doca@ovs-doca"} 42`,
			`ovs_vswitchd_datapath_ct_zone_connections_ipv4{datapath="doca@ovs-doca",zone="1"} 50`,
			`ovs_vswitchd_datapath_ct_zone_connections_ipv6{datapath="doca@ovs-doca",zone="1"} 100`,
			`ovs_vswitchd_datapath_ct_nat_unique_ports{datapath="doca@ovs-doca",address="203.0.113.10"} 42`,
			`# TYPE ovs_vswitchd_coverage counter`,
			`ovs_vswitchd_coverage{counter="rev_flow_table",level="info"} 12`,
			`# TYPE ovs_vswitchd_poll_threads_packets_total counter`,
			`ovs_vswitchd_poll_threads_packets_total{core="6",datapath="doca@ovs-doca",numa="0"} 100`,
			`# TYPE ovs_vswitchd_poll_threads_packets_total counter`,
			`ovs_vswitchd_poll_threads_packets_total{core="main",datapath="doca@ovs-doca",numa="0"} 999`,
			`ovs_vswitchd_poll_threads_busy_cycles{core="6",datapath="doca@ovs-doca",numa="0"} 12.5`,
			`ovs_vswitchd_poll_threads_idle_cycles{core="6",datapath="doca@ovs-doca",numa="0"} 87.5`,
			"",
		},
		"\n",
	)

	ctLimit := uint32(200000)
	natLimit := uint32(64512)
	sample, err := telemetry.ParsePrometheus(strings.NewReader(raw), &ctLimit, &natLimit)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if sample.Datapath == nil || sample.Datapath.AggregateOnly {
		t.Fatalf("unexpected datapath: %+v", sample.Datapath)
	}

	if sample.Datapath.FlowsTotal != 130304 || sample.Datapath.FlowsOffloaded != 130300 ||
		sample.Datapath.FlowsSoftware != 4 || sample.Datapath.StuckDropFlows != 1 ||
		sample.Datapath.SoftwarePackets != 100 || sample.Datapath.OffloadedPackets != 4900 {
		t.Fatalf("unexpected datapath counters: %+v", sample.Datapath)
	}

	if sample.Datapath.RevFlowTable == nil || *sample.Datapath.RevFlowTable != 12 {
		t.Fatalf("unexpected rev_flow_table: %+v", sample.Datapath.RevFlowTable)
	}

	if sample.Conntrack == nil || sample.Conntrack.AggregateOnly {
		t.Fatalf("unexpected conntrack: %+v", sample.Conntrack)
	}

	if sample.Conntrack.Total != 150 || sample.Conntrack.IPv4Count != 50 ||
		sample.Conntrack.IPv6Count != 100 || sample.Conntrack.IPv6Destinations != 80 ||
		sample.Conntrack.UniqueNATPorts != 42 {
		t.Fatalf("unexpected conntrack totals: %+v", sample.Conntrack)
	}

	if len(sample.Conntrack.Zones) != 1 || sample.Conntrack.Zones[0].Zone != 1 ||
		sample.Conntrack.Zones[0].IPv4Count != 50 || sample.Conntrack.Zones[0].IPv6Count != 100 {
		t.Fatalf("unexpected conntrack zones: %+v", sample.Conntrack.Zones)
	}

	if len(sample.Conntrack.NATPortsByAddress) != 1 ||
		sample.Conntrack.NATPortsByAddress[0].Address != "203.0.113.10" ||
		sample.Conntrack.NATPortsByAddress[0].UniquePorts != 42 ||
		sample.Conntrack.NATPortsByAddress[0].Limit != 64512 {
		t.Fatalf("unexpected NAT pools: %+v", sample.Conntrack.NATPortsByAddress)
	}

	if len(sample.PMDThreads) != 1 || sample.PMDThreads[0].CoreID != 6 ||
		sample.PMDThreads[0].PacketsReceived != 100 {
		t.Fatalf("unexpected PMD threads: %+v", sample.PMDThreads)
	}
}

func TestParseUnpatchedOVSDOCAMarksAggregateOnly(t *testing.T) {
	t.Parallel()

	raw := strings.Join(
		[]string{
			`ovs_vswitchd_datapath_n_flows{datapath="doca@ovs-doca"} 10`,
			`ovs_vswitchd_datapath_n_offloaded_flows{datapath="doca@ovs-doca"} 8`,
			`ovs_vswitchd_datapath_n_connections{datapath="doca@ovs-doca"} 5`,
			"",
		},
		"\n",
	)

	sample, err := telemetry.ParsePrometheus(strings.NewReader(raw), nil, nil)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if sample.Datapath == nil || !sample.Datapath.AggregateOnly ||
		sample.Datapath.FlowsTotal != 10 {
		t.Fatalf("expected AggregateOnly datapath with 10 flows, got %+v", sample.Datapath)
	}

	if sample.Conntrack == nil || !sample.Conntrack.AggregateOnly || sample.Conntrack.Total != 5 {
		t.Fatalf("expected AggregateOnly conntrack with 5 conns, got %+v", sample.Conntrack)
	}
}

func TestParseRejectsSaturatedDatapathPacketCounters(t *testing.T) {
	t.Parallel()

	raw := strings.Join(
		[]string{
			`ovs_vswitchd_datapath_n_flows{datapath="doca@ovs-doca"} 176`,
			`ovs_vswitchd_datapath_packets_total{datapath="doca@ovs-doca"} 18446744073709549568`,
			`ovs_vswitchd_datapath_offloaded_packets_total{datapath="doca@ovs-doca"} 18446744073709549568`,
			`ovs_vswitchd_datapath_revalidator_flows_offloaded{name="doca@ovs-doca"} 172`,
			`ovs_vswitchd_datapath_revalidator_flows_software{name="doca@ovs-doca"} 4`,
			`ovs_vswitchd_datapath_revalidator_stuck_drop_flows{name="doca@ovs-doca"} 0`,
			`ovs_vswitchd_datapath_revalidator_sweep_count_total{name="doca@ovs-doca"} 12`,
			"",
		},
		"\n",
	)

	sample, err := telemetry.ParsePrometheus(strings.NewReader(raw), nil, nil)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if sample.Datapath == nil {
		t.Fatal("expected non-nil datapath")
	}

	if sample.Datapath.OffloadedPackets != 0 || sample.Datapath.SoftwarePackets != 0 {
		t.Fatalf(
			"expected saturated packet counters omitted, got offloaded=%d software=%d",
			sample.Datapath.OffloadedPackets,
			sample.Datapath.SoftwarePackets,
		)
	}

	if sample.Datapath.FlowsOffloaded != 172 || sample.Datapath.FlowsSoftware != 4 {
		t.Fatalf("unexpected flow counts: %+v", sample.Datapath)
	}

	if len(sample.Warnings) != 1 ||
		!strings.Contains(sample.Warnings[0], "datapath packet counter saturated") {
		t.Fatalf("expected saturation warning, got %v", sample.Warnings)
	}
}

func TestParseClampsFloat64OverflowCounter(t *testing.T) {
	t.Parallel()

	raw := strings.Join(
		[]string{
			`ovs_vswitchd_datapath_n_flows{datapath="doca@ovs-doca"} 1`,
			`ovs_vswitchd_poll_threads_packets_total{core="6",datapath="doca@ovs-doca",numa="0"} 1.8446744073709552e+19`,
			"",
		},
		"\n",
	)

	sample, err := telemetry.ParsePrometheus(strings.NewReader(raw), nil, nil)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(sample.PMDThreads) != 1 || sample.PMDThreads[0].PacketsReceived != math.MaxUint64 {
		t.Fatalf("expected clamped MaxUint64, got %+v", sample.PMDThreads)
	}
}
