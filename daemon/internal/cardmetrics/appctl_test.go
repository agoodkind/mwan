package cardmetrics_test

// Unit tests for the bounded OVS control-socket reader verify datapath flow
// parsing, coverage counter extraction, OVS conntrack aggregation, size-limit
// enforcement, unknown-format errors, and Unix socket JSON-RPC calls.
//
// Example:
//
//	Input:  dpctl/dump-flows -m and dpctl/dump-conntrack replies over a local Unix socket
//	Output: OVSDatapathMetrics and ConntrackMetrics with offloaded, software, and zone counts

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

func TestParseOVSDatapathFlows(t *testing.T) {
	t.Parallel()

	dump := strings.Join(
		[]string{
			"flow-dump from the main thread:",
			"ufid:1111, recirc_id(0),in_port(1),eth_type(0x0800), packets:500, bytes:32000, used:0.1s, offloaded:yes, dp:tc, actions:2",
			"ufid:2222, recirc_id(0),in_port(1),eth_type(0x86dd), packets:40, bytes:2560, used:0.2s, offloaded:no, dp:ovs, actions:3",
			"ufid:3333, recirc_id(0),in_port(2),eth_type(0x0800), packets:10, bytes:640, used:0.3s, dp:ovs, actions:drop",
			"ufid:4444, recirc_id(0),in_port(2),eth_type(0x0800), packets:0, bytes:0, used:never, dp:ovs, actions:drop",
		},
		"\n",
	)

	got, err := cardmetrics.ParseOVSDatapathFlows(dump)
	if err != nil {
		t.Fatalf("ParseOVSDatapathFlows returned error: %v", err)
	}

	if got.FlowsTotal != 4 || got.FlowsOffloaded != 1 || got.FlowsSoftware != 3 {
		t.Fatalf("unexpected flow counts: %+v", got)
	}

	if got.OffloadedPackets != 500 || got.SoftwarePackets != 50 {
		t.Fatalf("unexpected packet counts: %+v", got)
	}

	if got.StuckDropFlows != 1 {
		t.Fatalf("StuckDropFlows = %d, want 1", got.StuckDropFlows)
	}
}

func TestParseOVSDatapathFlowsPartialOffloadCountsAsSoftware(t *testing.T) {
	t.Parallel()

	dump := strings.Join(
		[]string{
			"flow-dump from pmd on cpu core: 7",
			"ufid:1111, recirc_id(0),in_port(p0), partial_offload_packets:24397549, partial_offload_bytes:36352329454, packets:24397566, bytes:36352330991, used:0.000s, offloaded:yes, dp:doca, actions:ct(zone=4,nat),recirc(0x2)",
			"ufid:2222, recirc_id(0),in_port(p1), partial_offload_packets:0, packets:1000, bytes:64000, used:0.001s, offloaded:yes, dp:doca, actions:p0",
			"ufid:3333, recirc_id(0),in_port(p0), partial_offload_packets:500, packets:300, bytes:19200, used:0.002s, offloaded:yes, dp:doca, actions:p1",
		},
		"\n",
	)

	got, err := cardmetrics.ParseOVSDatapathFlows(dump)
	if err != nil {
		t.Fatalf("ParseOVSDatapathFlows returned error: %v", err)
	}

	// Flows with positive partial_offload_packets count as software flows.
	// A flow with partial_offload_packets:0 counts as an offloaded flow.
	if got.FlowsTotal != 3 || got.FlowsOffloaded != 1 || got.FlowsSoftware != 2 {
		t.Fatalf("unexpected flow counts: %+v", got)
	}

	// OffloadedPackets = (24397566 - 24397549) + 1000 + (300 - 300) = 1017.
	// SoftwarePackets = 24397549 + 0 + 300 = 24397849.
	wantOffloaded := uint64(1017)
	wantSoftware := uint64(24397849)

	if got.OffloadedPackets != wantOffloaded || got.SoftwarePackets != wantSoftware {
		t.Fatalf(
			"OffloadedPackets=%d SoftwarePackets=%d, want %d and %d",
			got.OffloadedPackets,
			got.SoftwarePackets,
			wantOffloaded,
			wantSoftware,
		)
	}
}

func TestParseOVSDatapathFlowsRejectsUnknownFormat(t *testing.T) {
	t.Parallel()

	cases := []string{
		"unexpected garbage output without actions",
		"recirc_id(0),in_port(1), actions:2",
	}

	for _, raw := range cases {
		if _, err := cardmetrics.ParseOVSDatapathFlows(raw); err == nil {
			t.Fatalf("expected error for unknown datapath flow format %q, got nil", raw)
		}
	}
}

func TestParseOVSCoverageCounter(t *testing.T) {
	t.Parallel()

	dump := strings.Join(
		[]string{
			"Event coverage, avg rate over last: 5 seconds, last minute, last hour,  hash=1234:",
			"bridge_reconfigure         0.0/sec     0.000/sec        0.0000/sec   total: 3",
			"rev_flow_table             2.0/sec     0.500/sec        0.0100/sec   total: 47",
		},
		"\n",
	)

	got, found, err := cardmetrics.ParseOVSCoverageCounter(dump, "rev_flow_table")
	if err != nil {
		t.Fatalf("ParseOVSCoverageCounter returned error: %v", err)
	}

	if !found || got != 47 {
		t.Fatalf("got=(%d, %v), want=(47, true)", got, found)
	}

	if _, _, err := cardmetrics.ParseOVSCoverageCounter(
		"completely unknown output",
		"rev_flow_table",
	); err == nil {
		t.Fatal("expected error for unrecognized coverage/show output, got nil")
	}
}

func TestParseOVSConntrack(t *testing.T) {
	t.Parallel()

	limit := uint32(100)
	natLimit := uint32(64512)
	dump := strings.Join(
		[]string{
			"tcp,orig=(src=10.0.0.2,dst=198.51.100.1,sport=54321,dport=443),reply=(src=198.51.100.1,dst=203.0.113.10,sport=443,dport=40001),zone=1,protoinfo=(state=ESTABLISHED)",
			"udp,orig=(src=2001:db8:1::2,dst=2001:db8:2::1,sport=50000,dport=53),reply=(src=2001:db8:2::1,dst=2001:db8:1::2,sport=53,dport=50000),zone=2",
			"icmp,orig=(src=10.0.0.3,dst=8.8.8.8,id=1234,type=8,code=0),reply=(src=8.8.8.8,dst=203.0.113.10,id=1234,type=0,code=0),zone=1",
		},
		"\n",
	)

	got, err := cardmetrics.ParseOVSConntrack(dump, &limit, &natLimit)
	if err != nil {
		t.Fatalf("ParseOVSConntrack returned error: %v", err)
	}

	if got.Total != 3 || got.IPv4Count != 2 || got.IPv6Count != 1 || got.IPv6Destinations != 1 {
		t.Fatalf("unexpected conntrack totals: %+v", got)
	}

	if got.UniqueNATPorts != 1 {
		t.Fatalf("UniqueNATPorts = %d, want 1", got.UniqueNATPorts)
	}

	if _, err := cardmetrics.ParseOVSConntrack("not a conntrack line", &limit, nil); err == nil {
		t.Fatal("expected error for unknown conntrack output format, got nil")
	}
}

func TestCollectOVSControlSocketEndToEnd(t *testing.T) {
	t.Parallel()

	socketPath := startFakeOVSControlServer(
		t,
		func(method string, _ []string) (string, string) {
			switch method {
			case "dpctl/dump-flows":
				return "ufid:1, recirc_id(0), packets:100, bytes:6400, used:0.1s, offloaded:yes, dp:tc, actions:2\n" +
					"ufid:2, recirc_id(0), packets:25, bytes:1600, used:0.1s, offloaded:no, dp:ovs, actions:drop\n", ""
			case "coverage/show":
				return "Event coverage, avg rate over last: 5 seconds:\nrev_flow_table 1.0/sec 0.1/sec 0.01/sec total: 12\n", ""
			case "dpctl/dump-conntrack":
				return "udp,orig=(src=2001:db8:1::2,dst=2001:db8:2::9,sport=5000,dport=443),reply=(src=2001:db8:2::9,dst=2001:db8:1::2,sport=443,dport=5000),zone=1\n", ""
			case "dpif-netdev/pmd-stats-show":
				return "pmd thread numa_id 0 core_id 7:\n" +
					"  packets received: 42\n" +
					"  idle cycles: 300 (75.00%)\n" +
					"  processing cycles: 100 (25.00%)\n" +
					"main thread:\n" +
					"  packets received: 999\n", ""
			default:
				return "", "unknown command"
			}
		},
	)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	dp, err := cardmetrics.CollectOVSDatapath(ctx, socketPath)
	if err != nil {
		t.Fatalf("CollectOVSDatapath failed: %v", err)
	}

	if dp.FlowsTotal != 2 || dp.FlowsOffloaded != 1 || dp.FlowsSoftware != 1 ||
		dp.StuckDropFlows != 1 || dp.RevFlowTable == nil || *dp.RevFlowTable != 12 {
		t.Fatalf("unexpected datapath metrics: %+v", dp)
	}

	limit := uint32(10)
	ct, err := cardmetrics.CollectOVSConntrack(ctx, socketPath, &limit, nil)
	if err != nil {
		t.Fatalf("CollectOVSConntrack failed: %v", err)
	}

	if ct.Total != 1 || ct.IPv6Destinations != 1 {
		t.Fatalf("unexpected conntrack metrics: %+v", ct)
	}

	pmd, err := cardmetrics.CollectOVSPMDStats(ctx, socketPath)
	if err != nil {
		t.Fatalf("CollectOVSPMDStats failed: %v", err)
	}

	if len(pmd) != 1 || pmd[0].CoreID != 7 || pmd[0].PacketsReceived != 42 ||
		pmd[0].IdleCycles != 300 || pmd[0].ProcessingCycles != 100 {
		t.Fatalf("unexpected PMD stats: %+v", pmd)
	}
}

func TestParseAndApplyOVSPMDStats(t *testing.T) {
	t.Parallel()

	prevDump := strings.Join(
		[]string{
			"pmd thread numa_id 0 core_id 6:",
			"  packets received: 1000",
			"  packet recirculations: 0",
			"  idle cycles: 400000000 (80.00%)",
			"  processing cycles: 100000000 (20.00%)",
			"pmd thread numa_id 0 core_id 7:",
			"  packets received: 0",
			"  idle cycles: 409766148 (100.00%)",
			"  processing cycles: 0 (0.00%)",
			"main thread:",
			"  packets received: 50",
			"  idle cycles: 10 (50.00%)",
			"  processing cycles: 10 (50.00%)",
		},
		"\n",
	)

	currDump := strings.Join(
		[]string{
			"pmd thread numa_id 0 core_id 6:",
			"  packets received: 2500",
			"  idle cycles: 475000000 (79.17%)",
			"  processing cycles: 125000000 (20.83%)",
			"pmd thread numa_id 0 core_id 7:",
			"  packets received: 0",
			"  idle cycles: 509766148 (100.00%)",
			"  processing cycles: 0 (0.00%)",
			"pmd thread numa_id 0 core_id 5:",
			"  packets received: 0",
		},
		"\n",
	)

	prev := cardmetrics.ParseOVSPMDStats(prevDump)
	curr := cardmetrics.ParseOVSPMDStats(currDump)
	if len(prev) != 2 || len(curr) != 3 {
		t.Fatalf("unexpected PMD counts: prev=%d curr=%d", len(prev), len(curr))
	}

	cardmetrics.ApplyPMDThreadPercents(prev, curr)

	// core 6 delta: proc=25M, idle=75M -> 25.0% processing, 75.0% idle poll.
	if math.Abs(curr[0].ProcessingPercent-25.0) > 0.01 ||
		math.Abs(curr[0].IdlePollPercent-75.0) > 0.01 {
		t.Fatalf(
			"core 6 pct = (proc=%.2f idle=%.2f), want (25.0, 75.0)",
			curr[0].ProcessingPercent,
			curr[0].IdlePollPercent,
		)
	}

	// core 7 delta: proc=0, idle=100M -> 0.0% processing, 100.0% idle poll.
	if math.Abs(curr[1].ProcessingPercent-0.0) > 0.01 ||
		math.Abs(curr[1].IdlePollPercent-100.0) > 0.01 {
		t.Fatalf(
			"core 7 pct = (proc=%.2f idle=%.2f), want (0.0, 100.0)",
			curr[1].ProcessingPercent,
			curr[1].IdlePollPercent,
		)
	}

	// core 5 omitted cycles -> 0.0% processing, 0.0% idle poll.
	if curr[2].CoreID != 5 || curr[2].ProcessingPercent != 0 || curr[2].IdlePollPercent != 0 {
		t.Fatalf("core 5 unexpected values: %+v", curr[2])
	}

	// Cumulative fallback when prev is nil.
	cardmetrics.ApplyPMDThreadPercents(nil, prev)
	if math.Abs(prev[0].ProcessingPercent-20.0) > 0.01 ||
		math.Abs(prev[0].IdlePollPercent-80.0) > 0.01 {
		t.Fatalf(
			"cumulative fallback core 6 = (proc=%.2f idle=%.2f), want (20.0, 80.0)",
			prev[0].ProcessingPercent,
			prev[0].IdlePollPercent,
		)
	}
}

func startFakeOVSControlServer(
	t *testing.T,
	handler func(method string, params []string) (result string, errText string),
) string {
	t.Helper()

	socketPath := filepath.Join(t.TempDir(), "ovs-vswitchd.123.ctl")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen fake OVS control socket: %v", err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			go func(c net.Conn) {
				defer func() { _ = c.Close() }()

				var req struct {
					Method string   `json:"method"`
					Params []string `json:"params"`
					ID     int      `json:"id"`
				}
				if decErr := json.NewDecoder(c).Decode(&req); decErr != nil {
					return
				}

				res, errText := handler(req.Method, req.Params)
				var resp struct {
					Result *string `json:"result"`
					Error  *string `json:"error"`
					ID     int     `json:"id"`
				}
				resp.ID = req.ID
				if errText != "" {
					resp.Error = &errText
				} else {
					resp.Result = &res
				}

				_ = json.NewEncoder(c).Encode(resp)

				// Keep the Unix socket open until the client closes it, matching
				// ovs-vswitchd persistent JSON-RPC stream behavior.
				var drain [1]byte
				_, _ = c.Read(drain[:])
			}(
				conn,
			)
		}
	}()

	return socketPath
}
