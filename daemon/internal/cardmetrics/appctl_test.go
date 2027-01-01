package cardmetrics_test

// A datapath can have many hardware entries per flow.
// The switch below reports two flows and 53 hardware entries.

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

const offloadReply = "HW Offload stats:\n" +
	"  Total   Enqueued offloads:  0\n" +
	"  Total   Inserted offloads: 53\n" +
	"  Total CT bi-dir Connections: 7\n" +
	"  Total CT uni-dir Connections: 1\n" +
	"  [  0]  Inserted offloads: 51\n"

func TestCollectOVSCounterErrors(t *testing.T) {
	t.Parallel()

	const show = "doca@ovs-doca:\n  flows: 0\n"

	for _, tc := range []struct {
		name, datapath, offload, connections string
	}{
		{"missing", "doca@ovs-doca:\n", offloadReply, ""},
		{"duplicate", show + show, offloadReply, "1\n1\n"},
		{"negative", "flows: -1", offloadReply, "-1"},
		{"truncated", show, "Total Inserted offloads: 53\n", "3 packets"},
		{
			"duplicate offload",
			show,
			offloadReply + "Total Inserted offloads: 53",
			"18446744073709551616",
		},
	} {
		t.Run(
			tc.name,
			func(t *testing.T) {
				path := startFakeOVSControlServer(
					t,
					func(method string, _ []string) (string, string) {
						switch method {
						case "dpctl/show":
							return tc.datapath, ""
						case "dpctl/offload-stats-show":
							return tc.offload, ""
						case "coverage/read-counter":
							return "0", ""
						case "dpctl/ct-get-nconns":
							return tc.connections, ""
						default:
							return "", "unexpected query"
						}
					},
				)
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()

				if got, err := cardmetrics.CollectOVSDatapath(ctx, path); err == nil || got != nil {
					t.Fatalf("invalid datapath returned %+v, %v", got, err)
				}

				if got, err := cardmetrics.CollectOVSConntrack(ctx, path, nil, nil); err == nil ||
					got != nil {
					t.Fatalf("invalid connection count returned %+v, %v", got, err)
				}
			},
		)
	}
}

func TestCollectOVSEmptyDatapath(t *testing.T) {
	t.Parallel()

	path := startFakeOVSControlServer(
		t,
		func(method string, _ []string) (string, string) {
			switch method {
			case "dpctl/show":
				return "system@ovs-system:\n  flows: 0\n", ""
			case "coverage/read-counter", "dpctl/ct-get-nconns":
				return "0\n", ""
			default:
				return "", "unexpected query"
			}
		},
	)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	dp, err := cardmetrics.CollectOVSDatapath(ctx, path)
	if err != nil || dp.FlowsTotal != 0 || dp.Offload != nil {
		t.Fatalf("empty datapath returned %+v, %v", dp, err)
	}

	ct, err := cardmetrics.CollectOVSConntrack(ctx, path, nil, nil)
	if err != nil || ct.Total != 0 {
		t.Fatalf("empty connection table returned %+v, %v", ct, err)
	}
}

func TestCollectOVSControlSocketEndToEnd(t *testing.T) {
	t.Parallel()

	socketPath := startFakeOVSControlServer(
		t,
		func(method string, args []string) (string, string) {
			switch method {
			case "dpctl/show":
				return "doca@ovs-doca:\n  lookups: hit:0 missed:4 lost:0\n  flows: 2\n  port 0: ovs-doca (tap)\n", ""
			case "dpctl/offload-stats-show":
				return offloadReply, ""
			case "coverage/read-counter":
				if len(args) != 1 || args[0] != "rev_flow_table" {
					return "", "unexpected coverage counter"
				}

				return "12\n", ""
			case "dpctl/ct-get-nconns":
				return "130304\n", ""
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

	want := cardmetrics.OffloadStats{Inserted: 53, Pending: 0, Bidirectional: 7, Unidirectional: 1}
	if !dp.AggregateOnly || dp.FlowsTotal != 2 || dp.Offload == nil || *dp.Offload != want ||
		dp.RevFlowTable == nil || *dp.RevFlowTable != 12 {
		t.Fatalf("unexpected datapath metrics: %+v", dp)
	}

	limit := uint32(250000)
	ct, err := cardmetrics.CollectOVSConntrack(ctx, socketPath, &limit, nil)
	if err != nil {
		t.Fatalf("CollectOVSConntrack failed: %v", err)
	}

	if !ct.AggregateOnly || ct.Total != 130304 || ct.ConfiguredLimit == nil ||
		*ct.ConfiguredLimit != limit {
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

func TestPMDRequiresReceivedPackets(t *testing.T) {
	t.Parallel()

	const header = "pmd thread numa_id 0 core_id 6:\n"
	for _, stats := range []string{
		"  idle cycles: 77\n",
		"  packets received: bad\n",
		"  packets received: 0\n  packets received: 1\n",
		"  packets received: 0\n" + header + "  packets received: 1\n",
	} {
		if _, err := cardmetrics.ParseOVSPMDStats(header + stats); err == nil {
			t.Fatalf("accepted invalid counters %q", stats)
		}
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

	prev, err := cardmetrics.ParseOVSPMDStats(prevDump)
	if err != nil {
		t.Fatal(err)
	}

	curr, err := cardmetrics.ParseOVSPMDStats(currDump)
	if err != nil {
		t.Fatal(err)
	}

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
