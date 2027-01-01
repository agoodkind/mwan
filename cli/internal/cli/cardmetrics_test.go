package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"goodkind.io/mwan/cli/internal/cli"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

type fakeCardMetricsServer struct {
	mwanv1.UnimplementedMwanDaemonServer

	mu     sync.Mutex
	resp   *mwanv1.GetCardMetricsResponse
	rpcErr error
}

func (s *fakeCardMetricsServer) GetCardMetrics(
	_ context.Context,
	_ *mwanv1.GetCardMetricsRequest,
) (*mwanv1.GetCardMetricsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rpcErr != nil {
		return nil, s.rpcErr
	}

	return s.resp, nil
}

func startCardMetricsCLIHarness(
	t *testing.T,
	resp *mwanv1.GetCardMetricsResponse,
	rpcErr error,
) func(context.Context, ...string) (string, error) {
	t.Helper()

	listener := bufconn.Listen(bufconnSize)
	var server fakeCardMetricsServer
	server.resp = resp
	server.rpcErr = rpcErr

	grpcServer := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(grpcServer, &server)

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("card-metrics test server panicked", "err", recovered)
			}
		}()

		_ = grpcServer.Serve(listener)
	}()

	cleanup := func() {
		grpcServer.Stop()
		_ = listener.Close()
	}
	t.Cleanup(cleanup)

	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}
	dialOpts := []grpc.DialOption{
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}

	return func(ctx context.Context, args ...string) (string, error) {
		var stdout bytes.Buffer
		var stderr bytes.Buffer
		var opts cli.Options
		opts.Stdout = &stdout
		opts.Stderr = &stderr
		opts.DialOptions = dialOpts

		err := cli.Execute(ctx, args, opts)

		return stdout.String(), err
	}
}

func sampleCardMetricsResponse(withTemp bool) *mwanv1.GetCardMetricsResponse {
	var summary mwanv1.CardMetricsSummary
	summary.ChipInternalOobTotal = 77
	summary.ChipInternalOobPerSec = 3
	summary.HairpinOobTotal = 2
	summary.DpFlowsTotal = 500
	summary.DpFlowsOffloaded = 475
	summary.DpFlowsSoftware = 25
	summary.SwPacketsPerSec = 120
	summary.ChipSharePercent = 95
	summary.StuckDropFlows = 1
	summary.ConntrackTotal = 2048
	summary.ConntrackIpv6Destinations = 64
	summary.LearnedTable6Entries = 33
	summary.RevFlowTablePerSec = 6
	summary.Table0RefreshesPerMin = 4
	summary.OvsPid = 9876
	summary.OvsRestarts = 2
	summary.OvsUptimeSeconds = 7200

	if withTemp {
		temp := int32(48750)
		summary.TemperatureMillicelsius = &temp
	}

	var resp mwanv1.GetCardMetricsResponse
	resp.Configured = true
	resp.Available = true
	resp.Bridge = "br-wan"
	resp.IntervalMillis = 1000
	resp.CollectedAtEpoch = 1797862516
	resp.SampleSequence = 12
	resp.Summary = &summary
	resp.SnapshotJson = `{"bridge":"br-wan","sample_sequence":12}`

	if withTemp {
		resp.ActiveAlerts = []string{"card-metrics:conntrack-limit"}
	}

	return &resp
}

func TestCardMetricsCommandTextAndJSON(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	run := startCardMetricsCLIHarness(t, sampleCardMetricsResponse(true), nil)

	textOut, err := run(ctx, "card-metrics")
	if err != nil {
		t.Fatalf("card-metrics text error = %v", err)
	}

	wantSubs := []string{
		"Configured: true",
		"Available: true",
		"Bridge: br-wan",
		"Interval Millis: 1000",
		"Sample Sequence: 12",
		"Collected At Epoch: 1797862516",
		"Chip Internal OOB Total",
		"77",
		"Datapath Flows Offloaded",
		"475",
		"Conntrack IPv6 Destinations",
		"64",
		"OVS PID",
		"9876",
		"Temperature (mC)",
		"48750",
		"Active Alerts:",
		"- card-metrics:conntrack-limit",
	}

	for _, want := range wantSubs {
		if !strings.Contains(textOut, want) {
			t.Errorf("text output missing %q:\n%s", want, textOut)
		}
	}

	jsonOut, err := run(ctx, "card-metrics", "--json")
	if err != nil {
		t.Fatalf("card-metrics json error = %v", err)
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &payload); err != nil {
		t.Fatalf("decode json output: %v\n%s", err, jsonOut)
	}

	wantKeys := []string{
		"configured",
		"available",
		"bridge",
		"intervalMillis",
		"collectedAtEpoch",
		"sampleSequence",
		"summary",
		"activeAlerts",
		"snapshotJson",
	}

	for _, key := range wantKeys {
		if _, found := payload[key]; !found {
			t.Errorf("json output missing key %q:\n%s", key, jsonOut)
		}
	}
}

func TestCardMetricsCommandMissingCounters(t *testing.T) {
	t.Parallel()

	resp := sampleCardMetricsResponse(false)
	resp.Summary.DpFlowsOffloaded = 0
	resp.Summary.DpFlowsSoftware = 0
	resp.SnapshotJson = `{"summary":{
		"dp_flows_offloaded":{"status":"not_measured"},
		"dp_flows_software":{"status":"measured","value":0},
		"stuck_drop_flows":{"status":"not_configured"}
	}}`
	run := startCardMetricsCLIHarness(t, resp, nil)

	for _, format := range []string{"text", "csv", "tsv"} {
		out, err := run(t.Context(), "card-metrics", "--output", format)
		if err != nil {
			t.Fatal(err)
		}

		normalized := strings.Join(strings.Fields(strings.ReplaceAll(out, ",", " ")), " ")

		for _, want := range []string{
			"Datapath Flows Offloaded -",
			"Datapath Flows Software 0",
			"Stuck Drop Flows -",
			"Conntrack Total 2048",
		} {
			if !strings.Contains(normalized, want) {
				t.Errorf("%s output missing %q:\n%s", format, want, out)
			}
		}
	}
}

func TestCardMetricsCommandMalformedSnapshot(t *testing.T) {
	t.Parallel()

	resp := sampleCardMetricsResponse(false)
	resp.SnapshotJson = `{"summary":`
	run := startCardMetricsCLIHarness(t, resp, nil)
	if out, err := run(t.Context(), "card-metrics"); err == nil || out != "" {
		t.Fatalf("malformed snapshot produced %q, error %v", out, err)
	}

	out, err := run(t.Context(), "card-metrics", "--json")
	var payload struct {
		Snapshot string `json:"snapshotJson"`
	}
	if err != nil || json.Unmarshal([]byte(out), &payload) != nil ||
		payload.Snapshot != resp.SnapshotJson {
		t.Fatalf("JSON output changed the original snapshot: %q, error %v", out, err)
	}
}

func TestCardMetricsCommandOptionalTemperatureAndEmptyAlerts(t *testing.T) {
	t.Parallel()

	run := startCardMetricsCLIHarness(t, sampleCardMetricsResponse(false), nil)

	textOut, err := run(context.Background(), "card-metrics")
	if err != nil {
		t.Fatalf("card-metrics error = %v", err)
	}

	if !strings.Contains(textOut, "Temperature (mC)") || !strings.Contains(textOut, "-") {
		t.Fatalf("expected '-' for missing temperature:\n%s", textOut)
	}

	if strings.Contains(textOut, "Active Alerts:") {
		t.Fatalf("unexpected Active Alerts header:\n%s", textOut)
	}
}

func TestCardMetricsCommandUnconfiguredAndPendingStates(t *testing.T) {
	t.Parallel()

	unconfigured := func(t *testing.T) {
		t.Parallel()

		var resp mwanv1.GetCardMetricsResponse
		run := startCardMetricsCLIHarness(t, &resp, nil)

		out, err := run(context.Background(), "card-metrics")
		if err != nil {
			t.Fatalf("unconfigured card-metrics error = %v", err)
		}

		if !strings.Contains(out, "Configured: false") ||
			!strings.Contains(out, "Available: false") {
			t.Fatalf("unexpected unconfigured output:\n%s", out)
		}

		if strings.Contains(out, "Bridge:") {
			t.Fatalf("unexpected bridge line in unconfigured output:\n%s", out)
		}
	}
	t.Run("unconfigured", unconfigured)

	pending := func(t *testing.T) {
		t.Parallel()

		var resp mwanv1.GetCardMetricsResponse
		resp.Configured = true
		run := startCardMetricsCLIHarness(t, &resp, nil)

		out, err := run(context.Background(), "card-metrics")
		if err != nil {
			t.Fatalf("pending card-metrics error = %v", err)
		}

		if !strings.Contains(out, "Configured: true") ||
			!strings.Contains(out, "Available: false") {
			t.Fatalf("unexpected pending output:\n%s", out)
		}

		if strings.Contains(out, "Bridge:") {
			t.Fatalf("unexpected bridge line in pending output:\n%s", out)
		}
	}
	t.Run("configured pending", pending)
}

func TestCardMetricsCommandPropagatesRPCError(t *testing.T) {
	t.Parallel()

	rpcErr := status.Error(codes.Unavailable, "daemon unavailable")
	run := startCardMetricsCLIHarness(t, nil, rpcErr)

	_, err := run(context.Background(), "card-metrics")
	if err == nil {
		t.Fatal("expected error from unavailable daemon, got nil")
	}

	if !strings.Contains(err.Error(), "get card metrics") {
		t.Fatalf("error = %q, want get card metrics context", err.Error())
	}
}
