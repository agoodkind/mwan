package cli

// Presenter unit tests verify the single structured-to-presentation chokepoint
// across text, JSON, CSV, and TSV formats, --json shorthand, conflict errors,
// and every mwan-cli subcommand.
//
// Example:
//
//	Input:  run every subcommand with spy hooks installed on globalFlags
//	Output: every subcommand invokes Presenter.Present or Presenter.PresentEvent

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"goodkind.io/mwan/cli/internal/version"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const presenterTestBufconnSize = 1024 * 1024

type presenterTestServer struct {
	mwanv1.UnimplementedMwanDaemonServer
}

func (s *presenterTestServer) GetStatus(
	_ context.Context,
	_ *mwanv1.GetStatusRequest,
) (*mwanv1.GetStatusResponse, error) {
	return &mwanv1.GetStatusResponse{
		Role:      "primary",
		Dataplane: "ovs",
		Providers: []*mwanv1.ProviderStatus{
			{
				Name:            "fiber",
				InterfaceName:   "eth1",
				Tier:            1,
				Weight:          100,
				LinkUp:          true,
				Ipv4Healthy:     true,
				Ipv6Healthy:     true,
				Ipv4Eligible:    true,
				Ipv6Eligible:    true,
				DelegatedPrefix: "2001:db8:1::/56",
			},
		},
	}, nil
}

func (s *presenterTestServer) GetForwardingStatus(
	_ context.Context,
	_ *mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	return &mwanv1.GetForwardingStatusResponse{
		Ipv4: mwanv1.ForwardingState_FORWARDING_STATE_UP,
		Ipv6: mwanv1.ForwardingState_FORWARDING_STATE_DOWN,
	}, nil
}

func (s *presenterTestServer) GetOVSRules(
	_ context.Context,
	_ *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	packets := uint64(42)

	return &mwanv1.GetOVSRulesResponse{
		Configured: true,
		Bridge:     "br-mwan",
		Rules: []*mwanv1.OVSRule{
			{
				Name:       "steer-fiber",
				Forwarding: "output:1",
				Definition: "table=0,priority=100,ip",
				Packets:    &packets,
			},
		},
	}, nil
}

func (s *presenterTestServer) GetCardMetrics(
	_ context.Context,
	_ *mwanv1.GetCardMetricsRequest,
) (*mwanv1.GetCardMetricsResponse, error) {
	return &mwanv1.GetCardMetricsResponse{
		Configured: true,
		Available:  true,
		Bridge:     "br-wan",
		Summary:    &mwanv1.CardMetricsSummary{ChipInternalOobTotal: 77},
	}, nil
}

func (s *presenterTestServer) GetBGPStatus(
	_ context.Context,
	_ *mwanv1.GetBGPStatusRequest,
) (*mwanv1.GetBGPStatusResponse, error) {
	return &mwanv1.GetBGPStatusResponse{
		Announcing:     true,
		AllEstablished: true,
		Peers: []*mwanv1.BGPPeerStatus{
			{
				Address:      "192.0.2.1",
				Afi:          "ipv4",
				SessionState: "established",
				Established:  true,
				UpSinceEpoch: 1700000100,
			},
		},
	}, nil
}

func (s *presenterTestServer) AnnounceRoutes(
	_ context.Context,
	_ *mwanv1.AnnounceRoutesRequest,
) (*mwanv1.AnnounceRoutesResponse, error) {
	return &mwanv1.AnnounceRoutesResponse{Success: true}, nil
}

func (s *presenterTestServer) WithdrawRoutes(
	_ context.Context,
	_ *mwanv1.WithdrawRoutesRequest,
) (*mwanv1.WithdrawRoutesResponse, error) {
	return &mwanv1.WithdrawRoutesResponse{Success: true}, nil
}

func (s *presenterTestServer) Ping(
	_ context.Context,
	req *mwanv1.PingRequest,
) (*mwanv1.PingResponse, error) {
	return &mwanv1.PingResponse{Success: true, PacketsReceived: req.GetCount()}, nil
}

func (s *presenterTestServer) WatchEvents(
	_ *mwanv1.WatchEventsRequest,
	stream grpc.ServerStreamingServer[mwanv1.DaemonEvent],
) error {
	return stream.Send(&mwanv1.DaemonEvent{
		TimestampEpoch: 1700000300,
		Event: &mwanv1.DaemonEvent_ConfigChanged{
			ConfigChanged: &mwanv1.ConfigChangedEvent{
				OldHash: "old111",
				NewHash: "new222",
			},
		},
	})
}

func (s *presenterTestServer) GetConfigState(
	_ context.Context,
	_ *mwanv1.GetConfigStateRequest,
) (*mwanv1.GetConfigStateResponse, error) {
	return &mwanv1.GetConfigStateResponse{ConfigHash: "hash1", LastChangeEpoch: 1700000200}, nil
}

func (s *presenterTestServer) GetSystemInfo(
	_ context.Context,
	_ *mwanv1.GetSystemInfoRequest,
) (*mwanv1.GetSystemInfoResponse, error) {
	return &mwanv1.GetSystemInfoResponse{Hostname: "gw-primary", UptimeSeconds: 60}, nil
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}

func TestPresenterFormatsAndErrors(t *testing.T) {
	t.Parallel()

	t.Run(
		"protobuf result text, JSON, CSV, and TSV",
		func(t *testing.T) {
			t.Parallel()

			res := forwardingResult{
				resp: &mwanv1.GetForwardingStatusResponse{
					Ipv4: mwanv1.ForwardingState_FORWARDING_STATE_UP,
					Ipv6: mwanv1.ForwardingState_FORWARDING_STATE_DOWN,
				},
			}

			var textBuf bytes.Buffer
			if err := (Presenter{Format: FormatText, Out: &textBuf}).Present(res); err != nil {
				t.Fatalf("Present text error = %v", err)
			}

			if !strings.Contains(textBuf.String(), "IPv4: up") {
				t.Fatalf("unexpected text output: %q", textBuf.String())
			}

			var jsonBuf bytes.Buffer
			if err := (Presenter{Format: FormatJSON, Out: &jsonBuf}).Present(res); err != nil {
				t.Fatalf("Present JSON error = %v", err)
			}

			if !strings.Contains(jsonBuf.String(), "\n  \"ipv4\":") {
				t.Fatalf("expected indented protojson output, got:\n%s", jsonBuf.String())
			}

			var csvBuf bytes.Buffer
			if err := (Presenter{Format: FormatCSV, Out: &csvBuf}).Present(res); err != nil {
				t.Fatalf("Present CSV error = %v", err)
			}

			csvRows, err := csv.NewReader(&csvBuf).ReadAll()
			if err != nil {
				t.Fatalf("parse CSV output: %v", err)
			}

			if len(csvRows) != 3 || csvRows[0][0] != "family" || csvRows[1][1] != "up" {
				t.Fatalf("unexpected CSV rows: %#v", csvRows)
			}

			var tsvBuf bytes.Buffer
			if err := (Presenter{Format: FormatTSV, Out: &tsvBuf}).Present(res); err != nil {
				t.Fatalf("Present TSV error = %v", err)
			}

			tsvReader := csv.NewReader(&tsvBuf)
			tsvReader.Comma = '\t'

			tsvRows, err := tsvReader.ReadAll()
			if err != nil {
				t.Fatalf("parse TSV output: %v", err)
			}

			if len(tsvRows) != 3 || tsvRows[0][0] != "family" || tsvRows[2][1] != "down" {
				t.Fatalf("unexpected TSV rows: %#v", tsvRows)
			}
		},
	)

	t.Run(
		"non-tabular result rejects CSV and TSV",
		func(t *testing.T) {
			t.Parallel()

			res := routeActionResult{
				action:  "announce",
				message: &mwanv1.AnnounceRoutesResponse{Success: true},
				success: true,
			}

			for _, format := range []OutputFormat{FormatCSV, FormatTSV} {
				var buf bytes.Buffer
				err := (Presenter{Format: format, Out: &buf}).Present(res)
				if !errors.Is(err, ErrUnsupportedOutputFormat) {
					t.Fatalf(
						"format %s error = %v, want %v",
						format,
						err,
						ErrUnsupportedOutputFormat,
					)
				}
			}
		},
	)

	t.Run(
		"struct result JSON and CSV",
		func(t *testing.T) {
			t.Parallel()

			res := versionResult{
				meta: version.Metadata{
					Version:   "1.2.3",
					Commit:    "abc123",
					Dirty:     "false",
					BuildTime: "2026-01-01T00:00:00Z",
				},
			}

			var jsonBuf bytes.Buffer
			if err := (Presenter{Format: FormatJSON, Out: &jsonBuf}).Present(res); err != nil {
				t.Fatalf("Present version JSON error = %v", err)
			}

			if !strings.Contains(jsonBuf.String(), "\n  \"version\": \"1.2.3\"") {
				t.Fatalf("expected indented struct JSON, got:\n%s", jsonBuf.String())
			}

			var csvBuf bytes.Buffer
			if err := (Presenter{Format: FormatCSV, Out: &csvBuf}).Present(res); err != nil {
				t.Fatalf("Present version CSV error = %v", err)
			}

			rows, err := csv.NewReader(&csvBuf).ReadAll()
			if err != nil {
				t.Fatalf("parse version CSV: %v", err)
			}

			if len(rows) != 2 || rows[1][0] != "1.2.3" {
				t.Fatalf("unexpected version CSV rows: %#v", rows)
			}
		},
	)

	t.Run(
		"stream event text, compact JSON line, and rejected CSV/TSV",
		func(t *testing.T) {
			t.Parallel()

			ev := daemonEventResult{
				event: &mwanv1.DaemonEvent{
					TimestampEpoch: 1700000300,
					Event: &mwanv1.DaemonEvent_ConfigChanged{
						ConfigChanged: &mwanv1.ConfigChangedEvent{
							OldHash: "a",
							NewHash: "b",
						},
					},
				},
			}

			var textBuf bytes.Buffer
			if err := (Presenter{Format: FormatText, Out: &textBuf}).PresentEvent(ev); err != nil {
				t.Fatalf("PresentEvent text error = %v", err)
			}

			if !strings.Contains(
				textBuf.String(),
				"1700000300 config_changed old_hash=a new_hash=b",
			) {
				t.Fatalf("unexpected event text: %q", textBuf.String())
			}

			var jsonBuf bytes.Buffer
			if err := (Presenter{Format: FormatJSON, Out: &jsonBuf}).PresentEvent(ev); err != nil {
				t.Fatalf("PresentEvent JSON error = %v", err)
			}

			lines := strings.Split(strings.TrimSuffix(jsonBuf.String(), "\n"), "\n")
			if len(lines) != 1 {
				t.Fatalf("expected 1 compact JSON line, got %d:\n%s", len(lines), jsonBuf.String())
			}

			for _, format := range []OutputFormat{FormatCSV, FormatTSV} {
				var buf bytes.Buffer
				err := (Presenter{Format: format, Out: &buf}).PresentEvent(ev)
				if !errors.Is(err, ErrUnsupportedOutputFormat) {
					t.Fatalf(
						"event format %s error = %v, want %v",
						format,
						err,
						ErrUnsupportedOutputFormat,
					)
				}
			}
		},
	)

	t.Run(
		"writer error propagates",
		func(t *testing.T) {
			t.Parallel()

			writeErr := errors.New("broken pipe")
			res := versionResult{meta: version.Metadata{Version: "dev"}}

			err := (Presenter{Format: FormatJSON, Out: failingWriter{err: writeErr}}).Present(res)
			if !errors.Is(err, writeErr) {
				t.Fatalf("got error %v, want %v", err, writeErr)
			}
		},
	)
}

func TestEverySubcommandUsesPresenterChokepoint(t *testing.T) {
	t.Parallel()

	listener := bufconn.Listen(presenterTestBufconnSize)
	grpcServer := grpc.NewServer()
	mwanv1.RegisterMwanDaemonServer(grpcServer, &presenterTestServer{})

	go func() {
		_ = grpcServer.Serve(listener)
	}()

	t.Cleanup(func() {
		grpcServer.Stop()
		_ = listener.Close()
	})

	dialOpts := []grpc.DialOption{
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}

	commands := []struct {
		name      string
		args      []string
		streaming bool
		tabular   bool
	}{
		{name: "status", args: []string{"status"}, streaming: false, tabular: true},
		{name: "forwarding", args: []string{"forwarding"}, streaming: false, tabular: true},
		{name: "ovs-rules", args: []string{"ovs-rules"}, streaming: false, tabular: true},
		{name: "card-metrics", args: []string{"card-metrics"}, streaming: false, tabular: true},
		{name: "bgp status", args: []string{"bgp", "status"}, streaming: false, tabular: true},
		{name: "bgp announce", args: []string{"bgp", "announce"}, streaming: false, tabular: false},
		{name: "bgp withdraw", args: []string{"bgp", "withdraw"}, streaming: false, tabular: false},
		{name: "ping", args: []string{"ping", "1.1.1.1"}, streaming: false, tabular: true},
		{name: "watch", args: []string{"watch"}, streaming: true, tabular: false},
		{name: "config-state", args: []string{"config-state"}, streaming: false, tabular: true},
		{name: "system-info", args: []string{"system-info"}, streaming: false, tabular: true},
		{name: "version", args: []string{"version"}, streaming: false, tabular: true},
	}

	modes := []struct {
		name       string
		prefixArgs []string
		wantFormat OutputFormat
	}{
		{name: "default text", prefixArgs: nil, wantFormat: FormatText},
		{name: "output text", prefixArgs: []string{"--output", "text"}, wantFormat: FormatText},
		{name: "json shorthand", prefixArgs: []string{"--json"}, wantFormat: FormatJSON},
		{name: "output json", prefixArgs: []string{"--output", "json"}, wantFormat: FormatJSON},
		{
			name:       "json with output json",
			prefixArgs: []string{"--json", "--output", "json"},
			wantFormat: FormatJSON,
		},
		{name: "output csv", prefixArgs: []string{"--output", "csv"}, wantFormat: FormatCSV},
		{name: "output tsv", prefixArgs: []string{"--output", "tsv"}, wantFormat: FormatTSV},
	}

	for _, tc := range commands {
		for _, mode := range modes {
			t.Run(
				tc.name+"/"+mode.name,
				func(t *testing.T) {
					t.Parallel()

					var presentCalls int
					var eventCalls int
					var recordedFormat OutputFormat

					builder := func(opts Options) *cobra.Command {
						flags := &globalFlags{
							socket:         DefaultSocketPath,
							addr:           "",
							timeout:        DefaultTimeout,
							output:         string(FormatText),
							jsonOutput:     false,
							resolvedFormat: FormatText,
							presentOverride: func(w io.Writer, format OutputFormat, res Result) error {
								presentCalls++
								recordedFormat = format

								return (Presenter{Format: format, Out: w}).Present(res)
							},
							presentEventOverride: func(
								w io.Writer,
								format OutputFormat,
								ev StreamEvent,
							) error {
								eventCalls++
								recordedFormat = format

								return (Presenter{Format: format, Out: w}).PresentEvent(ev)
							},
						}

						return newRootCommandWithFlags(opts, flags)
					}

					args := append(append([]string(nil), mode.prefixArgs...), tc.args...)

					var stdout bytes.Buffer
					var stderr bytes.Buffer
					opts := Options{
						Stdout:      &stdout,
						Stderr:      &stderr,
						DialOptions: dialOpts,
					}

					err := executeWithBuilder(context.Background(), builder, args, opts)
					isDelimited := mode.wantFormat == FormatCSV || mode.wantFormat == FormatTSV
					if isDelimited && !tc.tabular {
						if !errors.Is(err, ErrUnsupportedOutputFormat) {
							t.Fatalf(
								"command %v err = %v, want %v",
								args,
								err,
								ErrUnsupportedOutputFormat,
							)
						}

						return
					}

					if err != nil {
						t.Fatalf("command %v failed: %v", args, err)
					}

					if tc.streaming {
						if eventCalls != 1 || presentCalls != 0 {
							t.Fatalf(
								"watch calls: event=%d present=%d, want event=1 present=0",
								eventCalls,
								presentCalls,
							)
						}
					} else if presentCalls != 1 || eventCalls != 0 {
						t.Fatalf(
							"command calls: present=%d event=%d, want present=1 event=0",
							presentCalls,
							eventCalls,
						)
					}

					if recordedFormat != mode.wantFormat {
						t.Fatalf("recorded format = %q, want %q", recordedFormat, mode.wantFormat)
					}

					switch mode.wantFormat {
					case FormatJSON:
						var decoded map[string]any
						if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
							t.Fatalf(
								"invalid JSON output for %v: %v\n%s",
								args,
								err,
								stdout.String(),
							)
						}
					case FormatCSV:
						rows, err := csv.NewReader(bytes.NewReader(stdout.Bytes())).ReadAll()
						if err != nil || len(rows) < 2 {
							t.Fatalf("invalid CSV output for %v: err=%v rows=%#v", args, err, rows)
						}
					case FormatTSV:
						reader := csv.NewReader(bytes.NewReader(stdout.Bytes()))
						reader.Comma = '\t'
						rows, err := reader.ReadAll()
						if err != nil || len(rows) < 2 {
							t.Fatalf("invalid TSV output for %v: err=%v rows=%#v", args, err, rows)
						}
					case FormatText:
						if strings.TrimSpace(stdout.String()) == "" {
							t.Fatalf("empty text output for %v", args)
						}
					}
				},
			)
		}
	}
}
