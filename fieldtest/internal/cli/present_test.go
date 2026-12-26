package cli

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
	"goodkind.io/mwan/fieldtest/internal/tests"
	"goodkind.io/mwan/fieldtest/internal/version"
)

func executeCommandForTest(
	t *testing.T,
	args []string,
	executor testExecutor,
) (string, error) {
	t.Helper()

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := newRootCommandWithExecutor(slog.New(slog.DiscardHandler), executor)
	root.SetIn(strings.NewReader(""))
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)

	err := root.Execute()

	return stdout.String(), err
}

func parseDelimited(t *testing.T, raw string, comma rune) [][]string {
	t.Helper()

	reader := csv.NewReader(strings.NewReader(raw))
	reader.Comma = comma
	rows, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("parse delimited (comma=%q): %v\n%s", comma, err, raw)
	}

	return rows
}

func TestVersionCommandFormats(t *testing.T) {
	t.Parallel()

	meta := version.Current()
	wantText := "mwan-fieldtest " + meta.Version + " (" + meta.Commit + ")\n"

	for _, args := range [][]string{
		{"version"},
		{"version", "--output", "text"},
		{"--output", "text", "version"},
	} {
		textOut, err := executeCommandForTest(t, args, nil)
		if err != nil {
			t.Fatalf("version %v failed: %v", args, err)
		}

		if textOut != wantText {
			t.Fatalf("version %v = %q, want %q", args, textOut, wantText)
		}
	}

	jsonArgCases := [][]string{
		{"version", "--json"},
		{"--json", "version"},
		{"version", "--output", "json"},
		{"--output", "json", "version"},
		{"version", "--json", "--output", "json"},
	}
	for _, args := range jsonArgCases {
		jsonOut, err := executeCommandForTest(t, args, nil)
		if err != nil {
			t.Fatalf("version %v failed: %v", args, err)
		}

		var decoded VersionInfo
		if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
			t.Fatalf("unmarshal version JSON (%v): %v\n%s", args, err, jsonOut)
		}

		if decoded.Binary != binaryName ||
			decoded.Version != meta.Version ||
			decoded.Commit != meta.Commit {
			t.Fatalf(
				"decoded version (%v) = %+v, want binary=%q version=%q commit=%q",
				args,
				decoded,
				binaryName,
				meta.Version,
				meta.Commit,
			)
		}
	}

	wantRows := [][]string{
		{"binary", "version", "commit"},
		{binaryName, meta.Version, meta.Commit},
	}

	csvOut, err := executeCommandForTest(t, []string{"version", "--output", "csv"}, nil)
	if err != nil {
		t.Fatalf("version csv failed: %v", err)
	}

	if got := parseDelimited(t, csvOut, ','); !reflect.DeepEqual(got, wantRows) {
		t.Fatalf("version csv rows = %v, want %v", got, wantRows)
	}

	tsvOut, err := executeCommandForTest(t, []string{"--output", "tsv", "version"}, nil)
	if err != nil {
		t.Fatalf("version tsv failed: %v", err)
	}

	if got := parseDelimited(t, tsvOut, '\t'); !reflect.DeepEqual(got, wantRows) {
		t.Fatalf("version tsv rows = %v, want %v", got, wantRows)
	}
}

func TestListCommandFormats(t *testing.T) {
	t.Parallel()

	registered := tests.All()

	textOut, err := executeCommandForTest(t, []string{"list"}, nil)
	if err != nil {
		t.Fatalf("list text failed: %v", err)
	}

	lines := strings.Split(strings.TrimSuffix(textOut, "\n"), "\n")
	if len(lines) != len(registered) {
		t.Fatalf("list text lines = %d, want %d:\n%s", len(lines), len(registered), textOut)
	}

	for idx, tc := range registered {
		wantLine := tc.ID + "\t" + tc.Summary
		if lines[idx] != wantLine {
			t.Fatalf("list line %d = %q, want %q", idx, lines[idx], wantLine)
		}
	}

	for _, args := range [][]string{
		{"list", "--json"},
		{"--json", "list"},
		{"list", "--output", "json"},
	} {
		jsonOut, err := executeCommandForTest(t, args, nil)
		if err != nil {
			t.Fatalf("list %v failed: %v", args, err)
		}

		var decoded TestList
		if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
			t.Fatalf("unmarshal list JSON (%v): %v\n%s", args, err, jsonOut)
		}

		if len(decoded.Tests) != len(registered) {
			t.Fatalf(
				"decoded tests count (%v) = %d, want %d",
				args,
				len(decoded.Tests),
				len(registered),
			)
		}

		for idx, tc := range registered {
			got := decoded.Tests[idx]
			if got.ID != tc.ID || got.Summary != tc.Summary || got.SkipGateway != tc.SkipGateway {
				t.Fatalf(
					"decoded test[%d] = %+v, want id=%q summary=%q skip_gateway=%t",
					idx,
					got,
					tc.ID,
					tc.Summary,
					tc.SkipGateway,
				)
			}

			if len(got.MTUs) != len(tc.MTUs) {
				t.Fatalf("decoded test[%d].MTUs = %v, want %v", idx, got.MTUs, tc.MTUs)
			}
		}
	}

	wantHeader := []string{"id", "summary", "mtus", "skip_gateway"}

	for _, tc := range []struct {
		format string
		comma  rune
	}{
		{format: "csv", comma: ','},
		{format: "tsv", comma: '\t'},
	} {
		out, err := executeCommandForTest(t, []string{"list", "--output", tc.format}, nil)
		if err != nil {
			t.Fatalf("list %s failed: %v", tc.format, err)
		}

		rows := parseDelimited(t, out, tc.comma)
		if len(rows) != len(registered)+1 {
			t.Fatalf("list %s row count = %d, want %d", tc.format, len(rows), len(registered)+1)
		}

		if !reflect.DeepEqual(rows[0], wantHeader) {
			t.Fatalf("list %s header = %v, want %v", tc.format, rows[0], wantHeader)
		}

		if rows[1][0] != registered[0].ID || rows[1][1] != registered[0].Summary {
			t.Fatalf(
				"list %s first data row = %v, want id=%q summary=%q",
				tc.format,
				rows[1],
				registered[0].ID,
				registered[0].Summary,
			)
		}
	}
}

func TestRunCommandFormats(t *testing.T) {
	t.Parallel()

	stubResults := []runner.Result{
		{
			TestID:         "bf2-clean-restart",
			MTU:            1500,
			Status:         runner.StatusPass,
			MetricsSamples: 3,
			RouteRemoved:   false,
			CardMetrics: &runner.CardMetricsReport{
				OffloadVerified:         true,
				OffloadedPacketsDelta:   9800,
				SoftwarePacketsDelta:    200,
				OffloadedPacketsPercent: 98.0,
				SoftwarePacketsPercent:  2.0,
				After: runner.CardMetricsSample{
					ChipSharePercent:  97,
					ChipShareMeasured: true,
				},
			},
			Throughput: &runner.ThroughputReport{
				Protocol:        "tcp",
				DurationSeconds: 10.0,
				UploadMbps:      18500.25,
				DownloadMbps:    18400.50,
				TotalMbps:       36900.75,
				UploadPPS:       1540000,
				DownloadPPS:     1530000,
				TotalPPS:        3070000,
			},
			HostResources: &runner.HostResourceReport{
				CPUPercent:  42.5,
				MemUsedMiB:  6144,
				MemTotalMiB: 32768,
			},
			CardResources: &runner.CardResourceReport{
				CPUAveragePercent:       18.4,
				CPUMaxCorePercent:       35.0,
				RealWorkCPUPercent:      7.2,
				BusyLoopCPUPercent:      11.2,
				NonPMDCPUAveragePercent: 5.0,
				PMDProcessingPercent:    12.0,
				PMDBusyLoopPercent:      88.0,
				CTCleanCPUPercent:       4.2,
				TemperatureCelsius:      54.5,
				TemperatureMeasured:     true,
				MemUsedMiB:              4096,
				MemTotalMiB:             16384,
				HugePagesUsed:           1536,
				HugePagesTotal:          2048,
				HugePageSizeKiB:         2048,
				OVSRestarts:             0,
				OVSUptimeSeconds:        3600,
			},
		},
	}

	stubExecutor := func(
		_ context.Context,
		_ runner.Test,
		_ runFlags,
		_ *slog.Logger,
	) ([]runner.Result, error) {
		return stubResults, nil
	}

	baseArgs := []string{
		"run",
		"bf2-clean-restart",
		"--gateway-host",
		"192.0.2.1",
		"--ssh-user",
		"ubuntu",
	}

	textOut, err := executeCommandForTest(t, baseArgs, stubExecutor)
	if err != nil {
		t.Fatalf("run text failed: %v", err)
	}

	if !strings.Contains(
		textOut,
		"bf2-clean-restart mtu=1500 status=pass metrics_samples=3 route_removed=false\n",
	) {
		t.Fatalf("run text missing summary line:\n%s", textOut)
	}

	jsonCases := [][]string{
		append([]string{"--json"}, baseArgs...),
		append(append([]string{}, baseArgs...), "--json"),
		append(append([]string{}, baseArgs...), "--output", "json"),
	}

	for _, args := range jsonCases {
		jsonOut, err := executeCommandForTest(t, args, stubExecutor)
		if err != nil {
			t.Fatalf("run %v failed: %v", args, err)
		}

		var decoded []runner.Result
		if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
			t.Fatalf("unmarshal run JSON (%v): %v\n%s", args, err, jsonOut)
		}

		if len(decoded) != 1 || decoded[0].TestID != "bf2-clean-restart" ||
			decoded[0].Status != runner.StatusPass {
			t.Fatalf("decoded run results (%v) = %+v", args, decoded)
		}
	}

	wantRows := [][]string{
		{
			"test_id",
			"mtu",
			"status",
			"metrics_samples",
			"route_removed",
			"offload_verified",
			"chip_share_percent",
			"offloaded_pkts_delta",
			"sw_cpu_pkts_delta",
			"upload_mbps",
			"download_mbps",
			"total_mbps",
			"upload_pps",
			"download_pps",
			"total_pps",
			"host_cpu_percent",
			"host_mem_used_mib",
			"card_cpu_avg_percent",
			"card_cpu_max_percent",
			"card_real_cpu_percent",
			"card_busy_loop_cpu_percent",
			"card_mem_used_mib",
			"card_temp_c",
			"reason",
		},
		{
			"bf2-clean-restart",
			"1500",
			"pass",
			"3",
			"false",
			"true",
			"97",
			"9800",
			"200",
			"18500.25",
			"18400.50",
			"36900.75",
			"1540000",
			"1530000",
			"3070000",
			"42.5",
			"6144",
			"18.4",
			"35.0",
			"7.2",
			"11.2",
			"4096",
			"54.5",
			"",
		},
	}

	for _, tc := range []struct {
		format string
		comma  rune
	}{
		{format: "csv", comma: ','},
		{format: "tsv", comma: '\t'},
	} {
		args := append(append([]string{}, baseArgs...), "--output", tc.format)
		out, err := executeCommandForTest(t, args, stubExecutor)
		if err != nil {
			t.Fatalf("run %s failed: %v", tc.format, err)
		}

		if got := parseDelimited(t, out, tc.comma); !reflect.DeepEqual(got, wantRows) {
			t.Fatalf("run %s rows = %v, want %v", tc.format, got, wantRows)
		}
	}
}

func TestOutputFlagErrors(t *testing.T) {
	t.Parallel()

	conflictCases := [][]string{
		{"--json", "--output", "csv", "version"},
		{"version", "--json", "--output", "csv"},
		{"list", "--json", "--output", "text"},
		{"--output", "tsv", "--json", "list"},
	}
	for _, args := range conflictCases {
		_, err := executeCommandForTest(t, args, nil)
		if !errors.Is(err, errConflictingOutputFlags) {
			t.Fatalf("args %v err = %v, want %v", args, err, errConflictingOutputFlags)
		}
	}

	invalidCases := [][]string{
		{"version", "--output", "yaml"},
		{"--output", "xml", "list"},
		{"list", "--output", ""},
	}
	for _, args := range invalidCases {
		_, err := executeCommandForTest(t, args, nil)
		if !errors.Is(err, errInvalidOutputFormat) {
			t.Fatalf("args %v err = %v, want %v", args, err, errInvalidOutputFormat)
		}
	}
}

func TestRunCommandFailedResultStillPresentsOutput(t *testing.T) {
	t.Parallel()

	stubExecutor := func(
		_ context.Context,
		_ runner.Test,
		_ runFlags,
		_ *slog.Logger,
	) ([]runner.Result, error) {
		return []runner.Result{
			{
				TestID: "bf2-clean-restart",
				MTU:    1500,
				Status: runner.StatusFail,
				Reason: "packet loss detected",
			},
		}, nil
	}

	args := []string{
		"--json",
		"run",
		"bf2-clean-restart",
		"--gateway-host",
		"192.0.2.1",
		"--ssh-user",
		"ubuntu",
	}

	jsonOut, err := executeCommandForTest(t, args, stubExecutor)
	if !errors.Is(err, errTestFailed) {
		t.Fatalf("run err = %v, want %v", err, errTestFailed)
	}

	var decoded []runner.Result
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("unmarshal failed run JSON: %v\n%s", err, jsonOut)
	}

	if len(decoded) != 1 || decoded[0].Status != runner.StatusFail ||
		decoded[0].Reason != "packet loss detected" {
		t.Fatalf("decoded failed run results = %+v", decoded)
	}
}

type failingWriter struct{}

var errWriteBoom = errors.New("write boom")

func (failingWriter) Write(_ []byte) (int, error) {
	return 0, errWriteBoom
}

type textOnlyPresentable struct{}

func (textOnlyPresentable) WriteText(_ io.Writer, _ *slog.Logger) error {
	return nil
}

func TestPresenterEdgeCases(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.DiscardHandler)
	jsonPresenter := newPresenter(FormatJSON, logger)

	var buf bytes.Buffer
	if err := jsonPresenter.Present(&buf, RunResults{Results: nil}); err != nil {
		t.Fatalf("present nil RunResults: %v", err)
	}

	if strings.TrimSpace(buf.String()) != "[]" {
		t.Fatalf("nil RunResults JSON = %q, want %q", strings.TrimSpace(buf.String()), "[]")
	}

	info := VersionInfo{Binary: binaryName, Version: "1", Commit: "abc"}
	if err := jsonPresenter.Present(failingWriter{}, info); !errors.Is(err, errWriteBoom) {
		t.Fatalf("JSON write error = %v, want %v", err, errWriteBoom)
	}

	textPresenter := newPresenter(FormatText, logger)
	if err := textPresenter.Present(failingWriter{}, info); !errors.Is(err, errWriteBoom) {
		t.Fatalf("text write error = %v, want %v", err, errWriteBoom)
	}

	csvPresenter := newPresenter(FormatCSV, logger)
	if err := csvPresenter.Present(
		&buf,
		textOnlyPresentable{},
	); !errors.Is(err, errTabularUnsupported) {
		t.Fatalf("non-tabular CSV error = %v, want %v", err, errTabularUnsupported)
	}

	if err := csvPresenter.Present(failingWriter{}, info); !errors.Is(err, errWriteBoom) {
		t.Fatalf("CSV write error = %v, want %v", err, errWriteBoom)
	}
}
