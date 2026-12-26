package cli

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestWriteResultsIncludesThroughputSummary(t *testing.T) {
	t.Parallel()

	results := []runner.Result{
		{
			TestID: "tcp-both-ways",
			MTU:    1500,
			Status: runner.StatusPass,
			Throughput: &runner.ThroughputReport{
				Protocol:          "tcp",
				DurationSeconds:   10.0,
				UploadMbps:        18500.25,
				DownloadMbps:      18400.50,
				TotalMbps:         36900.75,
				UploadPPS:         1540000,
				DownloadPPS:       1530000,
				TotalPPS:          3070000,
				UploadRetransmits: 2,
			},
		},
		{
			TestID: "udp-both-ways",
			MTU:    1600,
			Status: runner.StatusPass,
			Throughput: &runner.ThroughputReport{
				Protocol:        "udp",
				DurationSeconds: 10.0,
				UploadMbps:      9200.00,
				DownloadMbps:    9100.00,
				TotalMbps:       18300.00,
				UploadPPS:       780000,
				DownloadPPS:     770000,
				TotalPPS:        1550000,
				UDPLostPackets:  12,
				UDPPackets:      15500000,
			},
		},
	}

	var human bytes.Buffer
	if err := writeResults(&human, results, false, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("writeResults human: %v", err)
	}

	wantSubstrings := []string{
		"throughput: protocol=tcp duration=10.00s",
		"upload   (nic0 -> p1): 18500.25 Mbps  1540000 pps  retransmits=2",
		"download (nic1 -> p0): 18400.50 Mbps  1530000 pps",
		"total:                 36900.75 Mbps  3070000 pps",
		"throughput: protocol=udp duration=10.00s udp_lost=12/15500000",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(human.String(), want) {
			t.Fatalf("human output missing %q:\n%s", want, human.String())
		}
	}

	var rawJSON bytes.Buffer
	if err := writeResults(&rawJSON, results, true, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("writeResults json: %v", err)
	}

	var decoded []runner.Result
	if err := json.Unmarshal(rawJSON.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal JSON output: %v", err)
	}

	if len(decoded) != 2 || decoded[0].Throughput == nil || decoded[1].Throughput == nil {
		t.Fatalf("decoded JSON missing throughput reports: %+v", decoded)
	}

	if decoded[0].Throughput.TotalMbps != 36900.75 || decoded[1].Throughput.UDPLostPackets != 12 {
		t.Fatalf("decoded throughput mismatch: %+v", decoded)
	}
}
