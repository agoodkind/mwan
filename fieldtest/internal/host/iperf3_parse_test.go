package host_test

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestBuildIPerf3ClientArgs(t *testing.T) {
	t.Parallel()

	tcpSpec := runner.ThroughputSpec{
		Protocol:        "tcp",
		Bidirectional:   true,
		ParallelStreams: 16,
		Duration:        10 * time.Second,
		Bitrate:         "",
		TargetAddr:      "198.51.100.2",
		Port:            5201,
	}

	tcpArgs := host.BuildIPerf3ClientArgs(tcpSpec)
	wantTCP := []string{
		"-c",
		"198.51.100.2",
		"-p",
		"5201",
		"-t",
		"10",
		"-P",
		"16",
		"--bidir",
		"--json",
	}

	if !slices.Equal(tcpArgs, wantTCP) {
		t.Fatalf("TCP args = %v, want %v", tcpArgs, wantTCP)
	}

	udpSpec := runner.ThroughputSpec{
		Protocol:      "udp",
		Bidirectional: true,
		Duration:      10 * time.Second,
		Bitrate:       "0",
		TargetAddr:    "198.51.100.2",
		Port:          5201,
	}

	udpArgs := host.BuildIPerf3ClientArgs(udpSpec)
	wantUDP := []string{
		"-c",
		"198.51.100.2",
		"-p",
		"5201",
		"-t",
		"10",
		"--bidir",
		"-u",
		"-b",
		"0",
		"--json",
	}

	if !slices.Equal(udpArgs, wantUDP) {
		t.Fatalf("UDP args = %v, want %v", udpArgs, wantUDP)
	}

	revSpec := runner.ThroughputSpec{
		Protocol:        "tcp",
		Bidirectional:   false,
		Reverse:         true,
		ParallelStreams: 16,
		Duration:        60 * time.Second,
		TargetAddr:      "2001:db8:20::2",
		Port:            5201,
	}

	revArgs := host.BuildIPerf3ClientArgs(revSpec)
	wantRev := []string{
		"-c",
		"2001:db8:20::2",
		"-p",
		"5201",
		"-t",
		"60",
		"-P",
		"16",
		"-R",
		"--json",
	}

	if !slices.Equal(revArgs, wantRev) {
		t.Fatalf("reverse args = %v, want %v", revArgs, wantRev)
	}

	sizedUDPSpec := runner.ThroughputSpec{
		Protocol:      "udp",
		Bidirectional: true,
		Duration:      15 * time.Second,
		Bitrate:       "0",
		PayloadBytes:  576,
		TargetAddr:    "198.51.100.2",
		Port:          5211,
	}

	sizedUDPArgs := host.BuildIPerf3ClientArgs(sizedUDPSpec)
	wantSizedUDP := []string{
		"-c",
		"198.51.100.2",
		"-p",
		"5211",
		"-t",
		"15",
		"--bidir",
		"-u",
		"-b",
		"0",
		"-l",
		"576",
		"--json",
	}

	if !slices.Equal(sizedUDPArgs, wantSizedUDP) {
		t.Fatalf("sized UDP args = %v, want %v", sizedUDPArgs, wantSizedUDP)
	}

	boundSpec := runner.ThroughputSpec{
		Protocol:        "tcp",
		ParallelStreams: 16,
		Duration:        60 * time.Second,
		ClientBind:      "10.30.0.10",
		TargetAddr:      "198.51.100.2",
		Port:            5301,
	}

	boundArgs := host.BuildIPerf3ClientArgs(boundSpec)
	wantBound := []string{
		"-c",
		"198.51.100.2",
		"-p",
		"5301",
		"-t",
		"60",
		"-B",
		"10.30.0.10",
		"-P",
		"16",
		"--json",
	}

	if !slices.Equal(boundArgs, wantBound) {
		t.Fatalf("client-bound args = %v, want %v", boundArgs, wantBound)
	}
}

func TestBuildIPerf3ServerArgs(t *testing.T) {
	t.Parallel()

	spec := runner.ThroughputSpec{
		ServerBind: "198.51.100.2",
		Port:       5201,
	}

	got := host.BuildIPerf3ServerArgs(spec)
	want := []string{"-s", "-1", "--forceflush", "-B", "198.51.100.2", "-p", "5201"}

	if !slices.Equal(got, want) {
		t.Fatalf("server args = %v, want %v", got, want)
	}
}

func TestParseIPerf3JSONTCPBidir(t *testing.T) {
	t.Parallel()

	raw := []byte(
		`{
		"end": {
			"sum_sent": {
				"seconds": 10.0,
				"bytes": 23125000000,
				"bits_per_second": 18500000000.0,
				"retransmits": 4
			},
			"sum_received": {
				"seconds": 10.0,
				"bytes": 23125000000,
				"bits_per_second": 18500000000.0
			},
			"sum_sent_bidir_reverse": {
				"seconds": 10.0,
				"bytes": 23000000000,
				"bits_per_second": 18400000000.0
			},
			"sum_received_bidir_reverse": {
				"seconds": 10.0,
				"bytes": 23000000000,
				"bits_per_second": 18400000000.0
			}
		}
	}`,
	)

	spec := runner.ThroughputSpec{Protocol: "tcp", Bidirectional: true}
	uploadDelta := runner.LinkStats{TxPackets: 15500000, RxPackets: 15300000}
	downloadDelta := runner.LinkStats{TxPackets: 15350000, RxPackets: 15400000}

	got, err := host.ParseIPerf3JSON(raw, spec, uploadDelta, downloadDelta)
	if err != nil {
		t.Fatalf("ParseIPerf3JSON unexpected error: %v", err)
	}

	if got.Protocol != "tcp" {
		t.Fatalf("Protocol = %q, want tcp", got.Protocol)
	}

	assertFloatNear(t, "DurationSeconds", got.DurationSeconds, 10.0)
	assertFloatNear(t, "UploadMbps", got.UploadMbps, 18500.0)
	assertFloatNear(t, "DownloadMbps", got.DownloadMbps, 18400.0)
	assertFloatNear(t, "TotalMbps", got.TotalMbps, 36900.0)
	assertFloatNear(t, "UploadPPS", got.UploadPPS, 1540000.0)
	assertFloatNear(t, "DownloadPPS", got.DownloadPPS, 1530000.0)
	assertFloatNear(t, "TotalPPS", got.TotalPPS, 3070000.0)

	if got.UploadRetransmits != 4 {
		t.Fatalf("UploadRetransmits = %d, want 4", got.UploadRetransmits)
	}
}

func TestParseIPerf3JSONUDPBidir(t *testing.T) {
	t.Parallel()

	raw := []byte(
		`{
		"end": {
			"sum": {
				"seconds": 10.0,
				"bytes": 11500000000,
				"bits_per_second": 9200000000.0,
				"lost_packets": 7,
				"packets": 7800000
			},
			"sum_bidir_reverse": {
				"seconds": 10.0,
				"bytes": 11375000000,
				"bits_per_second": 9100000000.0,
				"lost_packets": 5,
				"packets": 7700000
			}
		}
	}`,
	)

	spec := runner.ThroughputSpec{Protocol: "udp", Bidirectional: true}
	uploadDelta := runner.LinkStats{TxPackets: 7800000, RxPackets: 7699995}
	downloadDelta := runner.LinkStats{TxPackets: 7700000, RxPackets: 7799993}

	got, err := host.ParseIPerf3JSON(raw, spec, uploadDelta, downloadDelta)
	if err != nil {
		t.Fatalf("ParseIPerf3JSON unexpected error: %v", err)
	}

	assertFloatNear(t, "UploadMbps", got.UploadMbps, 9200.0)
	assertFloatNear(t, "DownloadMbps", got.DownloadMbps, 9100.0)
	assertFloatNear(t, "TotalMbps", got.TotalMbps, 18300.0)

	if got.UDPLostPackets != 12 {
		t.Fatalf("UDPLostPackets = %d, want 12", got.UDPLostPackets)
	}

	if got.UDPPackets != 15500000 {
		t.Fatalf("UDPPackets = %d, want 15500000", got.UDPPackets)
	}
}

func TestParseIPerf3JSONErrorPayload(t *testing.T) {
	t.Parallel()

	raw := []byte(`{"error": "unable to connect to server: Connection refused"}`)

	_, err := host.ParseIPerf3JSON(
		raw,
		runner.ThroughputSpec{Protocol: "tcp"},
		runner.LinkStats{},
		runner.LinkStats{},
	)
	if err == nil || !strings.Contains(err.Error(), "Connection refused") {
		t.Fatalf("err = %v, want Connection refused error", err)
	}
}

func TestParseIPerf3JSONReverseDownload(t *testing.T) {
	t.Parallel()

	raw := []byte(
		`{
		"end": {
			"sum_sent": {
				"seconds": 60.0,
				"bytes": 135000000000,
				"bits_per_second": 18000000000.0,
				"retransmits": 3
			},
			"sum_received": {
				"seconds": 60.0,
				"bytes": 135000000000,
				"bits_per_second": 18000000000.0
			}
		}
	}`,
	)

	spec := runner.ThroughputSpec{Protocol: "tcp", Bidirectional: false, Reverse: true}
	uploadDelta := runner.LinkStats{TxPackets: 120000, RxPackets: 90000000}
	downloadDelta := runner.LinkStats{TxPackets: 90000000, RxPackets: 120000}

	got, err := host.ParseIPerf3JSON(raw, spec, uploadDelta, downloadDelta)
	if err != nil {
		t.Fatalf("ParseIPerf3JSON unexpected error: %v", err)
	}

	assertFloatNear(t, "DurationSeconds", got.DurationSeconds, 60.0)
	assertFloatNear(t, "UploadMbps", got.UploadMbps, 0.0)
	assertFloatNear(t, "DownloadMbps", got.DownloadMbps, 18000.0)
	assertFloatNear(t, "TotalMbps", got.TotalMbps, 18000.0)
	assertFloatNear(t, "DownloadPPS", got.DownloadPPS, 1500000.0)

	if got.UploadRetransmits != 0 {
		t.Fatalf("UploadRetransmits = %d, want 0 for reverse download", got.UploadRetransmits)
	}
}

func assertFloatNear(t *testing.T, name string, got float64, want float64) {
	t.Helper()

	if math.Abs(got-want) > 0.01 {
		t.Fatalf("%s = %.4f, want %.4f", name, got, want)
	}
}
