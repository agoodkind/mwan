package host

// Platform-neutral iperf3 argument construction and JSON report parsing so
// throughput calculation and PPS math are unit-testable on macOS and Linux.
//
// Example:
//
//	ParseIPerf3JSON decodes a bidirectional TCP iperf3 --json payload together
//	with nic0 and nic1 LinkStats deltas into a runner.ThroughputReport.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	defaultThroughputDurationSec = 10
	bitsPerMegabit               = 1e6
	protocolUDP                  = "udp"
)

var (
	errIPerf3JSONError = errors.New("iperf3 reported an error")
	errIPerf3NoSummary = errors.New("iperf3 JSON output missing end summary")
)

type iperf3Output struct {
	Error string    `json:"error"`
	End   iperf3End `json:"end"`
}

type iperf3End struct {
	Sum                     *iperf3Sum `json:"sum"`
	SumSent                 *iperf3Sum `json:"sum_sent"`
	SumReceived             *iperf3Sum `json:"sum_received"`
	SumBidirReverse         *iperf3Sum `json:"sum_bidir_reverse"`
	SumSentBidirReverse     *iperf3Sum `json:"sum_sent_bidir_reverse"`
	SumReceivedBidirReverse *iperf3Sum `json:"sum_received_bidir_reverse"`
}

type iperf3Sum struct {
	Seconds       float64 `json:"seconds"`
	Bytes         uint64  `json:"bytes"`
	BitsPerSecond float64 `json:"bits_per_second"`
	Retransmits   uint64  `json:"retransmits"`
	LostPackets   uint64  `json:"lost_packets"`
	Packets       uint64  `json:"packets"`
}

// BuildIPerf3ServerArgs builds the command-line
// arguments for iperf3 single-run server
// execution from spec.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	startIPerf3Server (throughput_linux.go)
//
// What it does:
//  1. Builds -s -1 --forceflush -B <bind> -p <port>.
//
// Example:
//
//	ServerBind "198.51.100.2" and Port 5201
//	produce -s -1 --forceflush -B 198.51.100.2
//	-p 5201.
func BuildIPerf3ServerArgs(spec runner.ThroughputSpec) []string {
	return []string{
		"-s",
		"-1",
		"--forceflush",
		"-B",
		spec.ServerBind,
		"-p",
		strconv.Itoa(spec.Port),
	}
}

// BuildIPerf3ClientArgs builds the command-line
// arguments for iperf3 client execution from
// spec.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	RunThroughput (throughput_linux.go)
//
// What it does:
//  1. Adds target address, port, duration, and
//     optional parallel streams, bidirectional,
//     UDP, and bitrate flags.
//  2. Appends --json for structured parsing.
//
// Example:
//
//	An uncapped bidirectional 16-stream TCP spec
//	produces -c <addr> -p <port> -t 10 -P 16
//	--bidir --json with no -b flag.
func BuildIPerf3ClientArgs(spec runner.ThroughputSpec) []string {
	durationSec := int(spec.Duration.Seconds())
	if durationSec <= 0 {
		durationSec = defaultThroughputDurationSec
	}

	args := []string{
		"-c",
		spec.TargetAddr,
		"-p",
		strconv.Itoa(spec.Port),
		"-t",
		strconv.Itoa(durationSec),
	}

	if spec.ClientBind != "" {
		args = append(args, "-B", spec.ClientBind)
	}

	if spec.ParallelStreams > 0 {
		args = append(args, "-P", strconv.Itoa(spec.ParallelStreams))
	}

	if spec.Bidirectional {
		args = append(args, "--bidir")
	} else if spec.Reverse {
		args = append(args, "-R")
	}

	if spec.Protocol == protocolUDP {
		args = append(args, "-u")
	}

	if spec.Bitrate != "" {
		args = append(args, "-b", spec.Bitrate)
	}

	if spec.PayloadBytes > 0 {
		args = append(args, "-l", strconv.Itoa(spec.PayloadBytes))
	}

	args = append(args, "--json")

	return args
}

// ParseIPerf3JSON decodes iperf3 --json output
// and computes Upload, Download, and Total Mbps
// and packets per second from link deltas.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	RunThroughput (throughput_linux.go)
//
// What it does:
//  1. Unmarshals raw JSON and rejects payloads
//     containing an iperf3 error string.
//  2. Extracts forward (upload) and reverse
//     (download) rates, retransmits, and UDP
//     packet loss from the end section.
//  3. Computes Upload, Download, and Total PPS
//     from downloadDelta and uploadDelta over
//     the measured duration.
//
// Example:
//
//	A 10-second bidirectional TCP run delivering
//	18.5 Gbps upload and 18.4 Gbps download
//	returns TotalMbps=36900.0.
func ParseIPerf3JSON(
	raw []byte,
	spec runner.ThroughputSpec,
	uploadDelta runner.LinkStats,
	downloadDelta runner.LinkStats,
) (runner.ThroughputReport, error) {
	empty := runner.ThroughputReport{
		Protocol:          spec.Protocol,
		DurationSeconds:   0,
		UploadMbps:        0,
		DownloadMbps:      0,
		TotalMbps:         0,
		UploadPPS:         0,
		DownloadPPS:       0,
		TotalPPS:          0,
		UploadRetransmits: 0,
		UDPLostPackets:    0,
		UDPPackets:        0,
		Phases:            nil,
	}

	var parsed iperf3Output
	if err := json.Unmarshal(raw, &parsed); err != nil {
		slog.Error("decode iperf3 JSON failed", "err", err)

		return empty, fmt.Errorf("decode iperf3 JSON: %w", err)
	}

	if parsed.Error != "" {
		slog.Error("iperf3 returned error", "iperf3_error", parsed.Error, "err", errIPerf3JSONError)

		return empty, fmt.Errorf("%w: %s", errIPerf3JSONError, parsed.Error)
	}

	var uploadSum *iperf3Sum

	var downloadSum *iperf3Sum

	if spec.Reverse && !spec.Bidirectional {
		downloadSum = pickSummary(parsed.End.SumReceived, parsed.End.Sum, parsed.End.SumSent)
	} else {
		uploadSum = pickSummary(parsed.End.SumReceived, parsed.End.Sum, parsed.End.SumSent)
		downloadSum = pickSummary(
			parsed.End.SumReceivedBidirReverse,
			parsed.End.SumBidirReverse,
			parsed.End.SumSentBidirReverse,
		)
	}

	if uploadSum == nil && downloadSum == nil {
		slog.Error("iperf3 JSON missing summary", "err", errIPerf3NoSummary)

		return empty, errIPerf3NoSummary
	}

	duration := maxDuration(uploadSum, downloadSum)
	uploadMbps := summaryMbps(uploadSum)
	downloadMbps := summaryMbps(downloadSum)

	var retransmits uint64
	if !spec.Reverse && parsed.End.SumSent != nil {
		retransmits = parsed.End.SumSent.Retransmits
	}

	udpLost, udpTotal := sumUDPPackets(parsed.End)
	uploadPPS, downloadPPS := computePPS(duration, uploadDelta, downloadDelta)

	return runner.ThroughputReport{
		Protocol:          spec.Protocol,
		DurationSeconds:   duration,
		UploadMbps:        uploadMbps,
		DownloadMbps:      downloadMbps,
		TotalMbps:         uploadMbps + downloadMbps,
		UploadPPS:         uploadPPS,
		DownloadPPS:       downloadPPS,
		TotalPPS:          uploadPPS + downloadPPS,
		UploadRetransmits: retransmits,
		UDPLostPackets:    udpLost,
		UDPPackets:        udpTotal,
		Phases:            nil,
	}, nil
}

func pickSummary(primary *iperf3Sum, secondary *iperf3Sum, fallback *iperf3Sum) *iperf3Sum {
	if primary != nil && (primary.BitsPerSecond > 0 || primary.Seconds > 0) {
		return primary
	}

	if secondary != nil && (secondary.BitsPerSecond > 0 || secondary.Seconds > 0) {
		return secondary
	}

	return fallback
}

func summaryMbps(sum *iperf3Sum) float64 {
	if sum == nil {
		return 0
	}

	return sum.BitsPerSecond / bitsPerMegabit
}

func maxDuration(first *iperf3Sum, second *iperf3Sum) float64 {
	var duration float64
	if first != nil && first.Seconds > duration {
		duration = first.Seconds
	}

	if second != nil && second.Seconds > duration {
		duration = second.Seconds
	}

	return duration
}

func sumUDPPackets(end iperf3End) (uint64, uint64) {
	fwd := pickUDPSummary(end.SumReceived, end.Sum, end.SumSent)
	rev := pickUDPSummary(end.SumReceivedBidirReverse, end.SumBidirReverse, end.SumSentBidirReverse)

	var lost uint64

	var total uint64

	if fwd != nil {
		lost += fwd.LostPackets
		total += fwd.Packets
	}

	if rev != nil {
		lost += rev.LostPackets
		total += rev.Packets
	}

	return lost, total
}

func pickUDPSummary(primary *iperf3Sum, secondary *iperf3Sum, fallback *iperf3Sum) *iperf3Sum {
	if primary != nil && primary.Packets > 0 {
		return primary
	}

	if secondary != nil && secondary.Packets > 0 {
		return secondary
	}

	return fallback
}

func computePPS(
	duration float64,
	uploadDelta runner.LinkStats,
	downloadDelta runner.LinkStats,
) (float64, float64) {
	if duration <= 0 {
		return 0, 0
	}

	uploadPkts := downloadDelta.RxPackets
	if uploadPkts == 0 {
		uploadPkts = uploadDelta.TxPackets
	}

	downloadPkts := uploadDelta.RxPackets
	if downloadPkts == 0 {
		downloadPkts = downloadDelta.TxPackets
	}

	return float64(uploadPkts) / duration, float64(downloadPkts) / duration
}
