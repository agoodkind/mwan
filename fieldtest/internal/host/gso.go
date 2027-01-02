package host

// Platform-neutral validation, GSO batch sizing,
// and report calculation for single-flow Linux
// UDP GSO (UDP_SEGMENT) and UDP GRO (UDP_GRO)
// throughput tests.
//
// Example:
//
//	ValidateUDPGSOSpec for MTU 1500 with 1440-byte
//	segments computes a 63,360-byte GSO batch
//	(44 segments per send syscall).

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	udpGSOMaxBatchBytes     = 64000
	udpGSOMaxSegments       = 44
	udpGSOMinSegmentBytes   = 64
	udpGSODefaultV4Overhead = 28
	udpGSODefaultV6Overhead = 48
	udpGSOMaxPort           = 65535
	udpGSOBitsPerByte       = 8
	udpGSODefaultDuration   = 10 * time.Second
)

var (
	errUDPGSOProtocol = errors.New("UDP GSO throughput requires udp protocol")
	errUDPGSOSpec     = errors.New("invalid UDP GSO throughput spec")
)

// UDPGSOParams holds validated endpoints and GSO
// segment sizing for one UDP GSO/GRO phase.
type UDPGSOParams struct {
	ServerAddr       netip.Addr
	ClientAddr       netip.Addr
	TargetAddr       netip.Addr
	Port             int
	Duration         time.Duration
	SegmentBytes     int
	SegmentsPerBatch int
	BatchBytes       int
	ServerIsIPv6     bool
	ClientIsIPv6     bool
}

// UDPGSOCounters holds socket-level byte and
// datagram totals collected during one UDP
// GSO/GRO run.
type UDPGSOCounters struct {
	ClientTxBytes   uint64
	ClientTxPackets uint64
	ClientRxBytes   uint64
	ClientRxPackets uint64
	ServerTxBytes   uint64
	ServerTxPackets uint64
	ServerRxBytes   uint64
	ServerRxPackets uint64
}

// ValidateUDPGSOSpec validates spec and computes
// GSO segment and batch sizes for mtu.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunUDPGSOThroughput (udpgso_linux.go)
//
// What it does:
//  1. Verifies protocol is udp, namespaces and
//     ports are valid, and IP addresses match
//     address family.
//  2. Resolves segment size from PayloadBytes or
//     mtu minus IP/UDP header overhead and packs
//     at most 44 segments under 64,000 bytes.
//
// Example:
//
//	IPv6 spec with PayloadBytes=1440 produces
//	SegmentsPerBatch=44 and BatchBytes=63360.
func ValidateUDPGSOSpec(spec runner.ThroughputSpec, mtu int) (UDPGSOParams, error) {
	var empty UDPGSOParams
	if spec.Protocol != protocolUDP {
		slog.Error(
			"UDP GSO spec rejected non-UDP protocol",
			"protocol",
			spec.Protocol,
			"err",
			errUDPGSOProtocol,
		)

		return empty, fmt.Errorf("%w: got %q", errUDPGSOProtocol, spec.Protocol)
	}

	if spec.ServerNS == "" || spec.ClientNS == "" || spec.Port <= 0 || spec.Port > udpGSOMaxPort {
		return empty, fmt.Errorf(
			"%w: require server_ns, client_ns, and port 1..65535",
			errUDPGSOSpec,
		)
	}

	serverAddr, err := netip.ParseAddr(spec.ServerBind)
	if err != nil {
		return empty, fmt.Errorf("%w: server_bind %q: %w", errUDPGSOSpec, spec.ServerBind, err)
	}

	targetAddr, err := netip.ParseAddr(spec.TargetAddr)
	if err != nil {
		return empty, fmt.Errorf("%w: target_addr %q: %w", errUDPGSOSpec, spec.TargetAddr, err)
	}

	var clientAddr netip.Addr
	if spec.ClientBind != "" {
		clientAddr, err = netip.ParseAddr(spec.ClientBind)
		if err != nil {
			return empty, fmt.Errorf("%w: client_bind %q: %w", errUDPGSOSpec, spec.ClientBind, err)
		}

		if clientAddr.Is6() != targetAddr.Is6() {
			return empty, fmt.Errorf(
				"%w: client_bind %s and target_addr %s family mismatch",
				errUDPGSOSpec,
				clientAddr,
				targetAddr,
			)
		}
	}

	duration := spec.Duration
	if duration <= 0 {
		duration = udpGSODefaultDuration
	}

	segmentBytes := resolveUDPGSOsegmentBytes(spec.PayloadBytes, mtu, targetAddr.Is6())
	if segmentBytes < udpGSOMinSegmentBytes || segmentBytes > udpGSOMaxBatchBytes {
		return empty, fmt.Errorf("%w: segment size %d out of range", errUDPGSOSpec, segmentBytes)
	}

	segmentsPerBatch := max(min(udpGSOMaxBatchBytes/segmentBytes, udpGSOMaxSegments), 1)

	return UDPGSOParams{
		ServerAddr:       serverAddr.Unmap(),
		ClientAddr:       clientAddr.Unmap(),
		TargetAddr:       targetAddr.Unmap(),
		Port:             spec.Port,
		Duration:         duration,
		SegmentBytes:     segmentBytes,
		SegmentsPerBatch: segmentsPerBatch,
		BatchBytes:       segmentsPerBatch * segmentBytes,
		ServerIsIPv6:     serverAddr.Is6(),
		ClientIsIPv6:     targetAddr.Is6(),
	}, nil
}

func resolveUDPGSOsegmentBytes(payloadBytes int, mtu int, isIPv6 bool) int {
	if payloadBytes > 0 {
		return payloadBytes
	}

	overhead := udpGSODefaultV4Overhead
	if isIPv6 {
		overhead = udpGSODefaultV6Overhead
	}

	return mtu - overhead
}

// BuildUDPGSOReport converts socket counters and
// interface link deltas into a ThroughputReport.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	LinuxHost.RunUDPGSOThroughput (udpgso_linux.go)
//
// What it does:
//  1. Computes UploadMbps and DownloadMbps from
//     received payload bytes over durationSec.
//  2. Computes UploadPPS and DownloadPPS from
//     link-layer packet deltas.
//  3. Sums sent datagrams and computes packet
//     loss from sent minus received datagrams.
//
// Example:
//
//	Receiving 25 GB over 10 seconds produces
//	20,000 Mbps in ThroughputReport.
func BuildUDPGSOReport(
	spec runner.ThroughputSpec,
	durationSec float64,
	counters UDPGSOCounters,
	uploadDelta runner.LinkStats,
	downloadDelta runner.LinkStats,
) runner.ThroughputReport {
	var uploadMbps, downloadMbps float64
	if durationSec > 0 {
		if !spec.Reverse || spec.Bidirectional {
			uploadMbps = bytesToMbps(counters.ServerRxBytes, durationSec)
		}

		if spec.Reverse || spec.Bidirectional {
			downloadMbps = bytesToMbps(counters.ClientRxBytes, durationSec)
		}
	}

	uploadPPS, downloadPPS := computePPS(durationSec, uploadDelta, downloadDelta)
	if spec.Reverse && !spec.Bidirectional {
		uploadPPS = 0
	} else if !spec.Bidirectional {
		downloadPPS = 0
	}

	sentPkts := counters.ClientTxPackets + counters.ServerTxPackets
	recvPkts := counters.ServerRxPackets + counters.ClientRxPackets
	lostPkts := udpGSOSatSub(sentPkts, recvPkts)

	return runner.ThroughputReport{
		Protocol:          protocolUDP,
		DurationSeconds:   durationSec,
		UploadMbps:        uploadMbps,
		DownloadMbps:      downloadMbps,
		TotalMbps:         uploadMbps + downloadMbps,
		UploadPPS:         uploadPPS,
		DownloadPPS:       downloadPPS,
		TotalPPS:          uploadPPS + downloadPPS,
		UploadRetransmits: 0,
		UDPLostPackets:    lostPkts,
		UDPPackets:        sentPkts,
		Phases:            nil,
	}
}

func bytesToMbps(bytes uint64, durationSec float64) float64 {
	if durationSec <= 0 {
		return 0
	}

	return float64(bytes) * udpGSOBitsPerByte / (durationSec * bitsPerMegabit)
}

func udpGSOSatSub(after uint64, before uint64) uint64 {
	if after < before {
		return 0
	}

	return after - before
}
