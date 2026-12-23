// Package traffic checks iperf3 version requirements, evaluates sequenced
// probe packets for duplicates, wrong addresses, wrong payloads, and gap
// windows, and builds per-second series that preserve zero-rate seconds.
//
// Example:
//
//	When probe packet sequence 4 arrives twice or carries the wrong source
//	address, EvaluateProbe increments Duplicates or WrongSource instead of
//	counting it as a valid reply.
package traffic

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
)

// PinnedIperf3Version is the minimum iperf3 release with Linux UDP GSO/GRO
// support (--gsro).
const PinnedIperf3Version = "3.21"

var errIperf3VersionMismatch = errors.New("iperf3 version does not match pinned release")

// ProbePacket represents one sequenced probe packet sent or received.
type ProbePacket struct {
	Sequence uint64
	Source   string
	Payload  string
	TimeNS   int64
}

// Gap records one contiguous range of missing sequence numbers.
type Gap struct {
	FirstMissing uint64
	LastMissing  uint64
	StartTimeNS  int64
	EndTimeNS    int64
}

// ProbeReport summarizes sequenced probe outcomes and error counts by code.
type ProbeReport struct {
	Sent         int
	ValidReplies int
	Duplicates   int
	WrongSource  int
	WrongPayload int
	Gaps         []Gap
	ErrorsByCode map[string]int
}

// SecondSample records packet delivery for one elapsed second including zero.
type SecondSample struct {
	Second  int
	Packets int64
}

// RFC2544Summary records RFC 2544 throughput, loss ratio, and recovery time.
type RFC2544Summary struct {
	ThroughputBPS float64
	FrameLossRate float64
	RecoveryMS    float64
}

// CheckIperf3Version verifies that iperf3 --version output matches the
// pinned release required for Linux UDP segmentation offload.
//
// It returns an error when output does not contain the pinned version string.
//
// Example:
//
//	"iperf 3.16 (cJSON 1.7.15)" returns "iperf3 version does not match
//	pinned release: want 3.21".
func CheckIperf3Version(versionOutput string) error {
	if strings.Contains(versionOutput, "iperf "+PinnedIperf3Version) {
		return nil
	}

	slog.Warn(
		"iperf3 version mismatch",
		"want",
		PinnedIperf3Version,
		"got",
		strings.TrimSpace(versionOutput),
	)

	return fmt.Errorf("%w: want %s", errIperf3VersionMismatch, PinnedIperf3Version)
}

// EvaluateProbe compares sent probes against received replies and classifies
// duplicates, wrong source addresses, wrong payloads, and missing sequence
// ranges.
//
// It only increments ValidReplies when the sequence number matches an open
// sent probe, the source address matches expectedSource, and the payload
// matches byte-for-byte.
//
// Example:
//
//	If sequence 2 arrives from 198.51.100.9 instead of 198.51.100.1,
//	WrongSource becomes 1 and ValidReplies stays 0 for sequence 2.
func EvaluateProbe(sent []ProbePacket, recv []ProbePacket, expectedSource string) ProbeReport {
	sentBySeq := make(map[uint64]ProbePacket, len(sent))
	for _, pkt := range sent {
		sentBySeq[pkt.Sequence] = pkt
	}

	seenValid := make(map[uint64]struct{}, len(sent))
	report := ProbeReport{
		Sent:         len(sent),
		ValidReplies: 0,
		Duplicates:   0,
		WrongSource:  0,
		WrongPayload: 0,
		Gaps:         make([]Gap, 0),
		ErrorsByCode: make(map[string]int),
	}

	for _, pkt := range recv {
		orig, exists := sentBySeq[pkt.Sequence]
		if !exists {
			report.ErrorsByCode["unexpected_sequence"]++

			continue
		}

		if pkt.Source != expectedSource {
			report.WrongSource++

			continue
		}

		if pkt.Payload != orig.Payload {
			report.WrongPayload++

			continue
		}

		if _, dup := seenValid[pkt.Sequence]; dup {
			report.Duplicates++

			continue
		}

		seenValid[pkt.Sequence] = struct{}{}
		report.ValidReplies++
	}

	report.Gaps = findGaps(sent, seenValid)

	return report
}

func findGaps(sent []ProbePacket, seen map[uint64]struct{}) []Gap {
	bySeq := make(map[uint64]ProbePacket, len(sent))
	for _, pkt := range sent {
		bySeq[pkt.Sequence] = pkt
	}

	seqs := slices.Sorted(maps.Keys(bySeq))

	gaps := make([]Gap, 0)
	inGap := false
	var current Gap

	for _, seq := range seqs {
		_, ok := seen[seq]
		if !ok {
			if !inGap {
				current = Gap{
					FirstMissing: seq,
					LastMissing:  seq,
					StartTimeNS:  bySeq[seq].TimeNS,
					EndTimeNS:    bySeq[seq].TimeNS,
				}
				inGap = true
			} else {
				current.LastMissing = seq
				current.EndTimeNS = bySeq[seq].TimeNS
			}

			continue
		}

		if inGap {
			gaps = append(gaps, current)
			inGap = false
		}
	}

	if inGap {
		gaps = append(gaps, current)
	}

	return gaps
}

// BuildPerSecondSeries fills every second from 0 through totalSeconds-1,
// preserving zero-rate seconds so outages are never hidden.
//
// It returns an empty slice when totalSeconds is not positive.
//
// Example:
//
//	Passing samples {0:10, 2:10} with totalSeconds=3 yields
//	[{0,10}, {1,0}, {2,10}].
func BuildPerSecondSeries(samples map[int]int64, totalSeconds int) []SecondSample {
	if totalSeconds <= 0 {
		return nil
	}

	series := make([]SecondSample, totalSeconds)
	for sec := range totalSeconds {
		series[sec] = SecondSample{
			Second:  sec,
			Packets: samples[sec],
		}
	}

	return series
}

// ComputeRFC2544 calculates throughput in bits per second and frame loss
// ratio from offered and delivered packet counts.
//
// It avoids division by zero when durationSeconds or offeredPackets is zero.
//
// Example:
//
//	Offering 100 packets and delivering 99 yields FrameLossRate 0.01.
func ComputeRFC2544(
	offered int64,
	delivered int64,
	bytesPerPacket int64,
	durationSec float64,
	recoveryMS float64,
) RFC2544Summary {
	var bps float64
	if durationSec > 0 && bytesPerPacket > 0 {
		const bitsPerByte = 8.0
		bps = (float64(delivered) * float64(bytesPerPacket) * bitsPerByte) / durationSec
	}

	var lossRate float64
	if offered > 0 {
		lossRate = float64(offered-delivered) / float64(offered)
	}

	return RFC2544Summary{
		ThroughputBPS: bps,
		FrameLossRate: lossRate,
		RecoveryMS:    recoveryMS,
	}
}
