// Package counters parses NIC, qdisc, sampler, and DPDK counter inputs and
// turns empty or missing data into explicit not_measured results instead of
// zeros.
//
// Example:
//
//	An empty dpdk_xstats.json file containing "{}" yields a Measurement
//	with State "not_measured" and a nil Value pointer.
package counters

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/hwtest/internal/result"
)

var (
	errCounterReset   = errors.New("counter decreased between before and after reads")
	errInvalidCounter = errors.New("invalid counter line")
)

var chipWideCounterNames = map[string]struct{}{
	"dev_internal_queue_oob": {},
}

// QdiscStats records the queue discipline name, drop count, and burst text
// read from tc qdisc output.
type QdiscStats struct {
	Kind    string
	Drops   uint64
	Burst   string
	RawLine string
}

// ParseDPDKXstats decodes a dpdk_xstats.json payload.
//
// It returns a single StateNotMeasured entry when the payload is empty or
// contains an empty JSON object so missing DPDK data never counts as zero
// drops.
//
// Example:
//
//	Input "{}\n" returns {"dpdk_xstats": {"state":"not_measured",
//	"unit":"packets","reason":"dpdk_xstats payload is empty"}}.
func ParseDPDKXstats(raw []byte, source string) map[string]result.Measurement {
	out := make(map[string]result.Measurement)
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "{}" || trimmed == "[]" {
		out["dpdk_xstats"] = result.NotMeasured(
			"dpdk_xstats",
			result.UnitPackets,
			source,
			"dpdk_xstats payload is empty",
		)

		return out
	}

	var decoded map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		slog.Warn("failed to decode dpdk xstats", "source", source, "err", err)
		out["dpdk_xstats"] = result.NotMeasured(
			"dpdk_xstats",
			result.UnitPackets,
			source,
			fmt.Sprintf("decode error: %v", err),
		)

		return out
	}

	if len(decoded) == 0 {
		out["dpdk_xstats"] = result.NotMeasured(
			"dpdk_xstats",
			result.UnitPackets,
			source,
			"dpdk_xstats contains zero port entries",
		)

		return out
	}

	for portID := range decoded {
		out["dpdk_port_"+portID] = result.Measured("dpdk_port_"+portID, 1, result.UnitCount, source)
	}

	return out
}

// DetectSamplerGap reports missing or repeated sample seconds in a sorted
// slice of integer timestamps.
//
// It flags any gap larger than maxGapSeconds and any non-increasing sample
// timestamp.
//
// Example:
//
//	Timestamps [1, 2, 5] with maxGapSeconds=1 return hasGap=true and
//	missing=[5].
func DetectSamplerGap(timestampsSec []int, maxGapSec int) (bool, []int) {
	if len(timestampsSec) == 0 {
		return true, nil
	}

	bad := make([]int, 0)

	for idx := 1; idx < len(timestampsSec); idx++ {
		delta := timestampsSec[idx] - timestampsSec[idx-1]
		if delta <= 0 || delta > maxGapSec {
			bad = append(bad, timestampsSec[idx])
		}
	}

	return len(bad) > 0, bad
}

// DiffCounter computes after-before and fails loudly if the counter reset.
//
// It rejects cases where after is smaller than before so wrapped or reset
// counters never produce fake deltas.
//
// Example:
//
//	Before 500 and after 100 on "p0_rx" returns error
//	"counter decreased between before and after reads: p0_rx (500 -> 100)".
func DiffCounter(before uint64, after uint64, name string) (uint64, error) {
	if after < before {
		slog.Warn("counter reset detected", "counter", name, "before", before, "after", after)

		return 0, fmt.Errorf("%w: %s (%d -> %d)", errCounterReset, name, before, after)
	}

	return after - before, nil
}

// IsChipWideCounter reports whether a counter spans the whole chip and must
// never be summed once per physical port.
//
// It returns true for known chip-wide counters such as
// dev_internal_queue_oob.
//
// Example:
//
//	Passing "dev_internal_queue_oob" returns true so the ledger rejects
//	adding that counter once per physical port.
func IsChipWideCounter(name string) bool {
	_, exists := chipWideCounterNames[strings.TrimSpace(name)]

	return exists
}

// ParseQdiscSummary extracts queue discipline name, burst parameter, and drop
// count from a simplified summary line.
//
// It requires a non-empty line containing a qdisc name token.
//
// Example:
//
//	"fq burst=1514 dropped=3" yields QdiscStats{Kind:"fq",Burst:"1514",
//	Drops:3}.
func ParseQdiscSummary(line string) (QdiscStats, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) == 0 {
		return QdiscStats{}, errInvalidCounter
	}

	stats := QdiscStats{
		Kind:    fields[0],
		Drops:   0,
		Burst:   "",
		RawLine: line,
	}
	for _, field := range fields[1:] {
		if value, found := strings.CutPrefix(field, "burst="); found {
			stats.Burst = value
		}

		if value, found := strings.CutPrefix(field, "dropped="); found {
			var parsed uint64
			if _, err := fmt.Sscanf(value, "%d", &parsed); err != nil {
				slog.Warn("invalid qdisc dropped count", "field", field, "err", err)

				return QdiscStats{}, fmt.Errorf("%w: %s", errInvalidCounter, field)
			}

			stats.Drops = parsed
		}
	}

	return stats, nil
}
