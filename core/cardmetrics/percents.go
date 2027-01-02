package cardmetrics

import (
	"regexp"
	"strconv"
	"strings"
)

type pmdStatKey string

const (
	pmdStatPacketsReceived  pmdStatKey = "packets received"
	pmdStatIdleCycles       pmdStatKey = "idle cycles"
	pmdStatProcessingCycles pmdStatKey = "processing cycles"
	pmdDecimalBase                     = 10
	pmdBitSize64                       = 64
)

var pmdThreadHeaderPattern = regexp.MustCompile(`^pmd thread numa_id (\d+) core_id (\d+):$`)

// ApplyCoreCPUPercents computes per-core busy percentages
// from two consecutive /proc/stat CPU tick snapshots.
//
// Callstack: cardmetrics > service > [cpu percents]
//
// Called by:
//
//	finalizeSnapshot (service.go)
//
// Calls:
//   - ComputeDelta (types.go)
//
// What it does:
//  1. Matches each core in curr against prev by name.
//  2. Computes busy percentage from non-idle tick deltas.
//
// Example:
//
//	Core cpu0 with 50 busy ticks out of 100 total ticks
//	sets BusyPercent to 50.
func ApplyCoreCPUPercents(prev, curr []CoreCPUMetric) {
	prevByCore := make(map[string]CoreCPUMetric, len(prev))
	for _, core := range prev {
		prevByCore[core.Core] = core
	}

	for idx := range curr {
		old, found := prevByCore[curr[idx].Core]
		if !found {
			continue
		}

		totalDelta := ComputeDelta(old.TotalTicks, curr[idx].TotalTicks)
		if totalDelta == 0 {
			continue
		}

		idleDelta := min(ComputeDelta(old.IdleTicks, curr[idx].IdleTicks), totalDelta)
		busy := totalDelta - idleDelta
		curr[idx].BusyPercent = (float64(busy) * float64(percentScale)) / float64(totalDelta)
	}
}

// ApplyPMDThreadPercents computes processing and idle
// poll percentages for each DPDK PMD thread from two
// consecutive cycle counter snapshots.
//
// Callstack: cardmetrics > service > [pmd percents]
//
// Called by:
//
//	finalizeSnapshot (service.go)
//
// Calls:
//   - ComputeDelta (types.go)
//
// What it does:
//  1. Uses cycle deltas when a previous snapshot exists,
//     falling back to cumulative cycles on the first read.
//  2. Sets ProcessingPercent and IdlePollPercent for each
//     PMD thread.
//
// Example:
//
//	A PMD thread with 250 processing cycles and 750 idle
//	cycles sets ProcessingPercent to 25 and IdlePollPercent
//	to 75.
func ApplyPMDThreadPercents(prev, curr []PMDThreadMetric) {
	prevByCore := make(map[int]PMDThreadMetric, len(prev))
	for _, thread := range prev {
		prevByCore[thread.CoreID] = thread
	}

	for idx := range curr {
		var procCycles uint64
		var idleCycles uint64

		if old, found := prevByCore[curr[idx].CoreID]; found {
			procDelta := ComputeDelta(old.ProcessingCycles, curr[idx].ProcessingCycles)
			idleDelta := ComputeDelta(old.IdleCycles, curr[idx].IdleCycles)
			if procDelta+idleDelta > 0 {
				procCycles = procDelta
				idleCycles = idleDelta
			}
		}

		if procCycles+idleCycles == 0 {
			procCycles = curr[idx].ProcessingCycles
			idleCycles = curr[idx].IdleCycles
		}

		total := procCycles + idleCycles
		if total == 0 {
			continue
		}

		curr[idx].ProcessingPercent = (float64(procCycles) * float64(percentScale)) / float64(total)
		curr[idx].IdlePollPercent = (float64(idleCycles) * float64(percentScale)) / float64(total)
	}
}

// ParseOVSPMDStats parses dpif-netdev/pmd-stats-show
// text into per-core PMD thread metrics.
//
// Callstack: cardmetrics > ovsctl > [parse pmd stats]
//
// Called by:
//
//	CollectSwitchTelemetry (dpctl.go)
//
// What it does:
//  1. Detects each "pmd thread numa_id X core_id Y:"
//     section header.
//  2. Extracts packets received, idle cycles, and
//     processing cycles for each PMD thread.
//
// Example:
//
//	A PMD section for numa_id 0 core_id 2 with 100
//	packets received returns one PMDThreadMetric with
//	CoreID 2 and PacketsReceived 100.
func ParseOVSPMDStats(dump string) []PMDThreadMetric {
	var threads []PMDThreadMetric
	currentIdx := -1

	for rawLine := range strings.Lines(dump) {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}

		if match := pmdThreadHeaderPattern.FindStringSubmatch(trimmed); match != nil {
			numaID, errN := strconv.Atoi(match[1])
			coreID, errC := strconv.Atoi(match[2])
			if errN != nil || errC != nil {
				currentIdx = -1

				continue
			}

			var metric PMDThreadMetric
			metric.NUMAID = numaID
			metric.CoreID = coreID
			threads = append(threads, metric)
			currentIdx = len(threads) - 1

			continue
		}

		if rawLine[0] != ' ' && rawLine[0] != '\t' {
			currentIdx = -1

			continue
		}

		if currentIdx < 0 {
			continue
		}

		key, rest, found := strings.Cut(trimmed, ":")
		if !found {
			continue
		}

		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}

		val, err := strconv.ParseUint(fields[0], pmdDecimalBase, pmdBitSize64)
		if err != nil {
			continue
		}

		switch pmdStatKey(strings.TrimSpace(key)) {
		case pmdStatPacketsReceived:
			threads[currentIdx].PacketsReceived = val
		case pmdStatIdleCycles:
			threads[currentIdx].IdleCycles = val
		case pmdStatProcessingCycles:
			threads[currentIdx].ProcessingCycles = val
		}
	}

	return threads
}
