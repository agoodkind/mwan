package host

// Platform-neutral procfs parsers extract aggregate CPU jiffies from
// /proc/stat and RAM totals from /proc/meminfo so host resource calculations
// remain unit-testable on macOS and Linux.
//
// Example:
//
//	Parsing "cpu 100 0 20 880 0 0 0 0\n" returns total 1000 and idle 880.

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type procMeminfoKey string

const (
	meminfoKeyTotal     procMeminfoKey = "MemTotal"
	meminfoKeyAvailable procMeminfoKey = "MemAvailable"
)

const (
	procStatMinFields   = 5
	procStatIdleIndex   = 4
	procStatIOWaitIndex = 5
	meminfoBytesPerKiB  = 1024
	decimalBase         = 10
	bitSize64           = 64
)

var (
	errProcStatMissingCPU       = errors.New("aggregate cpu line missing from /proc/stat")
	errProcMeminfoMissingTotals = errors.New("MemTotal or MemAvailable missing from /proc/meminfo")
)

// ParseProcStatTotal parses the aggregate "cpu" row from Linux /proc/stat
// text and returns total and idle (idle + iowait) jiffies.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	ResourceSnapshot (resources_linux.go)
//
// What it does:
//  1. Finds the first line whose first field is "cpu".
//  2. Sums all numeric jiffy columns into total and sums idle plus iowait
//     into idle.
//
// Example:
//
//	"cpu  100 0 20 880 10 0 0 0\n" yields total=1010 and idle=890.
func ParseProcStatTotal(content string) (uint64, uint64, error) {
	for line := range strings.Lines(content) {
		fields := strings.Fields(line)
		if len(fields) < procStatMinFields || fields[0] != "cpu" {
			continue
		}

		var total uint64
		var idle uint64

		for idx := 1; idx < len(fields); idx++ {
			val, err := strconv.ParseUint(fields[idx], decimalBase, bitSize64)
			if err != nil {
				slog.Error(
					"parse /proc/stat field failed",
					"field",
					idx,
					"value",
					fields[idx],
					"err",
					err,
				)

				return 0, 0, fmt.Errorf("parse /proc/stat field %d (%q): %w", idx, fields[idx], err)
			}

			total += val
			if idx == procStatIdleIndex || idx == procStatIOWaitIndex {
				idle += val
			}
		}

		return total, idle, nil
	}

	return 0, 0, errProcStatMissingCPU
}

// ParseProcMeminfo extracts MemTotal and MemAvailable from Linux /proc/meminfo
// text and returns total bytes and used bytes (MemTotal - MemAvailable).
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	ResourceSnapshot (resources_linux.go)
//
// What it does:
//  1. Scans MemTotal and MemAvailable lines in KiB.
//  2. Returns an error when either required key is absent.
//  3. Converts KiB to bytes and computes used = total - available.
//
// Example:
//
//	MemTotal 16384000 kB and MemAvailable 12288000 kB yield 16777216000 total
//	bytes and 4194304000 used bytes.
func ParseProcMeminfo(content string) (uint64, uint64, error) {
	var totalKiB uint64
	var availKiB uint64
	var hasTotal bool
	var hasAvail bool

	for line := range strings.Lines(content) {
		key, rest, found := strings.Cut(line, ":")
		if !found {
			continue
		}

		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}

		trimmedKey := procMeminfoKey(strings.TrimSpace(key))
		if trimmedKey != meminfoKeyTotal && trimmedKey != meminfoKeyAvailable {
			continue
		}

		val, err := strconv.ParseUint(fields[0], decimalBase, bitSize64)
		if err != nil {
			slog.Error(
				"parse /proc/meminfo field failed",
				"key",
				trimmedKey,
				"value",
				fields[0],
				"err",
				err,
			)

			return 0, 0, fmt.Errorf("parse /proc/meminfo %s (%q): %w", trimmedKey, fields[0], err)
		}

		switch trimmedKey {
		case meminfoKeyTotal:
			totalKiB = val
			hasTotal = true
		case meminfoKeyAvailable:
			availKiB = val
			hasAvail = true
		}
	}

	if !hasTotal || !hasAvail {
		return 0, 0, errProcMeminfoMissingTotals
	}

	totalBytes := totalKiB * meminfoBytesPerKiB
	var usedBytes uint64
	if totalKiB >= availKiB {
		usedBytes = (totalKiB - availKiB) * meminfoBytesPerKiB
	}

	return totalBytes, usedBytes, nil
}

// ComputeHostResources calculates delta CPU busy percentage and post-run RAM
// MiB from two HostResourceSnapshot readings.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	Unit tests and callers comparing two host resource snapshots.
//
// What it does:
//  1. Delegates delta computation to runner.ComputeHostResourceReport.
//
// Example:
//
//	Total delta 200 and idle delta 50 yields CPUPercent 75.0.
func ComputeHostResources(
	before runner.HostResourceSnapshot,
	after runner.HostResourceSnapshot,
) runner.HostResourceReport {
	return runner.ComputeHostResourceReport(before, after)
}
