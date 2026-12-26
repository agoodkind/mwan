//go:build linux

package host

// Linux procfs readers sample aggregate load-host CPU jiffies from /proc/stat
// and RAM usage from /proc/meminfo before and after each MTU run.
//
// Example:
//
//	ResourceSnapshot reads /proc/stat and /proc/meminfo into a
//	HostResourceSnapshot for delta CPU and memory reporting.

import (
	"fmt"
	"os"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const (
	procStatPath    = "/proc/stat"
	procMeminfoPath = "/proc/meminfo"
)

// ResourceSnapshot reads aggregate CPU jiffies from /proc/stat and RAM totals
// from /proc/meminfo on the Linux load host.
//
// Callstack: cli > runner > [host]
//
// Called by:
//
//	runSingleMTU (internal/runner/engine.go)
//
// What it does:
//  1. Reads /proc/stat and parses aggregate total and idle jiffies.
//  2. Reads /proc/meminfo and parses total and used RAM bytes.
//
// Example:
//
//	Calling ResourceSnapshot before and after an iperf3 run yields the CPU
//	jiffies delta and post-run RAM usage.
func (h *LinuxHost) ResourceSnapshot() (runner.HostResourceSnapshot, error) {
	statRaw, err := os.ReadFile(procStatPath)
	if err != nil {
		h.logger.Error("read /proc/stat failed", "path", procStatPath, "err", err)

		return runner.HostResourceSnapshot{
			TotalTicks:    0,
			IdleTicks:     0,
			MemTotalBytes: 0,
			MemUsedBytes:  0,
		}, fmt.Errorf("read %s: %w", procStatPath, err)
	}

	totalTicks, idleTicks, err := ParseProcStatTotal(string(statRaw))
	if err != nil {
		h.logger.Error("parse /proc/stat failed", "path", procStatPath, "err", err)

		return runner.HostResourceSnapshot{
			TotalTicks:    0,
			IdleTicks:     0,
			MemTotalBytes: 0,
			MemUsedBytes:  0,
		}, fmt.Errorf("parse %s: %w", procStatPath, err)
	}

	memRaw, err := os.ReadFile(procMeminfoPath)
	if err != nil {
		h.logger.Error("read /proc/meminfo failed", "path", procMeminfoPath, "err", err)

		return runner.HostResourceSnapshot{
			TotalTicks:    0,
			IdleTicks:     0,
			MemTotalBytes: 0,
			MemUsedBytes:  0,
		}, fmt.Errorf("read %s: %w", procMeminfoPath, err)
	}

	memTotalBytes, memUsedBytes, err := ParseProcMeminfo(string(memRaw))
	if err != nil {
		h.logger.Error("parse /proc/meminfo failed", "path", procMeminfoPath, "err", err)

		return runner.HostResourceSnapshot{
			TotalTicks:    0,
			IdleTicks:     0,
			MemTotalBytes: 0,
			MemUsedBytes:  0,
		}, fmt.Errorf("parse %s: %w", procMeminfoPath, err)
	}

	return runner.HostResourceSnapshot{
		TotalTicks:    totalTicks,
		IdleTicks:     idleTicks,
		MemTotalBytes: memTotalBytes,
		MemUsedBytes:  memUsedBytes,
	}, nil
}
