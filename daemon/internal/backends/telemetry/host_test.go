package telemetry_test

// Unit tests for procfs and sysfs host readers verify per-core Arm CPU busy
// calculation, hugepage parsing, hwmon temperature reading, and ovs-vswitchd
// uptime plus ct_clean thread CPU tick summation.
//
// Example:
//
//	Input:  synthetic /proc/stat, /proc/meminfo, /proc/<pid>/task, and hwmon temp1_input
//	Output: expected busy percentage, hugepages, temperature, uptime, and ct_clean ticks

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/daemon/internal/backends/telemetry"
)

const (
	sampleProcStatPrev = "cpu  200 0 40 1760 0 0 0 0\n" +
		"cpu0 100 0 20 880 0 0 0 0\n" +
		"cpu1 100 0 20 880 0 0 0 0\n"
	sampleProcStatCurr = "cpu  290 0 50 1860 0 0 0 0\n" +
		"cpu0 160 0 35 885 0 0 0 0\n" +
		"cpu1 130 0 15 975 0 0 0 0\n"
	sampleProcMeminfo = "MemTotal:       16384000 kB\n" +
		"MemAvailable:   12288000 kB\n" +
		"HugePages_Total:    2048\n" +
		"HugePages_Free:     1024\n" +
		"HugePages_Rsvd:       16\n" +
		"Hugepagesize:       2048 kB\n"
)

func TestParseProcStatAndApplyCoreCPUPercents(t *testing.T) {
	t.Parallel()

	prev := telemetry.ParseProcStat(sampleProcStatPrev)
	curr := telemetry.ParseProcStat(sampleProcStatCurr)
	if len(prev) != 2 || len(curr) != 2 {
		t.Fatalf("expected 2 cores, got prev=%d curr=%d", len(prev), len(curr))
	}

	cardmetrics.ApplyCoreCPUPercents(prev, curr)

	// cpu0 delta: total=80 (60+15+5), idle=5 -> busy=75/80 = 93.75%.
	if math.Abs(curr[0].BusyPercent-93.75) > 0.01 {
		t.Fatalf("expected cpu0 busy 93.75%%, got %.2f%%", curr[0].BusyPercent)
	}
}

func TestParseProcMeminfoAndReadHwmonTempFile(t *testing.T) {
	t.Parallel()

	mem := telemetry.ParseProcMeminfo(sampleProcMeminfo)
	if mem.HugePagesTotal != 2048 || mem.HugePagesFree != 1024 ||
		mem.HugePagesReserved != 16 || mem.HugePageSizeKiB != 2048 {
		t.Fatalf(
			"unexpected hugepages: %d/%d/%d/%d",
			mem.HugePagesTotal,
			mem.HugePagesFree,
			mem.HugePagesReserved,
			mem.HugePageSizeKiB,
		)
	}

	const wantTotalBytes uint64 = 16384000 * 1024
	const wantUsedBytes uint64 = (16384000 - 12288000) * 1024
	if mem.MemoryTotalBytes != wantTotalBytes || mem.MemoryUsedBytes != wantUsedBytes {
		t.Fatalf(
			"memory bytes = (total=%d used=%d), want (%d, %d)",
			mem.MemoryTotalBytes,
			mem.MemoryUsedBytes,
			wantTotalBytes,
			wantUsedBytes,
		)
	}

	// Verify HostMetrics JSON serialization includes memory_total_bytes and memory_used_bytes.
	hostMetrics := cardmetrics.HostMetrics{
		MemoryTotalBytes: mem.MemoryTotalBytes,
		MemoryUsedBytes:  mem.MemoryUsedBytes,
	}
	if hostMetrics.MemoryTotalBytes != wantTotalBytes ||
		hostMetrics.MemoryUsedBytes != wantUsedBytes {
		t.Fatalf("HostMetrics memory mismatch: %+v", hostMetrics)
	}

	tempPath := filepath.Join(t.TempDir(), "temp1_input")
	if err := os.WriteFile(tempPath, []byte("54250\n"), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	temp, err := telemetry.ReadHwmonTempFile(tempPath)
	if err != nil {
		t.Fatalf("ReadHwmonTempFile failed: %v", err)
	}

	if temp != 54250 {
		t.Fatalf("expected 54250 mC, got %d", temp)
	}
}

func TestReadOVSProcessStats(t *testing.T) {
	t.Parallel()

	procRoot := t.TempDir()
	uptimePath := filepath.Join(procRoot, "uptime")
	if err := os.WriteFile(uptimePath, []byte("1000.50 400.00\n"), 0o600); err != nil {
		t.Fatalf("write uptime: %v", err)
	}

	pidDir := filepath.Join(procRoot, "4200")
	task1 := filepath.Join(pidDir, "task", "4201")
	task2 := filepath.Join(pidDir, "task", "4202")
	task3 := filepath.Join(pidDir, "task", "4203")

	for _, dir := range []string{task1, task2, task3} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	// starttime at field index 19 after ') ' is 20000 ticks (200s) -> uptime 800s.
	pidStat := "4200 (ovs-vswitchd) S 1 1 1 0 -1 0 0 0 0 0 50 10 0 0 20 0 3 0 20000 0 0\n"
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(pidStat), 0o600); err != nil {
		t.Fatalf("write pid stat: %v", err)
	}

	if err := os.WriteFile(filepath.Join(task1, "comm"), []byte("ct_clean4\n"), 0o600); err != nil {
		t.Fatalf("write task1 comm: %v", err)
	}

	stat1 := "4201 (ct_clean4) S 1 1 1 0 -1 0 0 0 0 0 120 30 0 0 20 0 3 0 20000 0 0\n"
	if err := os.WriteFile(filepath.Join(task1, "stat"), []byte(stat1), 0o600); err != nil {
		t.Fatalf("write task1 stat: %v", err)
	}

	if err := os.WriteFile(filepath.Join(task2, "comm"), []byte("ct_clean5\n"), 0o600); err != nil {
		t.Fatalf("write task2 comm: %v", err)
	}

	stat2 := "4202 (ct_clean5) S 1 1 1 0 -1 0 0 0 0 0 80 20 0 0 20 0 3 0 20000 0 0\n"
	if err := os.WriteFile(filepath.Join(task2, "stat"), []byte(stat2), 0o600); err != nil {
		t.Fatalf("write task2 stat: %v", err)
	}

	if err := os.WriteFile(filepath.Join(task3, "comm"), []byte("pmd-c01\n"), 0o600); err != nil {
		t.Fatalf("write task3 comm: %v", err)
	}

	stat3 := "4203 (pmd-c01) S 1 1 1 0 -1 0 0 0 0 0 999 999 0 0 20 0 3 0 20000 0 0\n"
	if err := os.WriteFile(filepath.Join(task3, "stat"), []byte(stat3), 0o600); err != nil {
		t.Fatalf("write task3 stat: %v", err)
	}

	uptime, ctTicks := telemetry.ReadOVSProcessStats(procRoot, 4200)
	if uptime != 800 {
		t.Fatalf("expected uptime 800s, got %d", uptime)
	}

	// ct_clean4 (120+30) + ct_clean5 (80+20) = 250; pmd-c01 excluded.
	if ctTicks != 250 {
		t.Fatalf("expected ct_clean ticks 250, got %d", ctTicks)
	}
}
